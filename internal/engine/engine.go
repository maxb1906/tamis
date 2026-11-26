// Package engine assemble le pipeline de Tamis :
//
//	Source → anneau → décodage → flux → détecteurs → bus d'événements → sinks
//
// La lecture de la source tourne dans son propre goroutine et ne bloque
// jamais en capture live : si le traitement prend du retard, les paquets
// en excès sont comptés comme perdus. Le traitement (décodage, flux,
// détecteurs) tourne dans un seul goroutine, sans allocation par paquet
// sur le chemin courant ; les sinks agrègent au lieu d'attendre.
package engine

import (
	"context"
	"errors"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/maxb1906/tamis/internal/decode"
	"github.com/maxb1906/tamis/internal/detect"
	"github.com/maxb1906/tamis/internal/event"
	"github.com/maxb1906/tamis/internal/flow"
	"github.com/maxb1906/tamis/internal/netinfo"
	"github.com/maxb1906/tamis/internal/proc"
	"github.com/maxb1906/tamis/internal/source"
)

// Options configure un moteur.
type Options struct {
	Source   source.Source
	Local    *netinfo.Snapshot
	Detect   *detect.Config // nil : réglages par défaut
	Sinks    []event.Sink
	Proc     proc.Resolver // nil : aucun
	RingSize int           // paquets en attente au plus (défaut 4096)
	MaxFlows int
	// Live : capture en direct (horloge murale, pertes plutôt qu'attente).
	// Pour un fichier, le lecteur attend le traitement : aucune perte.
	Live bool
	// Duration arrête la capture après cette durée (0 : illimité).
	Duration time.Duration
	// EvidencePerAlert borne le nombre de trames de preuve par alerte.
	EvidencePerAlert int
}

// Engine est un pipeline en cours d'exécution.
type Engine struct {
	opt       Options
	src       source.Source
	info      source.Info
	detectors []detect.Detector
	disabled  []string
	flows     *flow.Table
	defrag    *flow.Defrag
	proc      proc.Resolver
	sinks     []event.Sink
	evidence  []event.Evidence

	// état de traitement (goroutine unique)
	frame   decode.Frame
	dns     *decode.DNS
	tls     decode.TLSHello
	ndp     decode.NDP
	dhcp6   decode.DHCPv6
	dhcp    decode.DHCP
	ssdp    decode.SSDP
	scratch []byte
	obs     detect.Obs
	cur     *source.Packet // paquet en cours (pour la preuve)

	alerts     map[string]*alertState
	nextAlert  uint64
	pendingPID []*flow.Flow
	lastTick   time.Time
	start      time.Time
	now        time.Time

	// compteurs (lus par Stats depuis d'autres goroutines)
	packets, bytes, dropped, decodeErr atomic.Uint64
	nflows, nalerts                    atomic.Int64
	running                            atomic.Bool

	rateMu    sync.Mutex
	ratePkts  uint64
	rateBytes uint64
	rateAt    time.Time
	pps, bps  float64
}

type alertState struct {
	a        *event.Alert
	evidence int
	dirty    bool
}

// New prépare un moteur.
func New(opt Options) *Engine {
	if opt.RingSize <= 0 {
		opt.RingSize = 4096
	}
	if opt.Local == nil {
		opt.Local = netinfo.New()
	}
	if opt.EvidencePerAlert <= 0 {
		opt.EvidencePerAlert = 5
	}
	cfg := detect.DefaultConfig(opt.Local)
	if opt.Detect != nil {
		cfg = *opt.Detect
		if cfg.Local == nil {
			cfg.Local = opt.Local
		}
	}
	e := &Engine{
		opt:     opt,
		src:     opt.Source,
		info:    opt.Source.Info(),
		flows:   flow.NewTable(opt.MaxFlows),
		defrag:  flow.NewDefrag(),
		proc:    opt.Proc,
		sinks:   opt.Sinks,
		dns:     new(decode.DNS),
		scratch: make([]byte, decode.MaxTLSHandshake),
		alerts:  map[string]*alertState{},
	}
	if e.proc == nil {
		e.proc = proc.Nop{}
	}
	for _, d := range detect.All(cfg) {
		if d.Layer2() && !e.info.Layer2 {
			e.disabled = append(e.disabled, d.Name())
			continue
		}
		e.detectors = append(e.detectors, d)
	}
	for _, s := range e.sinks {
		if ev, ok := s.(event.Evidence); ok {
			e.evidence = append(e.evidence, ev)
		}
	}
	e.flows.OnNew = e.onNewFlow
	e.flows.OnEnd = e.onEndFlow
	return e
}

// Disabled renvoie les détecteurs désactivés faute de couche 2.
func (e *Engine) Disabled() []string { return e.disabled }

// Run exécute le pipeline jusqu'à la fin de la source, l'annulation de ctx
// ou l'expiration de Duration. Les sinks sont fermés au retour.
func (e *Engine) Run(ctx context.Context) error {
	if e.opt.Duration > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, e.opt.Duration)
		defer cancel()
	}
	e.running.Store(true)
	defer e.running.Store(false)

	free := make(chan *source.Packet, e.opt.RingSize)
	ring := make(chan *source.Packet, e.opt.RingSize)
	for i := 0; i < e.opt.RingSize; i++ {
		free <- source.NewPacket()
	}
	var readErr error
	done := make(chan struct{})
	go func() {
		defer close(ring)
		spare := source.NewPacket()
		for {
			var p *source.Packet
			if e.opt.Live {
				select {
				case p = <-free:
				default:
					p = nil
				}
			} else {
				select {
				case p = <-free:
				case <-done:
					return
				}
			}
			target := p
			if target == nil {
				target = spare
			}
			err := e.src.ReadPacket(target)
			if err != nil {
				if p != nil {
					free <- p
				}
				if errors.Is(err, source.ErrTimeout) {
					select {
					case <-done:
						return
					default:
						continue
					}
				}
				if !errors.Is(err, io.EOF) && !errors.Is(err, source.ErrClosed) {
					readErr = err
				}
				return
			}
			if p == nil { // anneau plein : la capture n'attend pas
				e.dropped.Add(1)
				continue
			}
			ring <- p
		}
	}()

	var tick <-chan time.Time
	if e.opt.Live {
		t := time.NewTicker(250 * time.Millisecond)
		defer t.Stop()
		tick = t.C
	}
	e.start = time.Time{}
	stop := ctx.Done()
loop:
	for {
		select {
		case p, ok := <-ring:
			if !ok {
				break loop
			}
			e.process(p)
			free <- p
		case <-tick:
			e.advance(time.Now())
		case <-stop:
			stop = nil
			close(done)
			_ = e.src.Close() // débloque ReadPacket
		}
	}
	if stop != nil {
		close(done)
	}
	e.finish()
	var firstErr error = readErr
	for _, s := range e.sinks {
		if err := s.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	_ = e.src.Close()
	return firstErr
}

// process traite un paquet.
func (e *Engine) process(p *source.Packet) {
	t := p.Time
	if t.IsZero() || e.opt.Live && t.After(time.Now().Add(time.Minute)) {
		t = time.Now()
	}
	if e.start.IsZero() {
		e.start = t
		e.lastTick = t
	}
	if t.After(e.now) {
		e.now = t
	}
	e.packets.Add(1)
	e.bytes.Add(uint64(p.Length))
	e.cur = p

	f := &e.frame
	err := f.Decode(int(p.Link), p.Data)
	if err != nil {
		e.decodeErr.Add(1)
		if !f.HasARP && f.IPVersion == 0 {
			e.after(t)
			return
		}
	}
	if f.Fragment {
		e.reassemble(f, t)
	}
	o := &e.obs
	*o = detect.Obs{Time: t, Frame: f, Len: p.Length}
	o.Flow, o.ToServer = e.flows.Track(f, t, p.Length)
	e.nflows.Store(int64(e.flows.Len()))
	e.application(o)
	if o.Flow != nil && o.Flow.PID == 0 && !o.Flow.ProcDone && o.TLS != nil {
		e.resolve(o.Flow) // la preuve TLS mérite son processus
	}
	for _, d := range e.detectors {
		d.Observe(o, e)
	}
	e.cur = nil
	e.after(t)
}

// reassemble ajoute un fragment IP ; au dernier morceau, la couche 4 du
// datagramme réassemblé est décodée dans la trame courante.
func (e *Engine) reassemble(f *decode.Frame, t time.Time) {
	switch f.IPVersion {
	case 4:
		k := flow.FragKey{Version: 4, Src: f.Src, Dst: f.Dst, ID: uint32(f.IPv4.ID), Proto: f.IPv4.Protocol}
		if data, ok := e.defrag.Add(k, int(f.IPv4.FragOffset)*8, f.IPv4.MoreFragments(), f.IPv4.Payload, t); ok {
			_ = f.DecodeL4(f.IPv4.Protocol, data)
		}
	case 6:
		k := flow.FragKey{Version: 6, Src: f.Src, Dst: f.Dst, ID: f.IPv6.FragID}
		if data, ok := e.defrag.Add(k, int(f.IPv6.FragOffset)*8, f.IPv6.MoreFragments, f.IPv6.FragData, t); ok {
			if proto, l4, err := decode.IPv6Upper(f.IPv6.FragNext, data); err == nil {
				_ = f.DecodeL4(proto, l4)
			}
		}
	}
}

func (e *Engine) after(t time.Time) {
	if !e.opt.Live && t.Sub(e.lastTick) >= time.Second {
		e.advance(t)
	}
}

// application décode les messages applicatifs utiles aux détecteurs.
func (e *Engine) application(o *detect.Obs) {
	f := o.Frame
	switch {
	case f.HasUDP:
		sp, dp := f.UDP.SrcPort, f.UDP.DstPort
		pl := f.Payload
		switch {
		case sp == 53 || dp == 53:
			e.decodeDNS(o, pl, detect.NameDNS)
		case sp == 5353 || dp == 5353:
			e.decodeDNS(o, pl, detect.NameMDNS)
		case sp == 5355 || dp == 5355:
			e.decodeDNS(o, pl, detect.NameLLMNR)
		case sp == 137 || dp == 137:
			e.decodeDNS(o, pl, detect.NameNBNS)
		case sp == 546 || dp == 546 || sp == 547 || dp == 547:
			if e.dhcp6.Decode(pl) == nil {
				o.DHCPv6 = &e.dhcp6
			}
		case sp == 67 || dp == 67 || sp == 68 || dp == 68:
			if e.dhcp.Decode(pl) == nil {
				o.DHCP = &e.dhcp
			}
		case dp == 1900 || sp == 1900:
			if e.ssdp.Decode(pl) == nil {
				o.SSDP = &e.ssdp
			}
		}
	case f.HasTCP:
		if o.Flow != nil && len(f.Payload) > 0 {
			e.tcpStream(o)
		}
	case f.HasICMPv6:
		if f.ICMPv6.Type >= decode.ICMPv6RouterSolicitation && f.ICMPv6.Type <= decode.ICMPv6Redirect {
			if e.ndp.Decode(&f.ICMPv6) == nil {
				o.NDP = &e.ndp
			}
		}
	}
}

func (e *Engine) decodeDNS(o *detect.Obs, b []byte, family string) {
	if e.dns.Decode(b) == nil {
		o.DNS = e.dns
		o.DNSFamily = family
	}
}

// tcpStream réassemble le début de chaque sens d'un flux TCP pour y lire
// un handshake TLS ou un message DNS sur TCP.
func (e *Engine) tcpStream(o *detect.Obs) {
	f := o.Frame
	fl := o.Flow
	st := &fl.ToClient
	if o.ToServer {
		st = &fl.ToServer
	}
	if st.Done {
		return
	}
	data := st.Feed(f.TCP.Seq, f.Payload, o.Time)
	if data == nil {
		return
	}
	first := len(data) == len(f.Payload) && &data[0] == &f.Payload[0]
	if fl.Server.Port() == 53 {
		err := e.dns.DecodeTCP(data)
		switch {
		case err == nil:
			o.DNS = e.dns
			o.DNSFamily = detect.NameDNS
			o.DNSTCP = true
			st.Abort()
		case errors.Is(err, decode.ErrTruncated) && (len(data) < 2 || len(data) < 2+(int(data[0])<<8|int(data[1]))):
			if first {
				st.Keep(data)
			}
		default:
			st.Abort()
		}
		return
	}
	hs, rv, status := decode.ExtractHandshake(data, e.scratch)
	switch status {
	case decode.TLSComplete:
		st.Abort()
		if e.tls.Decode(hs, rv) == nil {
			want := uint8(decode.TLSServerHello)
			if o.ToServer {
				want = decode.TLSClientHello
			}
			if e.tls.Type == want {
				o.TLS = &e.tls
			}
		}
	case decode.TLSNeedMore:
		if first {
			st.Keep(data)
		}
	default:
		st.Abort()
	}
}

// ---------------------------------------------------------------- processus

func (e *Engine) onNewFlow(fl *flow.Flow) {
	if !e.resolve(fl) {
		e.pendingPID = append(e.pendingPID, fl)
	}
}

// resolve cherche le processus d'un flux ; true si trouvé.
func (e *Engine) resolve(fl *flow.Flow) bool {
	if fl.ProcDone {
		return fl.PID != 0
	}
	local, remote := fl.Client, fl.Server
	if e.opt.Local.HasLocal() && !e.opt.Local.IsLocal(fl.Client.Addr()) && e.opt.Local.IsLocal(fl.Server.Addr()) {
		local, remote = fl.Server, fl.Client
	}
	pid := e.proc.Lookup(proc.Tuple{Proto: fl.Proto, Local: local, Remote: remote})
	if pid == 0 && !e.opt.Local.HasLocal() {
		pid = e.proc.Lookup(proc.Tuple{Proto: fl.Proto, Local: remote, Remote: local})
	}
	if pid == 0 {
		return false
	}
	info := e.proc.Info(pid)
	fl.PID = pid
	fl.Process = info.Name
	fl.ExePath = info.Path
	fl.Service = info.Service
	fl.Publisher = info.Publisher
	fl.ProcDone = true
	fl.Dirty = true
	return true
}

func (e *Engine) retryPIDs(now time.Time) {
	kept := e.pendingPID[:0]
	for _, fl := range e.pendingPID {
		if fl.Ended || fl.ProcDone {
			continue
		}
		if e.resolve(fl) {
			continue
		}
		if now.Sub(fl.First) > flow.ProcRetryDuration {
			fl.ProcDone = true // « inconnu » plutôt qu'une attribution au hasard
			continue
		}
		kept = append(kept, fl)
	}
	for i := len(kept); i < len(e.pendingPID); i++ {
		e.pendingPID[i] = nil
	}
	e.pendingPID = kept
}

// ---------------------------------------------------------------- émission

// Alert implémente detect.Emitter.
func (e *Engine) Alert(a *event.Alert) {
	if st, ok := e.alerts[a.Key]; ok {
		st.a.Count++
		if a.Time.After(st.a.LastSeen) {
			st.a.LastSeen = a.Time
		}
		if st.a.PID == 0 && a.PID != 0 {
			st.a.PID, st.a.Process = a.PID, a.Process
		}
		if a.Severity > st.a.Severity {
			st.a.Severity = a.Severity
		}
		st.dirty = true
		e.attachEvidence(st)
		return
	}
	if len(e.alerts) >= 20000 && a.Severity < event.High {
		return // garde-fou mémoire face à un flot hostile
	}
	e.nextAlert++
	a.ID = e.nextAlert
	if a.Count == 0 {
		a.Count = 1
	}
	st := &alertState{a: a}
	e.alerts[a.Key] = st
	e.nalerts.Store(int64(len(e.alerts)))
	e.emit(event.Event{Kind: event.KindAlert, Alert: a})
	e.attachEvidence(st)
}

func (e *Engine) attachEvidence(st *alertState) {
	if e.cur == nil || len(e.evidence) == 0 || st.evidence >= e.opt.EvidencePerAlert {
		return
	}
	st.evidence++
	p := e.cur
	for _, ev := range e.evidence {
		ev.Packet(st.a, p.Time, uint16(p.Link), p.Length, p.Data)
	}
}

// nameOwner est implémenté par les résolveurs qui savent quel processus a
// demandé un nom (ETW DNS-Client sous Windows) : sans lui, toutes les
// requêtes DNS semblent venir du service client DNS (svchost).
type nameOwner interface{ NameOwner(name string) uint32 }

// DNS implémente detect.Emitter.
func (e *Engine) DNS(q *event.DNSQuery) {
	if no, ok := e.proc.(nameOwner); ok && (q.PID == 0 || strings.EqualFold(q.Process, "svchost.exe")) {
		if pid := no.NameOwner(q.Name); pid != 0 {
			q.PID, q.Process = pid, e.proc.Info(pid).Name
		}
	}
	e.emit(event.Event{Kind: event.KindDNS, DNS: q})
}

// Noise implémente detect.Emitter.
func (e *Engine) Noise(n []event.Noise) { e.emit(event.Event{Kind: event.KindNoise, Noise: n}) }

func (e *Engine) emit(ev event.Event) {
	for _, s := range e.sinks {
		s.Handle(ev)
	}
}

func flowEvent(fl *flow.Flow) *event.Flow {
	p := "udp"
	if fl.Proto == decode.ProtoTCP {
		p = "tcp"
	}
	ef := &event.Flow{
		ID: fl.ID, Proto: p,
		Client: fl.Client.Addr().String(), ClientPort: fl.Client.Port(),
		Server: fl.Server.Addr().String(), ServerPort: fl.Server.Port(),
		Domain: fl.Domain, SNI: fl.SNI, ALPN: fl.ALPN, JA4: fl.JA4,
		PID: fl.PID, Process: fl.Process, ExePath: fl.ExePath, Service: fl.Service, Publisher: fl.Publisher,
		PktsOut: fl.PktsOut, PktsIn: fl.PktsIn, BytesOut: fl.BytesOut, BytesIn: fl.BytesIn,
		First: fl.First, Last: fl.Last, Ended: fl.Ended,
	}
	if fl.TLSVersion != 0 {
		ef.TLSVersion = decode.VersionName(fl.TLSVersion)
	}
	return ef
}

func (e *Engine) onEndFlow(fl *flow.Flow) {
	e.emit(event.Event{Kind: event.KindFlowEnd, Flow: flowEvent(fl)})
}

// advance fait progresser l'horloge du pipeline (environ chaque seconde).
func (e *Engine) advance(now time.Time) {
	if e.start.IsZero() {
		e.start = now
	}
	if now.After(e.now) {
		e.now = now
	}
	now = e.now
	e.lastTick = now
	for _, d := range e.detectors {
		d.Tick(now, e)
	}
	e.retryPIDs(now)
	e.flows.Expire(now)
	e.defrag.Expire(now)
	e.nflows.Store(int64(e.flows.Len()))
	e.flows.Each(func(fl *flow.Flow) bool {
		if fl.Dirty {
			fl.Dirty = false
			e.emit(event.Event{Kind: event.KindFlow, Flow: flowEvent(fl)})
		}
		return true
	})
	for _, st := range e.alerts {
		if st.dirty {
			st.dirty = false
			c := *st.a
			e.emit(event.Event{Kind: event.KindAlertUpdate, Alert: &c})
		}
	}
	s := e.Stats()
	e.emit(event.Event{Kind: event.KindStats, Stats: &s})
}

func (e *Engine) finish() {
	now := e.now
	if now.IsZero() {
		now = time.Now()
	}
	e.advance(now)
	e.flows.Flush()
	e.running.Store(false)
	s := e.Stats()
	e.emit(event.Event{Kind: event.KindStats, Stats: &s})
}

// Stats renvoie l'état courant (sûr depuis n'importe quel goroutine).
func (e *Engine) Stats() event.Stats {
	pk, by := e.packets.Load(), e.bytes.Load()
	e.rateMu.Lock()
	wall := time.Now()
	if e.rateAt.IsZero() {
		e.rateAt = wall
	} else if d := wall.Sub(e.rateAt).Seconds(); d >= 1 {
		e.pps = float64(pk-e.ratePkts) / d
		e.bps = float64(by-e.rateBytes) * 8 / d
		e.ratePkts, e.rateBytes, e.rateAt = pk, by, wall
	}
	pps, bps := e.pps, e.bps
	e.rateMu.Unlock()
	return event.Stats{
		Start: e.start, Now: e.now, Backend: e.info.Backend, Interface: e.info.Interface,
		Layer2: e.info.Layer2, Promisc: e.info.Promisc,
		Packets: pk, Bytes: by, Dropped: e.dropped.Load(), SourceDrops: e.src.Stats().Dropped,
		DecodeErrors: e.decodeErr.Load(), Flows: int(e.nflows.Load()), Alerts: int(e.nalerts.Load()),
		PPS: pps, BPS: bps, Disabled: e.disabled, Running: e.running.Load(),
	}
}

// Alerts renvoie une copie des alertes de la session. À n'appeler
// qu'après le retour de Run.
func (e *Engine) Alerts() []event.Alert {
	out := make([]event.Alert, 0, len(e.alerts))
	for _, st := range e.alerts {
		out = append(out, *st.a)
	}
	return out
}

var _ detect.Emitter = (*Engine)(nil)
