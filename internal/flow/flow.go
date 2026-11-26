// Package flow tient la table des flux (5-uplets), le réassemblage TCP
// minimal nécessaire aux handshakes TLS et au DNS sur TCP, et l'expiration.
package flow

import (
	"net/netip"
	"time"

	"github.com/maxb1906/tamis/internal/decode"
)

// Paramètres par défaut.
const (
	DefaultMaxFlows   = 65536
	TCPIdleTimeout    = 5 * time.Minute
	TCPClosedTimeout  = 10 * time.Second
	UDPIdleTimeout    = 60 * time.Second
	StreamLimit       = decode.MaxTLSHandshake // 16 Ko par sens au plus
	StreamTimeout     = 10 * time.Second
	ProcRetryDuration = 5 * time.Second
)

// Key est la clé canonique d'un flux, indépendante du sens.
type Key struct {
	Proto uint8
	Lo    netip.AddrPort
	Hi    netip.AddrPort
}

func makeKey(proto uint8, a, b netip.AddrPort) (Key, bool) {
	if c := a.Addr().Compare(b.Addr()); c < 0 || c == 0 && a.Port() <= b.Port() {
		return Key{proto, a, b}, false
	}
	return Key{proto, b, a}, true
}

// Stream accumule le début d'un sens de flux TCP, borné à StreamLimit.
type Stream struct {
	buf     []byte
	nextSeq uint32
	started bool
	since   time.Time
	Done    bool // analyse terminée (message trouvé, pas du TLS, ou abandon)
}

// Feed ajoute un segment et renvoie les octets disponibles depuis le début
// du flux. Si le segment est le premier et que rien n'est en attente, il
// est renvoyé tel quel (pas de copie). Un trou dans la séquence ou un
// dépassement de la borne met fin à l'analyse (Done).
func (s *Stream) Feed(seq uint32, payload []byte, now time.Time) []byte {
	if s.Done || len(payload) == 0 {
		return nil
	}
	if !s.started {
		s.started = true
		s.since = now
		s.nextSeq = seq + uint32(len(payload))
		return payload
	}
	if now.Sub(s.since) > StreamTimeout {
		s.Abort()
		return nil
	}
	switch d := int32(seq - s.nextSeq); {
	case d > 0: // trou : réassemblage abandonné
		s.Abort()
		return nil
	case d < 0: // retransmission (éventuellement partielle)
		skip := -int(d)
		if skip >= len(payload) {
			return nil
		}
		payload = payload[skip:]
	}
	if len(s.buf)+len(payload) > StreamLimit {
		s.Abort()
		return nil
	}
	s.buf = append(s.buf, payload...)
	s.nextSeq += uint32(len(payload))
	return s.buf
}

// Keep conserve le premier segment (renvoyé sans copie par Feed) pour
// pouvoir le compléter avec les suivants.
func (s *Stream) Keep(first []byte) {
	if s.buf == nil && len(first) > 0 {
		s.buf = make([]byte, 0, min(StreamLimit, max(2048, 2*len(first))))
		s.buf = append(s.buf, first...)
	}
}

// Abort termine l'analyse et libère le tampon.
func (s *Stream) Abort() {
	s.Done = true
	s.buf = nil
}

// Flow est l'état d'un flux.
type Flow struct {
	ID     uint64
	Key    Key
	Proto  uint8
	Client netip.AddrPort // initiateur
	Server netip.AddrPort
	First  time.Time
	Last   time.Time

	PktsOut, PktsIn   uint64 // Out : client → serveur
	BytesOut, BytesIn uint64

	ClientMAC, ServerMAC [6]byte

	Domain     string
	SNI        string
	ALPN       string
	TLSVersion uint16 // version négociée (ServerHello) ou proposée (ClientHello)
	TLSClient  uint16 // version maximale proposée par le client
	JA4        string
	Cipher     uint16

	PID       uint32
	Process   string
	ExePath   string
	Service   string
	Publisher string
	ProcDone  bool // résolution PID terminée (trouvé ou abandon)

	ToServer Stream
	ToClient Stream

	finSeen bool
	Dirty   bool // modifié depuis le dernier instantané envoyé
	Ended   bool
	prev    *Flow // liste LRU (du plus récent au plus ancien)
	next    *Flow
}

// Table est la table des flux. Elle n'est pas sûre pour un usage concurrent :
// le pipeline l'utilise depuis un seul goroutine.
type Table struct {
	m      map[Key]*Flow
	max    int
	head   *Flow // plus récent
	tail   *Flow // plus ancien
	nextID uint64
	free   []*Flow

	// OnEnd est appelé quand un flux expire ou est évincé.
	OnEnd func(*Flow)
	// OnNew est appelé à la création d'un flux.
	OnNew func(*Flow)
}

// NewTable crée une table bornée à max flux (DefaultMaxFlows si max ≤ 0).
func NewTable(max int) *Table {
	if max <= 0 {
		max = DefaultMaxFlows
	}
	return &Table{m: make(map[Key]*Flow, 1024), max: max}
}

// Len renvoie le nombre de flux actifs.
func (t *Table) Len() int { return len(t.m) }

// Track met à jour la table avec une trame TCP ou UDP décodée et renvoie le
// flux ainsi que le sens (true : client → serveur). Il renvoie nil pour les
// trames sans couche 4.
func (t *Table) Track(f *decode.Frame, now time.Time, wireLen int) (*Flow, bool) {
	if !f.HasTCP && !f.HasUDP {
		return nil, false
	}
	src := netip.AddrPortFrom(f.Src, f.SrcPort())
	dst := netip.AddrPortFrom(f.Dst, f.DstPort())
	key, _ := makeKey(f.Proto, src, dst)
	fl := t.m[key]
	if fl == nil {
		fl = t.create(key, f, src, dst, now)
	} else {
		t.touch(fl)
	}
	toServer := src == fl.Client
	fl.Last = now
	fl.Dirty = true
	if toServer {
		fl.PktsOut++
		fl.BytesOut += uint64(wireLen)
	} else {
		fl.PktsIn++
		fl.BytesIn += uint64(wireLen)
	}
	if f.HasTCP && f.TCP.Flags&(decode.TCPFin|decode.TCPRst) != 0 {
		fl.finSeen = true
	}
	return fl, toServer
}

func (t *Table) create(key Key, f *decode.Frame, src, dst netip.AddrPort, now time.Time) *Flow {
	if len(t.m) >= t.max && t.tail != nil {
		t.end(t.tail)
	}
	var fl *Flow
	if n := len(t.free); n > 0 {
		fl = t.free[n-1]
		t.free = t.free[:n-1]
		*fl = Flow{}
	} else {
		fl = &Flow{}
	}
	t.nextID++
	fl.ID = t.nextID
	fl.Key = key
	fl.Proto = f.Proto
	fl.First = now
	// L'initiateur est l'émetteur du SYN ; un SYN-ACK vu en premier
	// désigne le serveur. Sans SYN, on prend le port le plus bas pour le
	// serveur quand l'un des deux est un port connu.
	client, server := src, dst
	switch {
	case f.HasTCP && f.TCP.Flags&(decode.TCPSyn|decode.TCPAck) == decode.TCPSyn|decode.TCPAck:
		client, server = dst, src
	case f.HasTCP && f.TCP.Flags&decode.TCPSyn != 0:
	case src.Port() < 1024 && dst.Port() >= 1024:
		client, server = dst, src
	}
	fl.Client, fl.Server = client, server
	if f.HasEth {
		if client == src {
			fl.ClientMAC, fl.ServerMAC = f.Eth.Src, f.Eth.Dst
		} else {
			fl.ClientMAC, fl.ServerMAC = f.Eth.Dst, f.Eth.Src
		}
	}
	t.m[key] = fl
	t.pushFront(fl)
	if t.OnNew != nil {
		t.OnNew(fl)
	}
	return fl
}

func (t *Table) pushFront(fl *Flow) {
	fl.prev = nil
	fl.next = t.head
	if t.head != nil {
		t.head.prev = fl
	}
	t.head = fl
	if t.tail == nil {
		t.tail = fl
	}
}

func (t *Table) unlink(fl *Flow) {
	if fl.prev != nil {
		fl.prev.next = fl.next
	} else {
		t.head = fl.next
	}
	if fl.next != nil {
		fl.next.prev = fl.prev
	} else {
		t.tail = fl.prev
	}
	fl.prev, fl.next = nil, nil
}

func (t *Table) touch(fl *Flow) {
	if t.head == fl {
		return
	}
	t.unlink(fl)
	t.pushFront(fl)
}

func (t *Table) end(fl *Flow) {
	t.unlink(fl)
	delete(t.m, fl.Key)
	fl.Ended = true
	fl.ToServer.Abort()
	fl.ToClient.Abort()
	if t.OnEnd != nil {
		t.OnEnd(fl)
	}
	if len(t.free) < 1024 {
		t.free = append(t.free, fl)
	}
}

// Expire termine les flux inactifs. Le flux passé à OnEnd est recyclé
// ensuite : OnEnd doit en copier ce dont il a besoin.
func (t *Table) Expire(now time.Time) {
	for fl := t.tail; fl != nil; {
		prev := fl.prev
		idle := now.Sub(fl.Last)
		timeout := UDPIdleTimeout
		if fl.Proto == decode.ProtoTCP {
			timeout = TCPIdleTimeout
			if fl.finSeen {
				timeout = TCPClosedTimeout
			}
		}
		if idle > timeout {
			t.end(fl)
		} else if idle < TCPClosedTimeout {
			// la liste est triée par dernière activité : rien de plus ancien
			// au-delà ne peut expirer… sauf les flux TCP fermés, d'où la
			// limite basse ci-dessus.
			break
		}
		fl = prev
	}
	for fl := t.tail; fl != nil; fl = fl.prev {
		if !fl.ToServer.Done && fl.ToServer.started && now.Sub(fl.ToServer.since) > StreamTimeout {
			fl.ToServer.Abort()
		}
		if !fl.ToClient.Done && fl.ToClient.started && now.Sub(fl.ToClient.since) > StreamTimeout {
			fl.ToClient.Abort()
		}
	}
}

// Flush termine tous les flux (fin de session).
func (t *Table) Flush() {
	for t.tail != nil {
		t.end(t.tail)
	}
}

// Each parcourt les flux actifs du plus récent au plus ancien.
func (t *Table) Each(fn func(*Flow) bool) {
	for fl := t.head; fl != nil; fl = fl.next {
		if !fn(fl) {
			return
		}
	}
}
