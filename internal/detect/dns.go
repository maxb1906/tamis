package detect

import (
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/maxb1906/tamis/internal/decode"
	"github.com/maxb1906/tamis/internal/event"
)

// dohServers recense les noms des grands résolveurs DNS-over-HTTPS publics.
var dohServers = map[string]bool{
	"dns.google": true, "dns.google.com": true, "8.8.8.8": true,
	"cloudflare-dns.com": true, "mozilla.cloudflare-dns.com": true, "one.one.one.one": true,
	"1dot1dot1dot1.cloudflare-dns.com": true, "chrome.cloudflare-dns.com": true,
	"dns.quad9.net": true, "dns9.quad9.net": true, "dns10.quad9.net": true, "dns11.quad9.net": true,
	"doh.opendns.com": true, "dns.nextdns.io": true, "doh.cleanbrowsing.org": true,
	"dns.adguard-dns.com": true, "doh.mullvad.net": true, "dns.mullvad.net": true,
	"doh.dns.sb": true, "dns.alidns.com": true, "doh.pub": true, "dns.controld.com": true,
	"freedns.controld.com": true, "doh.libredns.gr": true, "dns0.eu": true,
	"doh.ffmuc.net": true, "anycast.uncensoreddns.org": true,
}

// DNSClear signale la résolution DNS en clair (UDP/TCP 53), suit le taux de
// NXDOMAIN par client et salue l'usage de DoT/DoH. Il publie aussi chaque
// résolution observée (toutes familles) pour l'onglet DNS.
type DNSClear struct {
	cfg       Config
	resolvers map[netip.Addr]bool
	clients   map[netip.Addr]*nxStat
	positive  map[string]bool
}

type nxStat struct {
	total, nx int
	alerted   bool
	lastName  string
}

// NewDNSClear crée le détecteur.
func NewDNSClear(cfg Config) *DNSClear {
	return &DNSClear{cfg: cfg, resolvers: map[netip.Addr]bool{}, clients: map[netip.Addr]*nxStat{}, positive: map[string]bool{}}
}

func (d *DNSClear) Name() string { return "dns" }
func (d *DNSClear) Layer2() bool { return false }

func (d *DNSClear) Observe(o *Obs, out Emitter) {
	f := o.Frame
	if o.DNS != nil {
		d.publish(o, out)
		if o.DNSFamily == NameDNS {
			d.cleartext(o, out)
		}
	}
	// DNS-over-TLS : nouveau flux TCP vers le port 853
	if o.Flow != nil && f.HasTCP && o.Flow.Server.Port() == 853 && o.Flow.PktsOut+o.Flow.PktsIn == 1 {
		srv := o.Flow.Server.Addr().String()
		if !d.positive["dot|"+srv] {
			d.positive["dot|"+srv] = true
			a := newAlert(o, o.Time, d.Name(), "dns_dot", event.Info, srv)
			a.Params["server"] = srv
			ev(a, "server", o.Flow.Server.String())
			out.Alert(a)
		}
	}
	// DNS-over-HTTPS : ClientHello vers un résolveur DoH connu
	if o.TLS != nil && o.TLS.Type == decode.TLSClientHello && len(o.TLS.SNI) > 0 {
		sni := strings.ToLower(string(o.TLS.SNI))
		if dohServers[sni] && !d.positive["doh|"+sni] {
			d.positive["doh|"+sni] = true
			a := newAlert(o, o.Time, d.Name(), "dns_doh", event.Info, sni)
			a.Params["server"] = sni
			ev(a, "sni", sni)
			out.Alert(a)
		}
	}
}

func (d *DNSClear) cleartext(o *Obs, out Emitter) {
	f := o.Frame
	m := o.DNS
	if !m.QR {
		if f.DstPort() != 53 || !d.cfg.Local.IsLocal(f.Src) {
			return
		}
		if !d.resolvers[f.Dst] {
			d.resolvers = bounded(d.resolvers, 1024)
			d.resolvers[f.Dst] = true
			a := newAlert(o, o.Time, d.Name(), "dns_clear", event.Low, f.Dst.String())
			a.Params["server"] = f.Dst.String()
			ev(a, "resolver", f.Dst.String())
			if m.NQuestions > 0 {
				ev(a, "query", SafeName(m.Name(m.Questions[0].Name)))
			}
			if o.DNSTCP {
				ev(a, "transport", "tcp/53")
			} else {
				ev(a, "transport", "udp/53")
			}
			out.Alert(a)
		}
		return
	}
	if f.SrcPort() != 53 || !d.cfg.Local.IsLocal(f.Dst) {
		return
	}
	st := d.clients[f.Dst]
	if st == nil {
		d.clients = bounded(d.clients, 4096)
		st = &nxStat{}
		d.clients[f.Dst] = st
	}
	st.total++
	if m.RCode == decode.DNSRCodeNXDomain {
		st.nx++
		if m.NQuestions > 0 {
			st.lastName = SafeName(m.Name(m.Questions[0].Name))
		}
	}
	if !st.alerted && st.total >= d.cfg.NXMinQueries && float64(st.nx) > d.cfg.NXRatio*float64(st.total) {
		st.alerted = true
		a := newAlert(o, o.Time, d.Name(), "dns_nxdomain_rate", event.Low, f.Dst.String())
		pct := strconv.Itoa(100 * st.nx / st.total)
		a.Params["client"] = f.Dst.String()
		a.Params["ratio"] = pct
		ev(a, "client", f.Dst.String())
		ev(a, "nxdomain", strconv.Itoa(st.nx)+"/"+strconv.Itoa(st.total)+" ("+pct+" %)")
		if st.lastName != "" {
			ev(a, "last_nxdomain", st.lastName)
		}
		out.Alert(a)
	}
}

// publish produit l'événement DNS (onglet DNS, NDJSON).
func (d *DNSClear) publish(o *Obs, out Emitter) {
	m := o.DNS
	f := o.Frame
	q := &event.DNSQuery{
		Time: o.Time, Transport: o.DNSFamily, Response: m.QR,
	}
	if o.DNSTCP {
		q.Transport = "dns-tcp"
	}
	if m.QR {
		q.Client, q.Server = f.Dst.String(), f.Src.String()
		q.RCode = RCodeName(m.RCode)
		q.Responder = f.Src.String()
	} else {
		q.Client, q.Server = f.Src.String(), f.Dst.String()
	}
	if o.Flow != nil {
		q.PID, q.Process = o.Flow.PID, o.Flow.Process
	}
	var nb [16]byte
	if m.NQuestions > 0 {
		q.Name = displayName(o.DNSFamily, m.Name(m.Questions[0].Name), nb[:])
		q.Type = DNSTypeName(m.Questions[0].Type)
	}
	for i := 0; i < m.NRecords && len(q.Answers) < 8; i++ {
		r := &m.Records[i]
		if r.Section != decode.DNSAnswer {
			continue
		}
		if q.Name == "" {
			q.Name = displayName(o.DNSFamily, m.Name(r.Name), nb[:])
			q.Type = DNSTypeName(r.Type)
		}
		if s := RecordString(o.DNSFamily, m, r); s != "" {
			q.Answers = append(q.Answers, s)
		}
	}
	if q.Name == "" {
		return
	}
	out.DNS(q)
}

// displayName rend un nom affichable ; les noms NetBIOS sont décodés.
func displayName(family string, raw []byte, buf []byte) string {
	if family == NameNBNS {
		if n, _, ok := decode.NetBIOSName(raw, buf); ok {
			return SafeName(n)
		}
	}
	return SafeName(raw)
}

// RecordString décrit la donnée d'un enregistrement (« A 1.2.3.4 »).
func RecordString(family string, m *decode.DNS, r *decode.DNSRecord) string {
	t := DNSTypeName(r.Type)
	switch {
	case family == NameNBNS && r.Type == decode.NBNSTypeNB:
		if ip, ok := decode.NBNSAddress(r.Data); ok {
			return "NB " + netip.AddrFrom4(ip).String()
		}
	case r.Type == decode.DNSTypeA && len(r.Data) == 4:
		return t + " " + netip.AddrFrom4([4]byte(r.Data)).String()
	case r.Type == decode.DNSTypeAAAA && len(r.Data) == 16:
		return t + " " + netip.AddrFrom16([16]byte(r.Data)).String()
	case r.Target.Len() > 0:
		return t + " " + SafeName(m.Name(r.Target))
	}
	return t
}

func (d *DNSClear) Tick(time.Time, Emitter) {}
