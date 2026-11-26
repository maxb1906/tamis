package detect

import (
	"encoding/hex"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/maxb1906/tamis/internal/decode"
	"github.com/maxb1906/tamis/internal/event"
	"github.com/maxb1906/tamis/internal/netinfo"
)

// IPv6Hostile détecte les annonces de routeur (RA) inattendues et les
// serveurs DHCPv6 qui répondent sur un réseau censé être IPv4 seul : c'est
// la signature de mitm6, qui se pose en serveur DNS IPv6 des postes Windows.
type IPv6Hostile struct {
	cfg       Config
	routers   map[netip.Addr]netinfo.MAC // routeurs appris (mode inconnu)
	servers   map[string]bool            // serveurs DHCPv6 appris
	solicited bool
}

// NewIPv6Hostile crée le détecteur.
func NewIPv6Hostile(cfg Config) *IPv6Hostile {
	return &IPv6Hostile{cfg: cfg, routers: map[netip.Addr]netinfo.MAC{}, servers: map[string]bool{}}
}

func (d *IPv6Hostile) Name() string            { return "ipv6" }
func (d *IPv6Hostile) Layer2() bool            { return false }
func (d *IPv6Hostile) Tick(time.Time, Emitter) {}

func (d *IPv6Hostile) mode() string {
	if d.cfg.Local == nil || d.cfg.Local.IPv6Mode == "" {
		return netinfo.IPv6Unknown
	}
	return d.cfg.Local.IPv6Mode
}

func (d *IPv6Hostile) Observe(o *Obs, out Emitter) {
	if o.NDP != nil && o.NDP.Type == decode.ICMPv6RouterAdvertisement {
		d.ra(o, out)
	}
	if o.DHCPv6 != nil {
		d.dhcpv6(o, out)
	}
}

func (d *IPv6Hostile) ra(o *Obs, out Emitter) {
	f := o.Frame
	n := o.NDP
	src := f.Src
	var mac netinfo.MAC
	switch {
	case n.HasSourceLL:
		mac = n.SourceLL
	case f.HasEth:
		mac = f.Eth.Src
	}
	var code string
	sev := event.Critical
	switch d.mode() {
	case netinfo.IPv6None:
		code = "ipv6_rogue_ra"
	case netinfo.IPv6Present:
		if d.cfg.Local.IsKnownRouter6(src) {
			return
		}
		code = "ipv6_unexpected_ra"
	default:
		known, ok := d.routers[src]
		switch {
		case ok && known == mac:
			return
		case len(d.routers) == 0:
			// premier routeur vu sans référence : appris, signalé en info
			d.routers[src] = mac
			code, sev = "ipv6_router_seen", event.Info
		default:
			d.routers = bounded(d.routers, 256)
			d.routers[src] = mac
			code, sev = "ipv6_new_router", event.High
		}
	}
	if n.RouterLifetime == 0 && sev == event.Critical {
		// un RA de durée nulle n'annonce pas de route par défaut, mais peut
		// annoncer des préfixes et un DNS (RDNSS) : à peine moins grave
		sev = event.High
	}
	a := newAlert(o, o.Time, d.Name(), code, sev, src.String()+"|"+mac.String())
	a.Params["router"] = src.String()
	a.Params["mac"] = mac.String()
	ev(a, "router", src.String())
	ev(a, "mac", mac.String())
	ev(a, "router_lifetime", strconv.Itoa(int(n.RouterLifetime))+" s")
	flags := []string{}
	if n.Managed {
		flags = append(flags, "M")
	}
	if n.Other {
		flags = append(flags, "O")
	}
	if len(flags) > 0 {
		ev(a, "flags", strings.Join(flags, ""))
	}
	for i := 0; i < n.NPrefixes; i++ {
		p := n.Prefixes[i]
		ev(a, "prefix", netip.PrefixFrom(netip.AddrFrom16(p.Prefix), int(p.Length)).String())
	}
	if n.HasRDNSS {
		ev(a, "rdnss", netip.AddrFrom16(n.RDNSS).String())
	}
	out.Alert(a)
}

func (d *IPv6Hostile) dhcpv6(o *Obs, out Emitter) {
	f := o.Frame
	m := o.DHCPv6
	if !m.IsServerMessage() {
		if m.MsgType == decode.DHCPv6Solicit && !d.solicited && d.mode() == netinfo.IPv6None && d.cfg.Local.IsLocal(f.Src) {
			d.solicited = true
			a := newAlert(o, o.Time, d.Name(), "ipv6_dhcpv6_solicit", event.Info, f.Src.String())
			a.Params["host"] = f.Src.String()
			ev(a, "host", f.Src.String())
			out.Alert(a)
		}
		return
	}
	src := f.Src
	sid := hex.EncodeToString(m.ServerID)
	if len(sid) > 64 {
		sid = sid[:64]
	}
	// signature mitm6 : le serveur se désigne lui-même (adresse lien-local)
	// comme serveur DNS
	selfDNS := false
	var dns []string
	for i := 0; i < m.NDNS; i++ {
		a := netip.AddrFrom16(m.DNSServers[i])
		dns = append(dns, a.String())
		if a == src || a.IsLinkLocalUnicast() {
			selfDNS = true
		}
	}
	var code string
	sev := event.Critical
	switch {
	case selfDNS:
		code = "ipv6_mitm6"
	case d.mode() == netinfo.IPv6None:
		code = "ipv6_rogue_dhcpv6"
	default:
		if d.servers[sid] {
			return
		}
		first := len(d.servers) == 0
		d.servers = bounded(d.servers, 256)
		d.servers[sid] = true
		if first {
			code, sev = "ipv6_dhcpv6_seen", event.Info
		} else {
			code, sev = "ipv6_new_dhcpv6", event.High
		}
	}
	a := newAlert(o, o.Time, d.Name(), code, sev, src.String()+"|"+sid)
	a.Params["server"] = src.String()
	a.Params["victim"] = f.Dst.String()
	ev(a, "server", src.String())
	if f.HasEth {
		ev(a, "server_mac", MACString(f.Eth.Src))
	}
	ev(a, "server_duid", sid)
	ev(a, "message", dhcpv6Name(m.MsgType))
	if len(dns) > 0 {
		ev(a, "dns_servers", strings.Join(dns, ", "))
	}
	if m.HasIAAddr {
		ev(a, "assigned", netip.AddrFrom16(m.IAAddr).String())
	}
	ev(a, "victim", f.Dst.String())
	out.Alert(a)
}

func dhcpv6Name(t uint8) string {
	switch t {
	case decode.DHCPv6Advertise:
		return "ADVERTISE"
	case decode.DHCPv6Reply:
		return "REPLY"
	case decode.DHCPv6Reconfigure:
		return "RECONFIGURE"
	}
	return "TYPE" + strconv.Itoa(int(t))
}
