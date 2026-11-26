package detect

import (
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/maxb1906/tamis/internal/decode"
	"github.com/maxb1906/tamis/internal/event"
	"github.com/maxb1906/tamis/internal/netinfo"
)

// ARP détecte l'empoisonnement de cache ARP : changement d'association
// IP↔MAC (surtout pour la passerelle), MAC qui revendique plusieurs IP,
// réponses non sollicitées en rafale, ARP gratuit répété. La référence est
// la table ARP du système prise au démarrage, complétée par l'observation.
type ARP struct {
	cfg     Config
	table   map[netip.Addr]*arpEntry
	pending map[[2]netip.Addr]time.Time // (demandeur, cible) → heure de la requête
	claims  map[netinfo.MAC]map[netip.Addr]bool
	unsol   map[netinfo.MAC]*window
	garp    map[netinfo.MAC]*window
	seen    map[netinfo.MAC]time.Time // dernière trame émise par chaque MAC
	gwMACs  map[netinfo.MAC]bool
}

type arpEntry struct {
	mac      netinfo.MAC
	baseline bool
	since    time.Time
}

const (
	arpRequestTTL  = 5 * time.Second
	arpActiveSince = 60 * time.Second
	arpMaxEntries  = 8192
)

// NewARP crée le détecteur et charge la table de référence.
func NewARP(cfg Config) *ARP {
	d := &ARP{
		cfg:     cfg,
		table:   map[netip.Addr]*arpEntry{},
		pending: map[[2]netip.Addr]time.Time{},
		claims:  map[netinfo.MAC]map[netip.Addr]bool{},
		unsol:   map[netinfo.MAC]*window{},
		garp:    map[netinfo.MAC]*window{},
		seen:    map[netinfo.MAC]time.Time{},
		gwMACs:  map[netinfo.MAC]bool{},
	}
	if cfg.Local != nil {
		for ip, mac := range cfg.Local.ARP {
			d.table[ip] = &arpEntry{mac: mac, baseline: true}
			if cfg.Local.IsGateway(ip) {
				d.gwMACs[mac] = true
			}
		}
	}
	return d
}

func (d *ARP) Name() string { return "arp" }
func (d *ARP) Layer2() bool { return true }

// failoverMAC reconnaît les MAC virtuelles VRRP et HSRP, et la liste blanche.
func (d *ARP) failoverMAC(m netinfo.MAC) bool {
	if m[0] == 0x00 && m[1] == 0x00 && m[2] == 0x5e && m[3] == 0x00 && (m[4] == 0x01 || m[4] == 0x02) {
		return true // VRRP IPv4/IPv6
	}
	if m[0] == 0x00 && m[1] == 0x00 && m[2] == 0x0c && m[3] == 0x07 && m[4] == 0xac {
		return true // HSRP v1
	}
	if m[0] == 0x00 && m[1] == 0x00 && m[2] == 0x0c && m[3] == 0x9f && m[4]&0xf0 == 0xf0 {
		return true // HSRP v2
	}
	for _, w := range d.cfg.ARPWhitelist {
		if w == m {
			return true
		}
	}
	return false
}

func (d *ARP) Observe(o *Obs, out Emitter) {
	f := o.Frame
	if f.HasEth {
		d.seen = bounded(d.seen, arpMaxEntries)
		d.seen[netinfo.MAC(f.Eth.Src)] = o.Time
	}
	if !f.HasARP {
		return
	}
	a := &f.ARP
	spa := addrOf(a.SenderIP)
	tpa := addrOf(a.TargetIP)
	sha := netinfo.MAC(a.SenderMAC)
	if !spa.IsValid() || spa.IsUnspecified() || sha.IsZero() {
		return // sonde ARP (RFC 5227) : pas d'association annoncée
	}
	gratuitous := a.IsGratuitous()

	if a.Op == decode.ARPRequest && !gratuitous {
		d.pending = bounded(d.pending, arpMaxEntries)
		d.pending[[2]netip.Addr{spa, tpa}] = o.Time
	}

	// 1. changement d'association IP → MAC
	if e := d.table[spa]; e != nil && e.mac != sha {
		d.changed(o, out, spa, e, sha)
	} else if e == nil {
		d.table = bounded(d.table, arpMaxEntries)
		d.table[spa] = &arpEntry{mac: sha, since: o.Time}
	}

	// 2. une MAC qui revendique plusieurs IP
	if a.Op == decode.ARPReply || gratuitous {
		set := d.claims[sha]
		if set == nil {
			d.claims = bounded(d.claims, arpMaxEntries)
			set = map[netip.Addr]bool{}
			d.claims[sha] = set
		}
		if len(set) < 64 {
			set[spa] = true
		}
		if len(set) >= 3 && !d.gwMACs[sha] && !d.cfg.Local.IsLocalMAC(sha) && !d.failoverMAC(sha) {
			ips := make([]string, 0, len(set))
			gw := false
			for ip := range set {
				ips = append(ips, ip.String())
				gw = gw || d.cfg.Local.IsGateway(ip)
			}
			sort.Strings(ips)
			sev := event.High
			if gw {
				sev = event.Critical
			}
			al := newAlert(o, o.Time, d.Name(), "arp_mac_multi_ip", sev, sha.String())
			al.Params["mac"] = sha.String()
			al.Params["count"] = strconv.Itoa(len(set))
			ev(al, "mac", sha.String())
			ev(al, "ips", strings.Join(ips, ", "))
			out.Alert(al)
		}
	}

	// 3. réponses non sollicitées en rafale
	if a.Op == decode.ARPReply && !gratuitous {
		key := [2]netip.Addr{tpa, spa}
		if t, ok := d.pending[key]; ok && o.Time.Sub(t) <= arpRequestTTL {
			delete(d.pending, key)
		} else {
			w := d.unsol[sha]
			if w == nil {
				d.unsol = bounded(d.unsol, arpMaxEntries)
				w = &window{}
				d.unsol[sha] = w
			}
			if n := w.add(o.Time, 30*time.Second); n >= d.cfg.ARPUnsolicitedBurst {
				sev := event.High
				if d.cfg.Local.IsGateway(spa) {
					sev = event.Critical
				}
				al := newAlert(o, o.Time, d.Name(), "arp_unsolicited", sev, sha.String()+"|"+spa.String())
				al.Params["mac"] = sha.String()
				al.Params["ip"] = spa.String()
				al.Params["count"] = strconv.Itoa(n)
				ev(al, "mac", sha.String())
				ev(al, "claimed_ip", spa.String())
				ev(al, "target", tpa.String()+" ("+MACString(a.TargetMAC)+")")
				ev(al, "replies_30s", strconv.Itoa(n))
				out.Alert(al)
			}
		}
	}

	// 4. ARP gratuit répété
	if gratuitous {
		w := d.garp[sha]
		if w == nil {
			d.garp = bounded(d.garp, arpMaxEntries)
			w = &window{}
			d.garp[sha] = w
		}
		if n := w.add(o.Time, 60*time.Second); n >= d.cfg.ARPGratuitousBurst {
			al := newAlert(o, o.Time, d.Name(), "arp_gratuitous_flood", event.Medium, sha.String())
			al.Params["mac"] = sha.String()
			al.Params["ip"] = spa.String()
			al.Params["count"] = strconv.Itoa(n)
			ev(al, "mac", sha.String())
			ev(al, "ip", spa.String())
			ev(al, "gratuitous_60s", strconv.Itoa(n))
			out.Alert(al)
		}
	}
}

func (d *ARP) changed(o *Obs, out Emitter, ip netip.Addr, e *arpEntry, newMAC netinfo.MAC) {
	old := e.mac
	gw := d.cfg.Local.IsGateway(ip) || d.gwMACs[old]
	failover := d.failoverMAC(old) || d.failoverMAC(newMAC)
	// L'ancienne MAC est-elle toujours active ? Si oui, deux machines
	// revendiquent la même IP : c'est la signature d'un empoisonnement. Si
	// elle s'est tue, c'est plus probablement un remplacement de matériel.
	lastOld, seenOld := d.seen[old]
	active := seenOld && o.Time.Sub(lastOld) <= arpActiveSince
	sev := event.High
	switch {
	case failover:
		sev = event.Info
	case gw && (active || e.baseline):
		sev = event.Critical
	case gw:
		sev = event.High
	case !active:
		sev = event.Medium
	}
	code := "arp_ip_changed"
	if gw {
		code = "arp_gateway_changed"
	}
	al := newAlert(o, o.Time, d.Name(), code, sev, ip.String()+"|"+old.String()+"|"+newMAC.String())
	al.Params["ip"] = ip.String()
	al.Params["old"] = old.String()
	al.Params["new"] = newMAC.String()
	ev(al, "ip", ip.String())
	ev(al, "old_mac", old.String())
	ev(al, "new_mac", newMAC.String())
	if e.baseline {
		ev(al, "reference", "@arp_ref_system")
	} else {
		ev(al, "reference", "@arp_ref_observed")
	}
	if active {
		ev(al, "old_mac_active", "@yes")
	}
	if failover {
		ev(al, "failover", "VRRP/HSRP")
	}
	out.Alert(al)
	// On garde l'association de référence d'origine : les annonces
	// suivantes de l'usurpateur continueront d'être signalées (dédoublonnées
	// par clé) et un retour à la MAC légitime ne déclenche rien.
	if !e.baseline && !active {
		e.mac = newMAC
		e.since = o.Time
	}
}

func (d *ARP) Tick(now time.Time, _ Emitter) {
	for k, t := range d.pending {
		if now.Sub(t) > arpRequestTTL {
			delete(d.pending, k)
		}
	}
}
