package netinfo

import (
	"net/netip"

	"github.com/maxb1906/tamis/internal/winnet"
)

// Gather lit la configuration locale de Windows : adresses et MAC des
// adaptateurs actifs, passerelles par défaut (IPv4/IPv6), résolveurs, et
// table ARP du système (GetIpNetTable2) qui sert de référence au détecteur
// ARP. Sans route IPv6 par défaut, le réseau est considéré IPv4 seul : tout
// RA ou serveur DHCPv6 y est alors suspect.
func Gather() (*Snapshot, error) {
	s := New()
	s.Known = true
	ads, err := winnet.Adapters()
	if err != nil {
		return s, err
	}
	for _, a := range ads {
		if a.Loopback {
			continue
		}
		s.Addrs = append(s.Addrs, a.Addrs...)
		if a.HasMAC {
			s.MACs = append(s.MACs, MAC(a.MAC))
		}
		s.DNS = append(s.DNS, a.DNS...)
	}
	v4, v6, err := winnet.DefaultGateways()
	if err == nil {
		s.Gateways = uniq(v4)
		s.Gateways6 = uniq(v6)
	}
	s.IPv6Mode = IPv6None
	if len(s.Gateways6) > 0 {
		s.IPv6Mode = IPv6Present
	}
	if n, err := winnet.Neighbors(); err == nil {
		for ip, m := range n {
			if ip.Is4() {
				s.ARP[ip] = MAC(m)
			}
		}
	}
	return s, nil
}

func uniq(in []netip.Addr) []netip.Addr {
	seen := map[netip.Addr]bool{}
	var out []netip.Addr
	for _, a := range in {
		if !seen[a] {
			seen[a] = true
			out = append(out, a)
		}
	}
	return out
}
