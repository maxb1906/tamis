//go:build !windows

package netinfo

import (
	"bufio"
	"encoding/hex"
	"net"
	"net/netip"
	"os"
	"strings"
)

// Gather lit la configuration locale. Hors Windows (devbox), elle lit /proc
// quand c'est possible ; la capture live n'y est de toute façon pas prise
// en charge.
func Gather() (*Snapshot, error) {
	s := New()
	s.Known = true
	ifs, err := net.Interfaces()
	if err != nil {
		return s, err
	}
	for _, ifc := range ifs {
		if len(ifc.HardwareAddr) == 6 {
			var m MAC
			copy(m[:], ifc.HardwareAddr)
			s.MACs = append(s.MACs, m)
		}
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			if p, err := netip.ParsePrefix(a.String()); err == nil {
				s.Addrs = append(s.Addrs, p.Addr())
			}
		}
	}
	if f, err := os.Open("/proc/net/arp"); err == nil {
		sc := bufio.NewScanner(f)
		sc.Scan()
		for sc.Scan() {
			fl := strings.Fields(sc.Text())
			if len(fl) >= 4 {
				ip, e1 := netip.ParseAddr(fl[0])
				m, e2 := ParseMAC(fl[3])
				if e1 == nil && e2 == nil && !m.IsZero() {
					s.ARP[ip] = m
				}
			}
		}
		f.Close()
	}
	if f, err := os.Open("/proc/net/route"); err == nil {
		sc := bufio.NewScanner(f)
		sc.Scan()
		for sc.Scan() {
			fl := strings.Fields(sc.Text())
			if len(fl) >= 3 && fl[1] == "00000000" {
				if b, err := hex.DecodeString(fl[2]); err == nil && len(b) == 4 {
					s.Gateways = append(s.Gateways, netip.AddrFrom4([4]byte{b[3], b[2], b[1], b[0]}))
				}
			}
		}
		f.Close()
	}
	s.IPv6Mode = IPv6None
	if f, err := os.Open("/proc/net/ipv6_route"); err == nil {
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			fl := strings.Fields(sc.Text())
			if len(fl) >= 5 && fl[0] == strings.Repeat("0", 32) && fl[1] == "00" && fl[4] != strings.Repeat("0", 32) {
				if b, err := hex.DecodeString(fl[4]); err == nil && len(b) == 16 {
					s.Gateways6 = append(s.Gateways6, netip.AddrFrom16([16]byte(b)))
					s.IPv6Mode = IPv6Present
				}
			}
		}
		f.Close()
	} else {
		s.IPv6Mode = IPv6Unknown
	}
	return s, nil
}
