package proc

import (
	"encoding/binary"
	"net/netip"
)

// Fournisseur ETW Microsoft-Windows-Kernel-Network et ses mots-clés.
const (
	KernelNetworkGUID   = "{7dd42a49-5329-4832-8dfd-43d979153a88}"
	KernelNetworkIPv4   = 0x10
	KernelNetworkIPv6   = 0x20
	DNSClientGUID       = "{1c95126e-7eea-49a9-a3fe-a378b03ddb4d}"
	DNSClientQueryEvent = 3006
)

// KernelNetEvent est un événement d'envoi/réception/connexion.
type KernelNetEvent struct {
	PID   uint32
	Proto uint8
	Src   netip.AddrPort
	Dst   netip.AddrPort
}

// ParseKernelNet décode un événement Kernel-Network. Les modèles des
// événements TCP/UDP commencent tous par :
//
//	PID u32, size u32, daddr, saddr, dport u16 (réseau), sport u16 (réseau)
//
// avec des adresses de 4 octets (IPv4) ou 16 octets (IPv6).
func ParseKernelNet(id uint16, b []byte) (KernelNetEvent, bool) {
	var e KernelNetEvent
	var alen int
	switch id {
	case 10, 11, 12, 13, 14, 15, 16: // TCPv4 send, recv, connect, disconnect, retransmit, accept, reconnect
		e.Proto, alen = 6, 4
	case 26, 27, 28, 29, 30, 31, 32: // TCPv6
		e.Proto, alen = 6, 16
	case 42, 43: // UDPv4 send/recv
		e.Proto, alen = 17, 4
	case 58, 59: // UDPv6 send/recv
		e.Proto, alen = 17, 16
	default:
		return e, false
	}
	need := 8 + 2*alen + 4
	if len(b) < need {
		return e, false
	}
	e.PID = binary.LittleEndian.Uint32(b[0:])
	d := b[8 : 8+alen]
	s := b[8+alen : 8+2*alen]
	dport := binary.BigEndian.Uint16(b[8+2*alen:])
	sport := binary.BigEndian.Uint16(b[8+2*alen+2:])
	var da, sa netip.Addr
	if alen == 4 {
		da, sa = netip.AddrFrom4([4]byte(d)), netip.AddrFrom4([4]byte(s))
	} else {
		da, sa = netip.AddrFrom16([16]byte(d)), netip.AddrFrom16([16]byte(s))
	}
	e.Dst = netip.AddrPortFrom(da, dport)
	e.Src = netip.AddrPortFrom(sa, sport)
	return e, true
}

// Feed enregistre un événement dans le cache : le côté local est celui
// dont l'adresse appartient au poste (isLocal), à défaut la source.
func (c *Cache) Feed(e KernelNetEvent, isLocal func(netip.Addr) bool) {
	local, remote := e.Src, e.Dst
	if isLocal != nil && !isLocal(e.Src.Addr()) && isLocal(e.Dst.Addr()) {
		local, remote = e.Dst, e.Src
	}
	c.Add(e.Proto, local, remote, e.PID)
}

// UTF16String lit une chaîne UTF-16LE terminée par un zéro au début de b.
func UTF16String(b []byte) string {
	var r []rune
	for i := 0; i+1 < len(b); i += 2 {
		c := binary.LittleEndian.Uint16(b[i:])
		if c == 0 {
			break
		}
		r = append(r, rune(c)) // les noms DNS sont ASCII
	}
	return string(r)
}
