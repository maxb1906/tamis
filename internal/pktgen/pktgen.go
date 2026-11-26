// Package pktgen fabrique des trames réseau valides (sommes de contrôle
// comprises) pour les tests et pour générer le corpus testdata/pcap. Il
// n'est jamais utilisé par le binaire en production.
package pktgen

import (
	"encoding/binary"
	"net/netip"
	"strings"
)

// MAC est une adresse Ethernet.
type MAC [6]byte

// Adresses de groupe utiles.
var (
	Broadcast = MAC{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
	Zero      = MAC{}
)

// MulticastMAC renvoie l'adresse Ethernet de groupe associée à une IP de
// multidiffusion (01:00:5e pour IPv4, 33:33 pour IPv6).
func MulticastMAC(ip netip.Addr) MAC {
	if ip.Is4() {
		b := ip.As4()
		return MAC{0x01, 0x00, 0x5e, b[1] & 0x7f, b[2], b[3]}
	}
	b := ip.As16()
	return MAC{0x33, 0x33, b[12], b[13], b[14], b[15]}
}

// Ether construit une trame Ethernet II.
func Ether(src, dst MAC, etype uint16, payload []byte) []byte {
	b := make([]byte, 14, 14+len(payload))
	copy(b[0:6], dst[:])
	copy(b[6:12], src[:])
	binary.BigEndian.PutUint16(b[12:14], etype)
	b = append(b, payload...)
	for len(b) < 60 { // bourrage minimal Ethernet
		b = append(b, 0)
	}
	return b
}

// EtherVLAN construit une trame étiquetée 802.1Q.
func EtherVLAN(src, dst MAC, vlan uint16, etype uint16, payload []byte) []byte {
	b := make([]byte, 18, 18+len(payload))
	copy(b[0:6], dst[:])
	copy(b[6:12], src[:])
	binary.BigEndian.PutUint16(b[12:14], 0x8100)
	binary.BigEndian.PutUint16(b[14:16], vlan&0x0fff)
	binary.BigEndian.PutUint16(b[16:18], etype)
	return append(b, payload...)
}

// ARP construit un paquet ARP Ethernet/IPv4.
func ARP(op uint16, sha MAC, spa netip.Addr, tha MAC, tpa netip.Addr) []byte {
	b := make([]byte, 28)
	binary.BigEndian.PutUint16(b[0:2], 1)
	binary.BigEndian.PutUint16(b[2:4], 0x0800)
	b[4], b[5] = 6, 4
	binary.BigEndian.PutUint16(b[6:8], op)
	s4, t4 := spa.As4(), tpa.As4()
	copy(b[8:14], sha[:])
	copy(b[14:18], s4[:])
	copy(b[18:24], tha[:])
	copy(b[24:28], t4[:])
	return b
}

func checksum(parts ...[]byte) uint16 {
	var sum uint32
	for _, p := range parts {
		for i := 0; i+1 < len(p); i += 2 {
			sum += uint32(p[i])<<8 | uint32(p[i+1])
		}
		if len(p)%2 == 1 {
			sum += uint32(p[len(p)-1]) << 8
		}
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}

// IPv4 construit un paquet IPv4 (sans options).
func IPv4(src, dst netip.Addr, proto, ttl uint8, id uint16, payload []byte) []byte {
	return IPv4Frag(src, dst, proto, ttl, id, 0, false, payload)
}

// IPv4Frag construit un fragment IPv4 (offset en octets, multiple de 8).
func IPv4Frag(src, dst netip.Addr, proto, ttl uint8, id uint16, offset int, more bool, payload []byte) []byte {
	b := make([]byte, 20, 20+len(payload))
	b[0] = 0x45
	binary.BigEndian.PutUint16(b[2:4], uint16(20+len(payload)))
	binary.BigEndian.PutUint16(b[4:6], id)
	ff := uint16(offset/8) & 0x1fff
	if more {
		ff |= 0x2000
	}
	binary.BigEndian.PutUint16(b[6:8], ff)
	b[8] = ttl
	b[9] = proto
	s, d := src.As4(), dst.As4()
	copy(b[12:16], s[:])
	copy(b[16:20], d[:])
	binary.BigEndian.PutUint16(b[10:12], checksum(b))
	return append(b, payload...)
}

// IPv6 construit un paquet IPv6 sans extension.
func IPv6(src, dst netip.Addr, nh, hop uint8, payload []byte) []byte {
	b := make([]byte, 40, 40+len(payload))
	b[0] = 0x60
	binary.BigEndian.PutUint16(b[4:6], uint16(len(payload)))
	b[6] = nh
	b[7] = hop
	s, d := src.As16(), dst.As16()
	copy(b[8:24], s[:])
	copy(b[24:40], d[:])
	return append(b, payload...)
}

// IPv6Ext préfixe payload d'un en-tête d'extension générique (Hop-by-Hop,
// Destination Options…) de 8 octets.
func IPv6Ext(next uint8, payload []byte) []byte {
	b := []byte{next, 0, 1, 4, 0, 0, 0, 0} // PadN
	return append(b, payload...)
}

// IPv6FragHdr préfixe payload d'un en-tête Fragment.
func IPv6FragHdr(next uint8, offset int, more bool, id uint32, payload []byte) []byte {
	b := make([]byte, 8, 8+len(payload))
	b[0] = next
	fo := uint16(offset/8) << 3
	if more {
		fo |= 1
	}
	binary.BigEndian.PutUint16(b[2:4], fo)
	binary.BigEndian.PutUint32(b[4:8], id)
	return append(b, payload...)
}

func pseudo(src, dst netip.Addr, proto uint8, l int) []byte {
	if src.Is4() {
		p := make([]byte, 12)
		s, d := src.As4(), dst.As4()
		copy(p[0:4], s[:])
		copy(p[4:8], d[:])
		p[9] = proto
		binary.BigEndian.PutUint16(p[10:12], uint16(l))
		return p
	}
	p := make([]byte, 40)
	s, d := src.As16(), dst.As16()
	copy(p[0:16], s[:])
	copy(p[16:32], d[:])
	binary.BigEndian.PutUint32(p[32:36], uint32(l))
	p[39] = proto
	return p
}

// UDP construit un datagramme UDP avec somme de contrôle.
func UDP(src, dst netip.Addr, sport, dport uint16, payload []byte) []byte {
	b := make([]byte, 8, 8+len(payload))
	binary.BigEndian.PutUint16(b[0:2], sport)
	binary.BigEndian.PutUint16(b[2:4], dport)
	binary.BigEndian.PutUint16(b[4:6], uint16(8+len(payload)))
	b = append(b, payload...)
	cs := checksum(pseudo(src, dst, 17, len(b)), b)
	if cs == 0 {
		cs = 0xffff
	}
	binary.BigEndian.PutUint16(b[6:8], cs)
	return b
}

// Drapeaux TCP.
const (
	FIN = 0x01
	SYN = 0x02
	RST = 0x04
	PSH = 0x08
	ACK = 0x10
)

// TCP construit un segment TCP avec somme de contrôle.
func TCP(src, dst netip.Addr, sport, dport uint16, seq, ack uint32, flags uint8, payload []byte) []byte {
	b := make([]byte, 20, 20+len(payload))
	binary.BigEndian.PutUint16(b[0:2], sport)
	binary.BigEndian.PutUint16(b[2:4], dport)
	binary.BigEndian.PutUint32(b[4:8], seq)
	binary.BigEndian.PutUint32(b[8:12], ack)
	b[12] = 5 << 4
	b[13] = flags
	binary.BigEndian.PutUint16(b[14:16], 64240)
	b = append(b, payload...)
	binary.BigEndian.PutUint16(b[16:18], checksum(pseudo(src, dst, 6, len(b)), b))
	return b
}

// ICMPv6 construit un message ICMPv6 avec somme de contrôle.
func ICMPv6(src, dst netip.Addr, typ, code uint8, body []byte) []byte {
	b := make([]byte, 4, 4+len(body))
	b[0], b[1] = typ, code
	b = append(b, body...)
	binary.BigEndian.PutUint16(b[2:4], checksum(pseudo(src, dst, 58, len(b)), b))
	return b
}

// Host décrit une machine du scénario.
type Host struct {
	MAC MAC
	IP4 netip.Addr
	IP6 netip.Addr // adresse lien-local
}

// UDP4 construit une trame Ethernet/IPv4/UDP de a vers dst.
func (a Host) UDP4(dstMAC MAC, dst netip.Addr, sport, dport uint16, payload []byte) []byte {
	return Ether(a.MAC, dstMAC, 0x0800, IPv4(a.IP4, dst, 17, 64, 1, UDP(a.IP4, dst, sport, dport, payload)))
}

// UDP6 construit une trame Ethernet/IPv6/UDP depuis l'adresse lien-local de a.
func (a Host) UDP6(dstMAC MAC, dst netip.Addr, sport, dport uint16, payload []byte) []byte {
	return Ether(a.MAC, dstMAC, 0x86dd, IPv6(a.IP6, dst, 17, 255, UDP(a.IP6, dst, sport, dport, payload)))
}

// TCP4 construit une trame Ethernet/IPv4/TCP.
func (a Host) TCP4(dstMAC MAC, dst netip.Addr, sport, dport uint16, seq, ack uint32, flags uint8, payload []byte) []byte {
	return Ether(a.MAC, dstMAC, 0x0800, IPv4(a.IP4, dst, 6, 128, 1, TCP(a.IP4, dst, sport, dport, seq, ack, flags, payload)))
}

// ICMP6 construit une trame Ethernet/IPv6/ICMPv6.
func (a Host) ICMP6(dstMAC MAC, dst netip.Addr, typ, code uint8, body []byte) []byte {
	return Ether(a.MAC, dstMAC, 0x86dd, IPv6(a.IP6, dst, 58, 255, ICMPv6(a.IP6, dst, typ, code, body)))
}

// ---------------------------------------------------------------- DNS

// Question est une question DNS.
type Question struct {
	Name        string
	Type, Class uint16
}

// RR est un enregistrement DNS (Data déjà encodée).
type RR struct {
	Name        string
	Type, Class uint16
	TTL         uint32
	Data        []byte
}

// DNSMsg est un message DNS à encoder.
type DNSMsg struct {
	ID        uint16
	Flags     uint16
	Questions []Question
	Answers   []RR
	Authority []RR
	Extra     []RR
	Compress  bool // nom des réponses = pointeur vers la première question
}

// Drapeaux DNS courants.
const (
	FlagQR = 0x8000
	FlagAA = 0x0400
	FlagRD = 0x0100
	FlagRA = 0x0080
)

// EncodeName encode un nom en labels DNS.
func EncodeName(name string) []byte {
	var b []byte
	name = strings.TrimSuffix(name, ".")
	if name != "" {
		for _, l := range strings.Split(name, ".") {
			b = append(b, byte(len(l)))
			b = append(b, l...)
		}
	}
	return append(b, 0)
}

// Bytes encode le message.
func (m DNSMsg) Bytes() []byte {
	b := make([]byte, 12)
	binary.BigEndian.PutUint16(b[0:2], m.ID)
	binary.BigEndian.PutUint16(b[2:4], m.Flags)
	binary.BigEndian.PutUint16(b[4:6], uint16(len(m.Questions)))
	binary.BigEndian.PutUint16(b[6:8], uint16(len(m.Answers)))
	binary.BigEndian.PutUint16(b[8:10], uint16(len(m.Authority)))
	binary.BigEndian.PutUint16(b[10:12], uint16(len(m.Extra)))
	for _, q := range m.Questions {
		b = append(b, EncodeName(q.Name)...)
		b = binary.BigEndian.AppendUint16(b, q.Type)
		b = binary.BigEndian.AppendUint16(b, q.Class)
	}
	first := ""
	if len(m.Questions) > 0 {
		first = m.Questions[0].Name
	}
	for _, sec := range [][]RR{m.Answers, m.Authority, m.Extra} {
		for _, r := range sec {
			if m.Compress && r.Name == first {
				b = append(b, 0xc0, 0x0c)
			} else {
				b = append(b, EncodeName(r.Name)...)
			}
			b = binary.BigEndian.AppendUint16(b, r.Type)
			b = binary.BigEndian.AppendUint16(b, r.Class)
			b = binary.BigEndian.AppendUint32(b, r.TTL)
			b = binary.BigEndian.AppendUint16(b, uint16(len(r.Data)))
			b = append(b, r.Data...)
		}
	}
	return b
}

// A renvoie un RDATA de type A.
func A(ip netip.Addr) []byte { a := ip.As4(); return a[:] }

// AAAA renvoie un RDATA de type AAAA.
func AAAA(ip netip.Addr) []byte { a := ip.As16(); return a[:] }

// NetBIOSEncode encode un nom NetBIOS (15 caractères + suffixe) en
// « first-level encoding ».
func NetBIOSEncode(name string, suffix byte) string {
	n := []byte(strings.ToUpper(name))
	if len(n) > 15 {
		n = n[:15]
	}
	for len(n) < 15 {
		n = append(n, ' ')
	}
	n = append(n, suffix)
	out := make([]byte, 0, 32)
	for _, c := range n {
		out = append(out, 'A'+c>>4, 'A'+c&0xf)
	}
	return string(out)
}

// NBRecord renvoie un RDATA NB (drapeaux + IPv4).
func NBRecord(ip netip.Addr) []byte {
	a := ip.As4()
	return []byte{0, 0, a[0], a[1], a[2], a[3]}
}
