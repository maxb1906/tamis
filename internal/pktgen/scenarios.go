package pktgen

import (
	"fmt"
	"net/netip"
	"sort"
	"time"

	"github.com/maxb1906/tamis/internal/netinfo"
)

// Frame est une trame horodatée d'un scénario.
type Frame struct {
	T    time.Time
	Data []byte
}

// Scenario est une capture synthétique de référence (testdata/pcap).
type Scenario struct {
	Name        string
	Description string
	Frames      []Frame
	// Local est la configuration de référence à fournir au rejeu (ce que
	// Tamis lirait sur le poste en capture live).
	Local *netinfo.Snapshot
}

// Acteurs communs à tous les scénarios.
var (
	Base = time.Date(2026, 11, 26, 10, 0, 0, 0, time.UTC)

	Victim = Host{MAC: MAC{0x00, 0x11, 0x22, 0x33, 0x44, 0x55},
		IP4: netip.MustParseAddr("192.168.1.50"), IP6: netip.MustParseAddr("fe80::211:22ff:fe33:4455")}
	Gateway = Host{MAC: MAC{0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb},
		IP4: netip.MustParseAddr("192.168.1.1"), IP6: netip.MustParseAddr("fe80::1")}
	Attacker = Host{MAC: MAC{0xde, 0xad, 0xbe, 0xef, 0x00, 0x01},
		IP4: netip.MustParseAddr("192.168.1.66"), IP6: netip.MustParseAddr("fe80::dead:beef")}
	Peer = Host{MAC: MAC{0x00, 0x24, 0x81, 0x10, 0x20, 0x30},
		IP4: netip.MustParseAddr("192.168.1.20"), IP6: netip.MustParseAddr("fe80::224:81ff:fe10:2030")}
	Printer = Host{MAC: MAC{0x00, 0x80, 0x77, 0xaa, 0xbb, 0xcc},
		IP4: netip.MustParseAddr("192.168.1.30"), IP6: netip.MustParseAddr("fe80::280:77ff:feaa:bbcc")}

	Resolver = netip.MustParseAddr("192.168.1.1")

	llmnr4 = netip.MustParseAddr("224.0.0.252")
	mdns4  = netip.MustParseAddr("224.0.0.251")
	ssdp4  = netip.MustParseAddr("239.255.255.250")
	bcast4 = netip.MustParseAddr("192.168.1.255")
	all6   = netip.MustParseAddr("ff02::1")
	dhcp6m = netip.MustParseAddr("ff02::1:2")
)

// VictimLocal renvoie la configuration du poste « victime » : son adresse,
// sa passerelle et la table ARP système de référence.
func VictimLocal(ipv6 string) *netinfo.Snapshot {
	s := netinfo.New()
	s.Known = true
	s.Addrs = []netip.Addr{Victim.IP4, Victim.IP6}
	s.MACs = []netinfo.MAC{netinfo.MAC(Victim.MAC)}
	s.Gateways = []netip.Addr{Gateway.IP4}
	s.DNS = []netip.Addr{Resolver}
	s.ARP[Gateway.IP4] = netinfo.MAC(Gateway.MAC)
	s.IPv6Mode = ipv6
	if ipv6 == netinfo.IPv6Present {
		s.Gateways6 = []netip.Addr{Gateway.IP6}
	}
	return s
}

type builder struct {
	frames []Frame
	t      time.Time
	ipid   uint16
}

func (b *builder) at(d time.Duration) *builder { b.t = Base.Add(d); return b }
func (b *builder) add(data []byte) {
	b.frames = append(b.frames, Frame{T: b.t, Data: data})
	b.t = b.t.Add(time.Millisecond)
}

// tcpSession ajoute une connexion TCP complète : poignée de main, segments
// client (découpés en morceaux de mss octets), segments serveur, FIN.
func (b *builder) tcpSession(c, s Host, sip netip.Addr, smac MAC, sport, dport uint16, client, server []byte, mss int) {
	cseq, sseq := uint32(1000), uint32(5000)
	b.add(c.TCP4(smac, sip, sport, dport, cseq, 0, SYN, nil))
	b.add(Ether(smac, c.MAC, 0x0800, IPv4(sip, c.IP4, 6, 56, 1, TCP(sip, c.IP4, dport, sport, sseq, cseq+1, SYN|ACK, nil))))
	cseq++
	sseq++
	b.add(c.TCP4(smac, sip, sport, dport, cseq, sseq, ACK, nil))
	for _, seg := range Segments(client, mss) {
		b.add(c.TCP4(smac, sip, sport, dport, cseq, sseq, PSH|ACK, seg))
		cseq += uint32(len(seg))
	}
	for _, seg := range Segments(server, mss) {
		b.add(Ether(smac, c.MAC, 0x0800, IPv4(sip, c.IP4, 6, 56, 1, TCP(sip, c.IP4, dport, sport, sseq, cseq, PSH|ACK, seg))))
		sseq += uint32(len(seg))
	}
	b.add(c.TCP4(smac, sip, sport, dport, cseq, sseq, FIN|ACK, nil))
	b.add(Ether(smac, c.MAC, 0x0800, IPv4(sip, c.IP4, 6, 56, 1, TCP(sip, c.IP4, dport, sport, sseq, cseq+1, FIN|ACK, nil))))
}

// dnsLookup ajoute une requête du poste vers le résolveur et sa réponse.
func (b *builder) dnsLookup(id uint16, name string, answer netip.Addr, rcode uint16) {
	q := DNSMsg{ID: id, Flags: FlagRD, Questions: []Question{{name, 1, 1}}}
	b.add(Victim.UDP4(Gateway.MAC, Resolver, 50000+id%10000, 53, q.Bytes()))
	r := DNSMsg{ID: id, Flags: FlagQR | FlagRD | FlagRA | rcode, Questions: q.Questions, Compress: true}
	if answer.IsValid() {
		r.Answers = []RR{{name, 1, 1, 300, A(answer)}}
	}
	b.add(Ether(Gateway.MAC, Victim.MAC, 0x0800, IPv4(Resolver, Victim.IP4, 17, 64, 1, UDP(Resolver, Victim.IP4, 53, 50000+id%10000, r.Bytes()))))
}

func (b *builder) arpExchange(asker, owner Host) {
	b.add(Ether(asker.MAC, Broadcast, 0x0806, ARP(1, asker.MAC, asker.IP4, Zero, owner.IP4)))
	b.add(Ether(owner.MAC, asker.MAC, 0x0806, ARP(2, owner.MAC, owner.IP4, asker.MAC, asker.IP4)))
}

func modernHello(sni string) Hello { return ChromeLikeHello(sni) }

func modernServer() Hello {
	return Hello{Version: 0x0303, Cipher: 0x1301, SupportedVersions: []uint16{0x0304}}
}

// Scenarios renvoie le corpus complet, dans un ordre stable.
func Scenarios() []Scenario {
	all := []Scenario{
		arpSpoof(), responder(), mitm6(), tlsLegacy(), dnsVolume(), ipv6Frag(), noisy(), healthy(),
	}
	for _, s := range all {
		sort.SliceStable(s.Frames, func(i, j int) bool { return s.Frames[i].T.Before(s.Frames[j].T) })
	}
	return all
}

// ---------------------------------------------------------------- ARP

func arpSpoof() Scenario {
	b := &builder{}
	b.at(0)
	b.arpExchange(Victim, Gateway)
	b.arpExchange(Gateway, Victim)
	// arpspoof : réponses non sollicitées toutes les 2 s, dans les deux sens
	for i := 0; i < 15; i++ {
		b.at(time.Duration(2+2*i) * time.Second)
		b.add(Ether(Attacker.MAC, Victim.MAC, 0x0806, ARP(2, Attacker.MAC, Gateway.IP4, Victim.MAC, Victim.IP4)))
		b.add(Ether(Attacker.MAC, Gateway.MAC, 0x0806, ARP(2, Attacker.MAC, Victim.IP4, Gateway.MAC, Gateway.IP4)))
		// la vraie passerelle reste active (trafic DNS)
		b.dnsLookup(uint16(100+i), fmt.Sprintf("site%d.example.com", i), netip.MustParseAddr("203.0.113.5"), 0)
	}
	return Scenario{Name: "arp-spoof", Description: "arpspoof : empoisonnement ARP de la passerelle (réponses non sollicitées toutes les 2 s)",
		Frames: b.frames, Local: VictimLocal(netinfo.IPv6Unknown)}
}

// ---------------------------------------------------------------- Responder

func responder() Scenario {
	b := &builder{}
	b.at(0)
	// 1. le DNS ne connaît pas « printr »
	b.dnsLookup(7, "printr.corp.example", netip.Addr{}, 3)
	// 2. LLMNR : le poste demande wpad, puis printr, filesrv, sharepoint
	names := []string{"wpad", "printr", "filesrv", "sharepoint"}
	for i, n := range names {
		b.at(time.Duration(1+i) * time.Second)
		q := DNSMsg{ID: uint16(0x1000 + i), Questions: []Question{{n, 1, 1}}}
		b.add(Ether(Victim.MAC, MulticastMAC(llmnr4), 0x0800, IPv4(Victim.IP4, llmnr4, 17, 1, 1, UDP(Victim.IP4, llmnr4, uint16(55000+i), 5355, q.Bytes()))))
		r := DNSMsg{ID: q.ID, Flags: FlagQR, Questions: q.Questions, Compress: true,
			Answers: []RR{{n, 1, 1, 30, A(Attacker.IP4)}}}
		b.add(Attacker.UDP4(Victim.MAC, Victim.IP4, 5355, uint16(55000+i), r.Bytes()))
	}
	// 3. NBT-NS : le poste diffuse une requête pour FILESRV, l'attaquant répond
	b.at(6 * time.Second)
	nb := NetBIOSEncode("FILESRV", 0x20)
	q := DNSMsg{ID: 0x2222, Flags: 0x0110, Questions: []Question{{nb, 0x20, 1}}}
	b.add(Victim.UDP4(Broadcast, bcast4, 137, 137, q.Bytes()))
	r := DNSMsg{ID: 0x2222, Flags: 0x8500, Answers: []RR{{nb, 0x20, 1, 165, NBRecord(Attacker.IP4)}}}
	b.add(Attacker.UDP4(Victim.MAC, Victim.IP4, 137, 137, r.Bytes()))
	return Scenario{Name: "responder", Description: "Responder : réponses LLMNR et NBT-NS à des noms inexistants (wpad, fautes de frappe)",
		Frames: b.frames, Local: VictimLocal(netinfo.IPv6Unknown)}
}

// ---------------------------------------------------------------- mitm6

func mitm6() Scenario {
	b := &builder{}
	b.at(0)
	// le poste Windows sollicite une configuration DHCPv6 (comportement par défaut)
	sol := DHCPv6(1, 0x0a0b0c, DUID(Victim.MAC), nil, nil, netip.Addr{})
	b.add(Victim.UDP6(MulticastMAC(dhcp6m), dhcp6m, 546, 547, sol))
	// mitm6 répond, et se désigne comme serveur DNS
	b.at(200 * time.Millisecond)
	adv := DHCPv6(2, 0x0a0b0c, DUID(Victim.MAC), DUID(Attacker.MAC), []netip.Addr{Attacker.IP6}, netip.MustParseAddr("fe80::1:2:3:4"))
	b.add(Attacker.UDP6(Victim.MAC, Victim.IP6, 547, 546, adv))
	b.at(400 * time.Millisecond)
	req := DHCPv6(3, 0x0a0b0d, DUID(Victim.MAC), DUID(Attacker.MAC), nil, netip.Addr{})
	b.add(Victim.UDP6(MulticastMAC(dhcp6m), dhcp6m, 546, 547, req))
	rep := DHCPv6(7, 0x0a0b0d, DUID(Victim.MAC), DUID(Attacker.MAC), []netip.Addr{Attacker.IP6}, netip.MustParseAddr("fe80::1:2:3:4"))
	b.add(Attacker.UDP6(Victim.MAC, Victim.IP6, 547, 546, rep))
	// variante avec annonce de routeur
	b.at(2 * time.Second)
	ra := RA(0, false, true, Attacker.MAC, netip.Prefix{}, Attacker.IP6)
	b.add(Attacker.ICMP6(MulticastMAC(all6), all6, 134, 0, ra))
	return Scenario{Name: "mitm6", Description: "mitm6 : serveur DHCPv6 et RA hostiles sur un réseau IPv4 seul",
		Frames: b.frames, Local: VictimLocal(netinfo.IPv6None)}
}

// ---------------------------------------------------------------- TLS

func tlsLegacy() Scenario {
	b := &builder{}
	b.at(0)
	srv := netip.MustParseAddr("203.0.113.10")
	b.dnsLookup(1, "legacy.example.com", srv, 0)
	old := Hello{Version: 0x0301, Ciphers: []uint16{0xc014, 0xc013, 0x0035, 0x002f, 0x000a, 0x0005},
		SNI: "legacy.example.com", Groups: []uint16{0x0017}, PointFormats: []byte{0}, ExtraExts: []uint16{0xff01}}
	oldSrv := Hello{Version: 0x0301, Cipher: 0x0005}
	// ClientHello découpé en segments de 60 octets : réassemblage nécessaire
	b.tcpSession(Victim, Gateway, srv, Gateway.MAC, 49200, 443, old.ClientHello(), oldSrv.ServerHello(), 60)

	b.at(5 * time.Second)
	srv2 := netip.MustParseAddr("198.51.100.20")
	b.dnsLookup(2, "modern.example.com", srv2, 0)
	b.tcpSession(Victim, Gateway, srv2, Gateway.MAC, 49201, 443, modernHello("modern.example.com").ClientHello(), modernServer().ServerHello(), 1400)
	return Scenario{Name: "tls-legacy", Description: "client TLS 1.0 (ClientHello réparti sur plusieurs segments) et serveur qui accepte TLS 1.0 + RC4",
		Frames: b.frames, Local: VictimLocal(netinfo.IPv6Unknown)}
}

// ---------------------------------------------------------------- DNS

func dnsVolume() Scenario {
	b := &builder{}
	for i := 0; i < 100; i++ {
		b.at(time.Duration(i) * 300 * time.Millisecond)
		if i%5 < 2 { // 40 % de NXDOMAIN
			b.dnsLookup(uint16(i+1), fmt.Sprintf("nx%03d.typo.example", i), netip.Addr{}, 3)
		} else {
			b.dnsLookup(uint16(i+1), fmt.Sprintf("host%03d.example.org", i), netip.MustParseAddr("192.0.2.10"), 0)
		}
	}
	// DNS sur TCP (réponse tronquée → nouvel essai en TCP)
	b.at(31 * time.Second)
	q := DNSMsg{ID: 999, Flags: FlagRD, Questions: []Question{{"big.example.org", 16, 1}}}.Bytes()
	r := DNSMsg{ID: 999, Flags: FlagQR | FlagRD | FlagRA, Questions: []Question{{"big.example.org", 16, 1}}, Compress: true,
		Answers: []RR{{"big.example.org", 16, 1, 60, append([]byte{20}, []byte("v=spf1 include:x.y ~all")[:20]...)}}}.Bytes()
	pre := func(m []byte) []byte { return append([]byte{byte(len(m) >> 8), byte(len(m))}, m...) }
	b.tcpSession(Victim, Gateway, Resolver, Gateway.MAC, 49300, 53, pre(q), pre(r), 1400)
	// DNS-over-TLS vers 1.1.1.1:853, DoH vers dns.google
	b.at(32 * time.Second)
	b.tcpSession(Victim, Gateway, netip.MustParseAddr("1.1.1.1"), Gateway.MAC, 49301, 853, modernHello("one.one.one.one").ClientHello(), modernServer().ServerHello(), 1400)
	b.tcpSession(Victim, Gateway, netip.MustParseAddr("8.8.8.8"), Gateway.MAC, 49302, 443, modernHello("dns.google").ClientHello(), modernServer().ServerHello(), 1400)
	return Scenario{Name: "dns-volume", Description: "DNS volumineux : 100 requêtes dont 40 % NXDOMAIN, DNS/TCP, DoT et DoH",
		Frames: b.frames, Local: VictimLocal(netinfo.IPv6Unknown)}
}

// ---------------------------------------------------------------- IPv6 + fragments

func ipv6Frag() Scenario {
	b := &builder{}
	b.at(0)
	g6 := netip.MustParseAddr("2001:db8::53")
	v6 := netip.MustParseAddr("2001:db8::50")
	q := DNSMsg{ID: 0x6666, Flags: FlagRD, Questions: []Question{{"ipv6.example.net", 28, 1}}}.Bytes()
	udp := UDP(v6, g6, 53000, 53, q)
	// Hop-by-Hop + Destination Options avant UDP
	b.add(Ether(Victim.MAC, Gateway.MAC, 0x86dd, IPv6(v6, g6, 0, 64, IPv6Ext(60, IPv6Ext(17, udp)))))
	// même requête fragmentée en deux (premier fragment = en-tête UDP)
	first := IPv6FragHdr(17, 0, true, 0x1234, udp[:16])
	second := IPv6FragHdr(17, 16, false, 0x1234, udp[16:])
	b.add(Ether(Victim.MAC, Gateway.MAC, 0x86dd, IPv6(v6, g6, 44, 64, first)))
	b.add(Ether(Victim.MAC, Gateway.MAC, 0x86dd, IPv6(v6, g6, 44, 64, second)))
	// fragments IPv4
	payload := UDP(Victim.IP4, Resolver, 53001, 53, DNSMsg{ID: 0x4444, Flags: FlagRD, Questions: []Question{{"frag4.example.net", 1, 1}}}.Bytes())
	b.add(Ether(Victim.MAC, Gateway.MAC, 0x0800, IPv4Frag(Victim.IP4, Resolver, 17, 64, 77, 0, true, payload[:24])))
	b.add(Ether(Victim.MAC, Gateway.MAC, 0x0800, IPv4Frag(Victim.IP4, Resolver, 17, 64, 77, 24, false, payload[24:])))
	// réponse AAAA en IPv6 simple
	r := DNSMsg{ID: 0x6666, Flags: FlagQR | FlagRD | FlagRA, Questions: []Question{{"ipv6.example.net", 28, 1}}, Compress: true,
		Answers: []RR{{"ipv6.example.net", 28, 1, 60, AAAA(netip.MustParseAddr("2001:db8::80"))}}}.Bytes()
	b.add(Ether(Gateway.MAC, Victim.MAC, 0x86dd, IPv6(g6, v6, 17, 64, UDP(g6, v6, 53, 53000, r))))
	return Scenario{Name: "ipv6-frag", Description: "chaînes d'en-têtes d'extension IPv6 et fragments IPv4/IPv6",
		Frames: b.frames, Local: func() *netinfo.Snapshot {
			s := VictimLocal(netinfo.IPv6Present)
			s.Addrs = append(s.Addrs, v6)
			return s
		}()}
}

// ---------------------------------------------------------------- bruit

func noisy() Scenario {
	b := &builder{}
	for i := 0; i < 450; i++ {
		b.at(time.Duration(i) * 200 * time.Millisecond)
		b.add(Printer.UDP4(MulticastMAC(ssdp4), ssdp4, 1900, 1900, SSDPSearch("urn:schemas-upnp-org:device:MediaRenderer:1")))
	}
	return Scenario{Name: "noisy", Description: "broadcasts bruyants : un équipement qui émet 5 SSDP par seconde",
		Frames: b.frames, Local: VictimLocal(netinfo.IPv6Unknown)}
}

// ---------------------------------------------------------------- capture saine

func healthy() Scenario {
	b := &builder{}
	sites := []string{"www.example.com", "intranet.example.org", "mail.example.net", "cdn.example.com", "updates.example.org"}
	srvs := []netip.Addr{netip.MustParseAddr("93.184.216.34"), netip.MustParseAddr("198.51.100.7"),
		netip.MustParseAddr("203.0.113.80"), netip.MustParseAddr("192.0.2.44"), netip.MustParseAddr("198.51.100.99")}
	b.at(0)
	// arrivée sur le réseau : ARP gratuit, DHCP, résolution de la passerelle
	b.add(Ether(Victim.MAC, Broadcast, 0x0806, ARP(1, Victim.MAC, Victim.IP4, Zero, Victim.IP4)))
	b.add(Victim.UDP4(Broadcast, netip.MustParseAddr("255.255.255.255"), 68, 67, DHCPDiscover(0x1234, Victim.MAC, "PC-SAIN")))
	b.arpExchange(Victim, Gateway)
	// annonce de routeur IPv6 légitime
	b.add(Gateway.ICMP6(MulticastMAC(all6), all6, 134, 0, RA(1800, false, false, Gateway.MAC, netip.MustParsePrefix("2001:db8:1::/64"), netip.Addr{})))
	port := uint16(50000)
	for minute := 0; minute < 30; minute++ {
		base := time.Duration(minute) * time.Minute
		// trafic HTTPS moderne avec résolution préalable
		for i := 0; i < 2; i++ {
			k := (minute*2 + i) % len(sites)
			b.at(base + time.Duration(i)*20*time.Second)
			b.dnsLookup(uint16(minute*10+i+1), sites[k], srvs[k], 0)
			port++
			b.tcpSession(Victim, Gateway, srvs[k], Gateway.MAC, port, 443, modernHello(sites[k]).ClientHello(), modernServer().ServerHello(), 1400)
		}
		// la passerelle et le poste se demandent régulièrement leurs MAC
		if minute%2 == 0 {
			b.at(base + 40*time.Second)
			b.arpExchange(Gateway, Victim)
			b.arpExchange(Victim, Gateway)
			b.arpExchange(Peer, Gateway)
		}
		// l'imprimante s'annonce en mDNS (son propre nom uniquement)
		if minute%5 == 0 {
			b.at(base + 50*time.Second)
			ann := DNSMsg{Flags: FlagQR | FlagAA, Answers: []RR{
				{"_ipp._tcp.local", 12, 1, 4500, EncodeName("Imprimante._ipp._tcp.local")},
				{"imprimante.local", 1, 0x8001, 120, A(Printer.IP4)},
			}}
			b.add(Printer.UDP4(MulticastMAC(mdns4), mdns4, 5353, 5353, ann.Bytes()))
			b.add(Printer.UDP4(MulticastMAC(ssdp4), ssdp4, 1900, 1900, []byte("NOTIFY * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nNT: upnp:rootdevice\r\nSERVER: Printer/1.0 UPnP/1.0\r\n\r\n")))
		}
		// un collègue partage un fichier en SMB (trafic local)
		if minute%10 == 3 {
			b.at(base + 30*time.Second)
			b.tcpSession(Victim, Peer, Peer.IP4, Peer.MAC, port+1000, 445, make([]byte, 4000), make([]byte, 12000), 1400)
		}
	}
	return Scenario{Name: "healthy", Description: "capture saine de 30 minutes : HTTPS moderne, ARP et mDNS légitimes, RA du vrai routeur",
		Frames: b.frames, Local: VictimLocal(netinfo.IPv6Present)}
}
