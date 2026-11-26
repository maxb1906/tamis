package decode_test

// Un test de fuzzing par décodeur (règle du projet). Chacun vérifie
// seulement l'absence de panic et la cohérence minimale des vues renvoyées.
// Lancer par exemple : go test ./internal/decode -run=^$ -fuzz=FuzzDNS -fuzztime=60s

import (
	"net/netip"
	"testing"

	. "github.com/maxb1906/tamis/internal/decode"
	"github.com/maxb1906/tamis/internal/pktgen"
)

func seedFrames() [][]byte {
	dns := pktgen.DNSMsg{ID: 1, Flags: pktgen.FlagQR, Compress: true,
		Questions: []pktgen.Question{{Name: "wpad", Type: 1, Class: 1}},
		Answers:   []pktgen.RR{{Name: "wpad", Type: 1, Class: 1, TTL: 30, Data: pktgen.A(ipB)}}}.Bytes()
	return [][]byte{
		hA.UDP4(macB, ipB, 5353, 5353, dns),
		hA.TCP4(macB, ipB, 1000, 443, 1, 0, pktgen.PSH|pktgen.ACK, pktgen.ChromeLikeHello("a.b").ClientHello()),
		pktgen.Ether(macA, pktgen.Broadcast, 0x0806, pktgen.ARP(1, macA, ipA, pktgen.Zero, ipB)),
		hA.ICMP6(macB, ip6B, 134, 0, pktgen.RA(1800, false, false, macA, netip.Prefix{}, netip.Addr{})),
		hA.UDP6(macB, ip6B, 546, 547, pktgen.DHCPv6(1, 1, pktgen.DUID(macA), nil, nil, netip.Addr{})),
		pktgen.EtherVLAN(macA, macB, 5, 0x86dd, pktgen.IPv6(ip6A, ip6B, 0, 1, pktgen.IPv6Ext(17, pktgen.UDP(ip6A, ip6B, 1, 2, nil)))),
	}
}

func checkFrame(t *testing.T, f *Frame) {
	if f.HasTCP && f.HasUDP {
		t.Fatal("TCP et UDP à la fois")
	}
	_ = f.SrcPort()
	_ = f.DstPort()
}

func FuzzFrameEthernet(fz *testing.F) {
	for _, s := range seedFrames() {
		fz.Add(s)
	}
	fz.Fuzz(func(t *testing.T, b []byte) {
		var f Frame
		_ = f.Decode(LinkEthernet, b)
		checkFrame(t, &f)
		_ = f.Decode(LinkRaw, b)
		checkFrame(t, &f)
		_ = f.Decode(LinkLinuxSLL, b)
		_ = f.Decode(LinkNull, b)
	})
}

func FuzzEthernet(fz *testing.F) {
	fz.Add(seedFrames()[5])
	fz.Fuzz(func(t *testing.T, b []byte) {
		var e Ethernet
		if e.Decode(b) == nil && len(e.Payload) > len(b) {
			t.Fatal("charge utile hors tampon")
		}
		_ = e.IsBroadcast()
	})
}

func FuzzARP(fz *testing.F) {
	fz.Add(pktgen.ARP(2, macA, ipA, macB, ipB))
	fz.Fuzz(func(t *testing.T, b []byte) {
		var a ARP
		_ = a.Decode(b)
		_ = a.IsGratuitous()
	})
}

func FuzzIPv4(fz *testing.F) {
	fz.Add(pktgen.IPv4(ipA, ipB, 17, 64, 1, pktgen.UDP(ipA, ipB, 1, 2, []byte{1, 2})))
	fz.Add(pktgen.IPv4Frag(ipA, ipB, 17, 64, 1, 8, true, []byte{1, 2, 3}))
	fz.Fuzz(func(t *testing.T, b []byte) {
		var ip IPv4
		if ip.Decode(b) == nil && len(ip.Payload)+int(ip.IHL)*4 > len(b) {
			t.Fatal("charge utile IPv4 hors tampon")
		}
	})
}

func FuzzIPv6(fz *testing.F) {
	fz.Add(pktgen.IPv6(ip6A, ip6B, 0, 1, pktgen.IPv6Ext(44, pktgen.IPv6FragHdr(17, 0, true, 9, pktgen.UDP(ip6A, ip6B, 1, 2, nil)))))
	fz.Fuzz(func(t *testing.T, b []byte) {
		var ip IPv6
		if ip.Decode(b) == nil && len(ip.Payload) > len(b)-40 {
			t.Fatal("charge utile IPv6 hors tampon")
		}
	})
}

func FuzzTCP(fz *testing.F) {
	fz.Add(pktgen.TCP(ipA, ipB, 1, 2, 3, 4, pktgen.SYN, []byte("x")))
	fz.Fuzz(func(t *testing.T, b []byte) {
		var tc TCP
		_ = tc.Decode(b)
	})
}

func FuzzUDP(fz *testing.F) {
	fz.Add(pktgen.UDP(ipA, ipB, 1, 2, []byte("x")))
	fz.Fuzz(func(t *testing.T, b []byte) {
		var u UDP
		_ = u.Decode(b)
	})
}

func FuzzNDP(fz *testing.F) {
	fz.Add(byte(134), pktgen.RA(1800, true, true, macA, netip.MustParsePrefix("2001:db8::/64"), ip6A))
	fz.Add(byte(136), make([]byte, 28))
	fz.Fuzz(func(t *testing.T, typ byte, body []byte) {
		var n NDP
		_ = n.Decode(&ICMPv6{Type: typ, Body: body})
		if n.NPrefixes > MaxNDPPrefixes {
			t.Fatal("trop de préfixes")
		}
	})
}

func FuzzDNS(fz *testing.F) {
	fz.Add(pktgen.DNSMsg{ID: 1, Flags: pktgen.FlagQR, Compress: true,
		Questions: []pktgen.Question{{Name: "www.example.com", Type: 1, Class: 1}},
		Answers: []pktgen.RR{{Name: "www.example.com", Type: 5, Class: 1, TTL: 30, Data: []byte{3, 'c', 'd', 'n', 0xc0, 0x10}},
			{Name: "cdn.example.com", Type: 1, Class: 1, TTL: 30, Data: pktgen.A(ipB)}}}.Bytes())
	fz.Add([]byte{0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 12, 0, 1, 0, 1})
	fz.Fuzz(func(t *testing.T, b []byte) {
		d := new(DNS)
		_ = d.Decode(b)
		for i := 0; i < d.NQuestions; i++ {
			if len(d.Name(d.Questions[i].Name)) > 255 {
				t.Fatal("nom trop long")
			}
		}
		for i := 0; i < d.NRecords; i++ {
			_ = d.Name(d.Records[i].Name)
			_ = d.Name(d.Records[i].Target)
		}
		_ = d.DecodeTCP(b)
	})
}

func FuzzNetBIOSName(fz *testing.F) {
	fz.Add([]byte(pktgen.NetBIOSEncode("WPAD", 0)))
	fz.Fuzz(func(t *testing.T, b []byte) {
		var buf [16]byte
		_, _, _ = NetBIOSName(b, buf[:])
		_, _ = NBNSAddress(b)
	})
}

func FuzzTLS(fz *testing.F) {
	fz.Add(pktgen.ChromeLikeHello("example.com").ClientHello())
	fz.Add(pktgen.Hello{Version: 0x0303, Cipher: 0x1301, SupportedVersions: []uint16{0x0304}}.ServerHello())
	fz.Add([]byte{0x80, 0x2e, 0x01, 0x03, 0x00, 0x00, 0x15, 0x00, 0x00, 0x00, 0x10})
	scratch := make([]byte, MaxTLSHandshake)
	fz.Fuzz(func(t *testing.T, b []byte) {
		hs, rv, st := ExtractHandshake(b, scratch)
		if st != TLSComplete {
			return
		}
		var h TLSHello
		if h.Decode(hs, rv) != nil {
			return
		}
		var ja4 [JA4Len]byte
		if out := h.JA4(ja4[:0], false); len(out) != JA4Len {
			t.Fatalf("JA4 de longueur %d", len(out))
		}
		var ja3 [32]byte
		_ = h.JA3(ja3[:0])
		_ = h.FirstALPN()
		_ = h.Version()
	})
}

func FuzzDHCPv6(fz *testing.F) {
	fz.Add(pktgen.DHCPv6(2, 1, pktgen.DUID(macA), pktgen.DUID(macB), []netip.Addr{ip6A}, ip6A))
	fz.Fuzz(func(t *testing.T, b []byte) {
		var d DHCPv6
		_ = d.Decode(b)
	})
}

func FuzzDHCP(fz *testing.F) {
	fz.Add(pktgen.DHCPDiscover(1, macA, "PC"))
	fz.Fuzz(func(t *testing.T, b []byte) {
		var d DHCP
		_ = d.Decode(b)
	})
}

func FuzzSSDP(fz *testing.F) {
	fz.Add(pktgen.SSDPSearch("ssdp:all"))
	fz.Fuzz(func(t *testing.T, b []byte) {
		var s SSDP
		_ = s.Decode(b)
	})
}
