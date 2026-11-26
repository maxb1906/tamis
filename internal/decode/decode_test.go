package decode_test

import (
	"bytes"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	. "github.com/maxb1906/tamis/internal/decode"
	"github.com/maxb1906/tamis/internal/pktgen"
)

var (
	macA = pktgen.MAC{0x00, 0x11, 0x22, 0x33, 0x44, 0x55}
	macB = pktgen.MAC{0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb}
	ipA  = netip.MustParseAddr("192.168.1.50")
	ipB  = netip.MustParseAddr("192.168.1.1")
	ip6A = netip.MustParseAddr("fe80::211:22ff:fe33:4455")
	ip6B = netip.MustParseAddr("ff02::1:2")
	hA   = pktgen.Host{MAC: macA, IP4: ipA, IP6: ip6A}
)

func TestEthernetIPv4UDP(t *testing.T) {
	frame := hA.UDP4(macB, ipB, 51000, 53, []byte("hello"))
	var f Frame
	if err := f.Decode(LinkEthernet, frame); err != nil {
		t.Fatal(err)
	}
	if !f.HasEth || f.Eth.EtherType != EtherTypeIPv4 || f.IPVersion != 4 || !f.HasUDP {
		t.Fatalf("couches manquantes : %+v", f)
	}
	if f.Src != ipA || f.Dst != ipB || f.SrcPort() != 51000 || f.DstPort() != 53 {
		t.Fatalf("adresses : %v:%d → %v:%d", f.Src, f.SrcPort(), f.Dst, f.DstPort())
	}
	// le bourrage Ethernet (trame de 60 octets) doit être retiré
	if string(f.Payload) != "hello" {
		t.Fatalf("charge utile %q", f.Payload)
	}
}

func TestVLAN(t *testing.T) {
	ip := pktgen.IPv4(ipA, ipB, 17, 64, 1, pktgen.UDP(ipA, ipB, 1, 2, []byte{1}))
	frame := pktgen.EtherVLAN(macA, macB, 42, 0x0800, ip)
	var f Frame
	if err := f.Decode(LinkEthernet, frame); err != nil {
		t.Fatal(err)
	}
	if f.VLAN != 42 || !f.HasUDP {
		t.Fatalf("VLAN %d, UDP %v", f.VLAN, f.HasUDP)
	}
}

func TestARP(t *testing.T) {
	frame := pktgen.Ether(macB, pktgen.Broadcast, 0x0806, pktgen.ARP(2, macB, ipB, macA, ipA))
	var f Frame
	if err := f.Decode(LinkEthernet, frame); err != nil {
		t.Fatal(err)
	}
	if !f.HasARP || f.ARP.Op != ARPReply || f.ARP.SenderIP != ipB.As4() || f.ARP.SenderMAC != macB {
		t.Fatalf("ARP %+v", f.ARP)
	}
	if f.ARP.IsGratuitous() {
		t.Fatal("pas un ARP gratuit")
	}
}

func TestIPv6ExtensionChain(t *testing.T) {
	udp := pktgen.UDP(ip6A, ip6B, 546, 547, []byte{1, 2, 3, 4})
	// Hop-by-Hop → Destination Options → Fragment (initial) → UDP
	payload := pktgen.IPv6Ext(60, pktgen.IPv6Ext(44, pktgen.IPv6FragHdr(17, 0, true, 7, udp)))
	frame := pktgen.Ether(macA, macB, 0x86dd, pktgen.IPv6(ip6A, ip6B, 0, 1, payload))
	var f Frame
	if err := f.Decode(LinkEthernet, frame); err != nil {
		t.Fatal(err)
	}
	if f.IPv6.ExtHeaders != 3 || !f.IPv6.HasFragment || !f.Fragment || f.HasUDP {
		t.Fatalf("chaîne IPv6 : %+v", f.IPv6)
	}
	proto, l4, err := IPv6Upper(f.IPv6.FragNext, f.IPv6.FragData)
	if err != nil || proto != 17 || f.DecodeL4(proto, l4) != nil || f.DstPort() != 547 {
		t.Fatalf("couche 4 après fragment : %v %d", err, proto)
	}
	// fragment non initial : pas de couche 4
	frag := pktgen.IPv6(ip6A, ip6B, 44, 1, pktgen.IPv6FragHdr(17, 1448, false, 7, []byte{9, 9, 9, 9}))
	if err := f.Decode(LinkRaw, frag); err != nil {
		t.Fatal(err)
	}
	if !f.Fragment || f.HasUDP {
		t.Fatal("un fragment non initial ne doit pas être décodé comme UDP")
	}
}

func TestIPv6ExtensionLoopBounded(t *testing.T) {
	p := []byte{17, 0, 0, 0, 0, 0, 0, 0}
	for i := 0; i < 40; i++ {
		p = pktgen.IPv6Ext(0, p)
	}
	var f Frame
	if err := f.Decode(LinkRaw, pktgen.IPv6(ip6A, ip6B, 0, 1, p)); !errors.Is(err, ErrMalformed) {
		t.Fatalf("attendu ErrMalformed, obtenu %v", err)
	}
}

func TestTCP(t *testing.T) {
	frame := hA.TCP4(macB, ipB, 49152, 443, 100, 0, pktgen.SYN, nil)
	var f Frame
	if err := f.Decode(LinkEthernet, frame); err != nil {
		t.Fatal(err)
	}
	if !f.HasTCP || f.TCP.Flags&TCPSyn == 0 || f.TCP.Seq != 100 || len(f.Payload) != 0 {
		t.Fatalf("TCP %+v", f.TCP)
	}
}

func TestDNSCompression(t *testing.T) {
	msg := pktgen.DNSMsg{
		ID: 7, Flags: pktgen.FlagQR | pktgen.FlagRD | pktgen.FlagRA, Compress: true,
		Questions: []pktgen.Question{{Name: "www.example.com", Type: 1, Class: 1}},
		Answers: []pktgen.RR{
			{Name: "www.example.com", Type: 1, Class: 1, TTL: 60, Data: pktgen.A(netip.MustParseAddr("93.184.216.34"))},
		},
	}.Bytes()
	var d DNS
	if err := d.Decode(msg); err != nil {
		t.Fatal(err)
	}
	if !d.QR || d.NQuestions != 1 || d.NRecords != 1 {
		t.Fatalf("DNS %+v", d)
	}
	if got := string(d.Name(d.Questions[0].Name)); got != "www.example.com" {
		t.Fatalf("question %q", got)
	}
	if got := string(d.Name(d.Records[0].Name)); got != "www.example.com" {
		t.Fatalf("réponse %q", got)
	}
}

func TestDNSPointerLoop(t *testing.T) {
	// en-tête + question dont le nom pointe sur lui-même
	msg := []byte{0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 12, 0, 1, 0, 1}
	var d DNS
	if err := d.Decode(msg); !errors.Is(err, ErrMalformed) {
		t.Fatalf("une boucle de pointeurs doit être refusée, obtenu %v", err)
	}
	// deux pointeurs qui se renvoient l'un à l'autre
	msg = []byte{0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 14, 0xc0, 12, 0, 1, 0, 1}
	if err := d.Decode(msg); err == nil {
		t.Fatal("une boucle à deux pointeurs doit être refusée")
	}
}

func TestDNSTCP(t *testing.T) {
	m := pktgen.DNSMsg{ID: 1, Questions: []pktgen.Question{{Name: "a.b", Type: 1, Class: 1}}}.Bytes()
	stream := append([]byte{byte(len(m) >> 8), byte(len(m))}, m...)
	var d DNS
	if err := d.DecodeTCP(stream[:5]); !errors.Is(err, ErrTruncated) {
		t.Fatalf("message incomplet : %v", err)
	}
	if err := d.DecodeTCP(stream); err != nil || string(d.Name(d.Questions[0].Name)) != "a.b" {
		t.Fatalf("DNS/TCP : %v", err)
	}
}

func TestNetBIOSName(t *testing.T) {
	enc := pktgen.NetBIOSEncode("WPAD", 0x00)
	var buf [16]byte
	name, suffix, ok := NetBIOSName([]byte(enc), buf[:])
	if !ok || string(name) != "WPAD" || suffix != 0 {
		t.Fatalf("NetBIOS %q %x %v", name, suffix, ok)
	}
}

func TestNDPRouterAdvertisement(t *testing.T) {
	body := pktgen.RA(1800, true, true, macB, netip.MustParsePrefix("2001:db8:1::/64"), netip.MustParseAddr("fe80::1"))
	frame := hA.ICMP6(pktgen.MulticastMAC(netip.MustParseAddr("ff02::1")), netip.MustParseAddr("ff02::1"), 134, 0, body)
	var f Frame
	if err := f.Decode(LinkEthernet, frame); err != nil {
		t.Fatal(err)
	}
	var n NDP
	if err := n.Decode(&f.ICMPv6); err != nil {
		t.Fatal(err)
	}
	if n.Type != ICMPv6RouterAdvertisement || n.RouterLifetime != 1800 || !n.Managed || !n.Other ||
		n.NPrefixes != 1 || n.Prefixes[0].Length != 64 || !n.HasSourceLL || n.SourceLL != macB || !n.HasRDNSS {
		t.Fatalf("RA %+v", n)
	}
}

func TestDHCPv6(t *testing.T) {
	dns := netip.MustParseAddr("fe80::bad")
	msg := pktgen.DHCPv6(DHCPv6Advertise, 0xabcdef, pktgen.DUID(macA), pktgen.DUID(macB), []netip.Addr{dns}, netip.MustParseAddr("fe80::1234"))
	var d DHCPv6
	if err := d.Decode(msg); err != nil {
		t.Fatal(err)
	}
	if !d.IsServerMessage() || d.TransactionID != 0xabcdef || d.NDNS != 1 || d.DNSServers[0] != dns.As16() || !d.HasIAAddr {
		t.Fatalf("DHCPv6 %+v", d)
	}
}

func TestDHCPAndSSDP(t *testing.T) {
	var d DHCP
	if err := d.Decode(pktgen.DHCPDiscover(1, macA, "PC-01")); err != nil {
		t.Fatal(err)
	}
	if d.MsgType != DHCPDiscover || string(d.Hostname) != "PC-01" || d.ClientHW != macA {
		t.Fatalf("DHCP %+v", d)
	}
	var s SSDP
	if err := s.Decode(pktgen.SSDPSearch("ssdp:all")); err != nil {
		t.Fatal(err)
	}
	if string(s.Method) != "M-SEARCH" || string(s.Target) != "ssdp:all" {
		t.Fatalf("SSDP %q %q", s.Method, s.Target)
	}
}

func TestJA4SpecVector(t *testing.T) {
	rec := pktgen.ChromeLikeHello("example.com").ClientHello()
	var scratch [MaxTLSHandshake]byte
	hs, rv, st := ExtractHandshake(rec, scratch[:])
	if st != TLSComplete {
		t.Fatalf("état %v", st)
	}
	var h TLSHello
	if err := h.Decode(hs, rv); err != nil {
		t.Fatal(err)
	}
	if string(h.SNI) != "example.com" || string(h.FirstALPN()) != "h2" || h.MaxVersion() != VersionTLS13 {
		t.Fatalf("ClientHello %q %q %x", h.SNI, h.FirstALPN(), h.MaxVersion())
	}
	var buf [JA4Len]byte
	if got := string(h.JA4(buf[:0], false)); got != "t13d1516h2_8daaf6152771_e5627efa2ab1" {
		t.Fatalf("JA4 = %s", got)
	}
}

func TestTLSHandshakeAcrossRecordsAndSegments(t *testing.T) {
	rec := pktgen.ChromeLikeHello("split.example").ClientHello()
	// on recoupe le handshake en deux records TLS
	hs := rec[5:]
	r1 := append([]byte{0x16, 3, 1, 0, 100}, hs[:100]...)
	r2 := append([]byte{0x16, 3, 1, byte((len(hs) - 100) >> 8), byte(len(hs) - 100)}, hs[100:]...)
	stream := append(r1, r2...)
	var scratch [MaxTLSHandshake]byte
	for cut := 1; cut < len(stream); cut += 37 {
		if _, _, st := ExtractHandshake(stream[:cut], scratch[:]); st != TLSNeedMore {
			t.Fatalf("coupe %d : état %v", cut, st)
		}
	}
	got, _, st := ExtractHandshake(stream, scratch[:])
	if st != TLSComplete || !bytes.Equal(got, hs) {
		t.Fatalf("réassemblage : état %v", st)
	}
}

func TestServerHelloNegotiatedVersion(t *testing.T) {
	sh := pktgen.Hello{Version: 0x0303, Cipher: 0x1301, SupportedVersions: []uint16{0x0304}}.ServerHello()
	var scratch [MaxTLSHandshake]byte
	hs, rv, _ := ExtractHandshake(sh, scratch[:])
	var h TLSHello
	if err := h.Decode(hs, rv); err != nil {
		t.Fatal(err)
	}
	if h.Type != TLSServerHello || h.NegotiatedVersion() != VersionTLS13 || h.CipherSuite != 0x1301 {
		t.Fatalf("ServerHello %+v", h)
	}
	old := pktgen.Hello{Version: 0x0301, Cipher: 0x0005}.ServerHello()
	hs, rv, _ = ExtractHandshake(old, scratch[:])
	if err := h.Decode(hs, rv); err != nil {
		t.Fatal(err)
	}
	if !IsObsolete(h.NegotiatedVersion()) || CipherWeakness(h.CipherSuite)&WeakRC4 == 0 {
		t.Fatal("TLS 1.0 + RC4 non reconnus")
	}
}

// captureConn enregistre ce que crypto/tls écrit, puis coupe la lecture.
type captureConn struct {
	net.Conn
	in  *bytes.Reader
	out bytes.Buffer
}

func (c *captureConn) Write(b []byte) (int, error) { return c.out.Write(b) }
func (c *captureConn) Read(b []byte) (int, error) {
	if c.in == nil {
		return 0, io.EOF
	}
	return c.in.Read(b)
}
func (c *captureConn) Close() error                     { return nil }
func (c *captureConn) SetDeadline(time.Time) error      { return nil }
func (c *captureConn) SetReadDeadline(time.Time) error  { return nil }
func (c *captureConn) SetWriteDeadline(time.Time) error { return nil }

// Un vrai ClientHello de crypto/tls doit être compris de bout en bout.
func TestRealGoClientHello(t *testing.T) {
	for _, maxv := range []uint16{tls.VersionTLS10, tls.VersionTLS13} {
		c := &captureConn{}
		cl := tls.Client(c, &tls.Config{ServerName: "real.example", MinVersion: tls.VersionTLS10, MaxVersion: maxv, NextProtos: []string{"h2"}})
		_ = cl.Handshake()
		var scratch [MaxTLSHandshake]byte
		hs, rv, st := ExtractHandshake(c.out.Bytes(), scratch[:])
		if st != TLSComplete {
			t.Fatalf("état %v", st)
		}
		var h TLSHello
		if err := h.Decode(hs, rv); err != nil {
			t.Fatal(err)
		}
		if string(h.SNI) != "real.example" || h.MaxVersion() != maxv || h.NumCiphers() == 0 {
			t.Fatalf("max %x : SNI %q version %x", maxv, h.SNI, h.MaxVersion())
		}
		var buf [JA4Len]byte
		if ja4 := h.JA4(buf[:0], false); len(ja4) != JA4Len {
			t.Fatalf("JA4 %q", ja4)
		}
	}
}

func TestDecodersDoNotAllocate(t *testing.T) {
	frame := hA.UDP4(macB, ipB, 51000, 53, pktgen.DNSMsg{ID: 1, Questions: []pktgen.Question{{Name: "www.example.com", Type: 1, Class: 1}}}.Bytes())
	rec := pktgen.ChromeLikeHello("example.com").ClientHello()
	var f Frame
	d := new(DNS)
	var h TLSHello
	scratch := make([]byte, MaxTLSHandshake)
	var ja4 [JA4Len]byte
	allocs := testing.AllocsPerRun(200, func() {
		_ = f.Decode(LinkEthernet, frame)
		_ = d.Decode(f.Payload)
		hs, rv, _ := ExtractHandshake(rec, scratch)
		_ = h.Decode(hs, rv)
		_ = h.JA4(ja4[:0], false)
	})
	if allocs != 0 {
		t.Fatalf("%v allocations par paquet, 0 attendu", allocs)
	}
}

func BenchmarkFrameDNS(b *testing.B) {
	frame := hA.UDP4(macB, ipB, 51000, 53, pktgen.DNSMsg{ID: 1, Questions: []pktgen.Question{{Name: "www.example.com", Type: 1, Class: 1}}}.Bytes())
	var f Frame
	d := new(DNS)
	b.ReportAllocs()
	b.SetBytes(int64(len(frame)))
	for i := 0; i < b.N; i++ {
		_ = f.Decode(LinkEthernet, frame)
		_ = d.Decode(f.Payload)
	}
}

func BenchmarkClientHelloJA4(b *testing.B) {
	rec := pktgen.ChromeLikeHello("example.com").ClientHello()
	scratch := make([]byte, MaxTLSHandshake)
	var h TLSHello
	var ja4 [JA4Len]byte
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		hs, rv, _ := ExtractHandshake(rec, scratch)
		_ = h.Decode(hs, rv)
		_ = h.JA4(ja4[:0], false)
	}
}
