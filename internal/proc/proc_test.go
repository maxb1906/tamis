package proc

import (
	"net/netip"
	"testing"
	"time"
)

func TestCacheLookupFallbacks(t *testing.T) {
	c := NewCache(time.Minute)
	l := netip.MustParseAddrPort("192.168.1.50:51000")
	r := netip.MustParseAddrPort("93.184.216.34:443")
	c.Add(6, l, r, 1234)
	c.Add(17, netip.MustParseAddrPort("0.0.0.0:5353"), netip.AddrPort{}, 999)
	if got := c.Lookup(Tuple{6, l, r}); got != 1234 {
		t.Fatalf("exact : %d", got)
	}
	// socket UDP en écoute sur toutes les adresses
	if got := c.Lookup(Tuple{17, netip.MustParseAddrPort("192.168.1.50:5353"), netip.MustParseAddrPort("224.0.0.251:5353")}); got != 999 {
		t.Fatalf("port : %d", got)
	}
	if got := c.Lookup(Tuple{6, netip.MustParseAddrPort("192.168.1.50:1"), r}); got != 0 {
		t.Fatalf("inconnu : %d", got)
	}
	// IPv4 mappé en IPv6 (tables Windows) = même socket
	if got := c.Lookup(Tuple{6, netip.MustParseAddrPort("[::ffff:192.168.1.50]:51000"), r}); got != 1234 {
		t.Fatalf("mappé : %d", got)
	}
	now := time.Now()
	c.now = func() time.Time { return now.Add(2 * time.Minute) }
	c.Prune()
	if c.Lookup(Tuple{6, l, r}) != 0 {
		t.Fatal("entrée expirée encore présente")
	}
}

func TestParseKernelNet(t *testing.T) {
	b := make([]byte, 20)
	b[0] = 0x39 // PID 1337
	b[1] = 0x05
	copy(b[8:], []byte{93, 184, 216, 34}) // daddr
	copy(b[12:], []byte{192, 168, 1, 50}) // saddr
	b[16], b[17] = 0x01, 0xbb             // 443
	b[18], b[19] = 0xc7, 0x38             // 51000
	e, ok := ParseKernelNet(10, b)
	if !ok || e.PID != 1337 || e.Dst.String() != "93.184.216.34:443" || e.Src.String() != "192.168.1.50:51000" {
		t.Fatalf("%+v", e)
	}
	c := NewCache(time.Minute)
	c.Feed(e, func(a netip.Addr) bool { return a == netip.MustParseAddr("192.168.1.50") })
	if c.Lookup(Tuple{6, e.Src, e.Dst}) != 1337 {
		t.Fatal("événement non enregistré")
	}
	if _, ok := ParseKernelNet(10, b[:10]); ok {
		t.Fatal("tronqué accepté")
	}
	if UTF16String([]byte{'w', 0, 'p', 0, 0, 0, 'x', 0}) != "wp" {
		t.Fatal("UTF-16")
	}
}

func FuzzKernelNet(f *testing.F) {
	f.Add(uint16(10), make([]byte, 20))
	f.Add(uint16(58), make([]byte, 44))
	f.Fuzz(func(t *testing.T, id uint16, b []byte) {
		_, _ = ParseKernelNet(id, b)
		_ = UTF16String(b)
	})
}
