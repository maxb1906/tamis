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
