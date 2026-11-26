package anon

import (
	"net/netip"
	"strings"
	"testing"
)

func TestString(t *testing.T) {
	local := netip.MustParseAddr("192.168.1.50")
	a := NewWithKey([]byte("k"), func(ip netip.Addr) bool { return ip == local }, nil)
	in := "tcp 192.168.1.50:51000 → 93.184.216.34:443 (de:ad:be:ef:00:01) [fe80::1]:547 224.0.0.251"
	out := a.String(in)
	if !strings.Contains(out, "192.168.1.50:51000") || strings.Contains(out, "93.184.216.34") ||
		strings.Contains(out, "de:ad:be:ef") || strings.Contains(out, "fe80::1") || !strings.Contains(out, "224.0.0.251") {
		t.Fatalf("%s", out)
	}
	if a.String(in) != out {
		t.Fatal("le condensé doit être stable sur la session")
	}
	var nilA *Anonymizer
	if nilA.String(in) != in {
		t.Fatal("anonymiseur nil : identité")
	}
}
