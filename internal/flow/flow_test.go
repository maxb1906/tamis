package flow

import (
	"bytes"
	"net/netip"
	"testing"
	"time"

	"github.com/maxb1906/tamis/internal/decode"
	"github.com/maxb1906/tamis/internal/pktgen"
)

var t0 = time.Unix(1764150000, 0)

func TestTrackDirectionAndExpiry(t *testing.T) {
	tb := NewTable(2)
	ended := 0
	tb.OnEnd = func(*Flow) { ended++ }
	c, s := netip.MustParseAddr("192.168.1.50"), netip.MustParseAddr("93.184.216.34")
	var f decode.Frame
	h := pktgen.Host{MAC: pktgen.MAC{1}, IP4: c}
	_ = f.Decode(decode.LinkEthernet, h.TCP4(pktgen.MAC{2}, s, 50000, 443, 1, 0, pktgen.SYN, nil))
	fl, out := tb.Track(&f, t0, 60)
	if !out || fl.Client.Port() != 50000 || fl.Server.Port() != 443 {
		t.Fatalf("sens : %v %+v", out, fl)
	}
	// réponse : même flux, sens inverse
	sh := pktgen.Host{MAC: pktgen.MAC{2}, IP4: s}
	_ = f.Decode(decode.LinkEthernet, sh.TCP4(pktgen.MAC{1}, c, 443, 50000, 9, 2, pktgen.SYN|pktgen.ACK, nil))
	fl2, out2 := tb.Track(&f, t0, 60)
	if fl2 != fl || out2 || fl.PktsIn != 1 {
		t.Fatal("la réponse doit rejoindre le même flux")
	}
	// table bornée à 2 : le troisième flux évince le plus ancien
	for p := uint16(1); p <= 2; p++ {
		_ = f.Decode(decode.LinkEthernet, h.UDP4(pktgen.MAC{2}, s, 1000+p, 53, nil))
		tb.Track(&f, t0.Add(time.Second), 60)
	}
	if tb.Len() != 2 || ended != 1 {
		t.Fatalf("len %d, terminés %d", tb.Len(), ended)
	}
	tb.Expire(t0.Add(10 * time.Minute))
	if tb.Len() != 0 || ended != 3 {
		t.Fatalf("expiration : len %d, terminés %d", tb.Len(), ended)
	}
}

func TestStreamReassembly(t *testing.T) {
	var s Stream
	first := s.Feed(100, []byte("abc"), t0)
	s.Keep(first)
	if got := s.Feed(103, []byte("def"), t0); !bytes.Equal(got, []byte("abcdef")) {
		t.Fatalf("%q", got)
	}
	// retransmission partielle
	if got := s.Feed(105, []byte("fgh"), t0); !bytes.Equal(got, []byte("abcdefgh")) {
		t.Fatalf("%q", got)
	}
	// trou : abandon
	if s.Feed(200, []byte("x"), t0) != nil || !s.Done {
		t.Fatal("un trou doit arrêter le réassemblage")
	}
	var big Stream
	big.Keep(big.Feed(0, make([]byte, 100), t0))
	if big.Feed(100, make([]byte, StreamLimit), t0) != nil || !big.Done {
		t.Fatal("la borne de 16 Ko doit être respectée")
	}
}

func TestDefrag(t *testing.T) {
	d := NewDefrag()
	k := FragKey{Version: 4, ID: 1}
	data := bytes.Repeat([]byte{7}, 40)
	if _, ok := d.Add(k, 16, true, data[16:32], t0); ok {
		t.Fatal("incomplet")
	}
	if _, ok := d.Add(k, 32, false, data[32:], t0); ok {
		t.Fatal("incomplet")
	}
	got, ok := d.Add(k, 0, true, data[:16], t0)
	if !ok || !bytes.Equal(got, data) || d.Pending() != 0 {
		t.Fatalf("réassemblage : %v %d", ok, len(got))
	}
	// borne : pas plus de MaxPendingDatagrams
	for i := 0; i < 2*MaxPendingDatagrams; i++ {
		d.Add(FragKey{Version: 4, ID: uint32(100 + i)}, 0, true, make([]byte, 8), t0)
	}
	if d.Pending() > MaxPendingDatagrams {
		t.Fatalf("%d en attente", d.Pending())
	}
	d.Expire(t0.Add(time.Minute))
	if d.Pending() != 0 {
		t.Fatal("expiration")
	}
}

func FuzzDefrag(f *testing.F) {
	f.Add(uint16(0), true, []byte("12345678"), uint16(8), false, []byte("x"))
	f.Fuzz(func(t *testing.T, o1 uint16, m1 bool, d1 []byte, o2 uint16, m2 bool, d2 []byte) {
		d := NewDefrag()
		k := FragKey{Version: 6, ID: 9}
		d.Add(k, int(o1), m1, d1, t0)
		if got, ok := d.Add(k, int(o2), m2, d2, t0); ok && len(got) > MaxDatagram {
			t.Fatal("datagramme trop grand")
		}
	})
}
