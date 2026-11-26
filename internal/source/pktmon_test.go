package source

import (
	"encoding/binary"
	"testing"
)

func pktmonEvent(gid uint64, ptype uint16, payload []byte) []byte {
	b := make([]byte, 34, 34+len(payload))
	binary.LittleEndian.PutUint64(b[0:], gid)
	binary.LittleEndian.PutUint16(b[14:], ptype)
	binary.LittleEndian.PutUint16(b[30:], uint16(len(payload)))
	binary.LittleEndian.PutUint16(b[32:], uint16(len(payload)))
	return append(b, payload...)
}

func TestParsePktMonFrame(t *testing.T) {
	f, ok := ParsePktMonFrame(pktmonEvent(42, 1, []byte{1, 2, 3}))
	if !ok || f.GroupID != 42 || len(f.Payload) != 3 || f.Link() != LinkEthernet {
		t.Fatalf("%+v %v", f, ok)
	}
	if _, ok := ParsePktMonFrame(pktmonEvent(1, 1, []byte{1})[:30]); ok {
		t.Fatal("événement tronqué accepté")
	}
	d := newDedup()
	if d.seen(5) || !d.seen(5) {
		t.Fatal("dédoublonnage")
	}
	for i := uint64(10); i < 10000; i++ {
		d.seen(i)
	}
	if d.seen(5) {
		t.Fatal("un vieil identifiant doit être oublié")
	}
}

func FuzzPktMonFrame(f *testing.F) {
	f.Add(pktmonEvent(1, 1, []byte{0x45, 0, 0, 20}))
	f.Fuzz(func(t *testing.T, b []byte) {
		if fr, ok := ParsePktMonFrame(b); ok && len(fr.Payload) > len(b) {
			t.Fatal("vue hors tampon")
		}
	})
}
