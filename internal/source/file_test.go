package source

import (
	"bytes"
	"io"
	"testing"
	"time"
)

func TestPcapngRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	w, err := NewPcapngWriter(&buf, "tamis-test")
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Unix(1764163200, 123456789)
	frames := [][]byte{{1, 2, 3}, bytes.Repeat([]byte{0xaa}, 61), {0x45}}
	links := []LinkType{LinkEthernet, LinkEthernet, LinkRaw}
	for i, f := range frames {
		if err := w.WritePacket(t0.Add(time.Duration(i)*time.Second), links[i], len(f)+10, f, "preuve"); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
	r, err := NewReader(bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	p := NewPacket()
	for i, f := range frames {
		if err := r.ReadPacket(p); err != nil {
			t.Fatalf("paquet %d : %v", i, err)
		}
		if !bytes.Equal(p.Data, f) || p.Link != links[i] || p.Length != len(f)+10 {
			t.Fatalf("paquet %d : %v %v %d", i, p.Data, p.Link, p.Length)
		}
		if want := t0.Add(time.Duration(i) * time.Second); !p.Time.Equal(want) {
			t.Fatalf("horodatage %v, attendu %v", p.Time, want)
		}
	}
	if err := r.ReadPacket(p); err != io.EOF {
		t.Fatalf("attendu EOF, obtenu %v", err)
	}
}

func TestPcapRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	w, err := NewPcapWriter(&buf, LinkEthernet)
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Unix(1764163200, 5000)
	_ = w.WritePacket(t0, []byte{9, 8, 7, 6})
	_ = w.Close()
	r, err := NewReader(bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	p := NewPacket()
	if err := r.ReadPacket(p); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(p.Data, []byte{9, 8, 7, 6}) || p.Link != LinkEthernet || !p.Time.Equal(t0) {
		t.Fatalf("lu %v %v %v", p.Data, p.Link, p.Time)
	}
}

func TestRejectGarbage(t *testing.T) {
	if _, err := NewReader(bytes.NewReader([]byte("pas une capture"))); err == nil {
		t.Fatal("un fichier quelconque ne doit pas être accepté")
	}
}

// Le lecteur ne doit jamais paniquer, même sur un fichier corrompu.
func FuzzFileReader(f *testing.F) {
	var buf bytes.Buffer
	w, _ := NewPcapngWriter(&buf, "fuzz")
	_ = w.WritePacket(time.Unix(1, 0), LinkEthernet, 4, []byte{1, 2, 3, 4}, "")
	_ = w.Flush()
	f.Add(buf.Bytes())
	var pb bytes.Buffer
	pw, _ := NewPcapWriter(&pb, LinkEthernet)
	_ = pw.WritePacket(time.Unix(1, 0), []byte{1, 2, 3})
	_ = pw.Close()
	f.Add(pb.Bytes())
	f.Fuzz(func(t *testing.T, data []byte) {
		r, err := NewReader(bytes.NewReader(data))
		if err != nil {
			return
		}
		p := NewPacket()
		for i := 0; i < 64; i++ {
			if r.ReadPacket(p) != nil {
				return
			}
		}
	})
}
