package gui

import (
	"sync"
	"testing"
	"time"

	"github.com/maxb1906/tamis/internal/sink"
)

type fakeHost struct {
	mu      sync.Mutex
	batches []*sink.Batch
	stopped chan struct{}
}

func (h *fakeHost) Emit(name string, data any) {
	h.mu.Lock()
	defer h.mu.Unlock()
	switch name {
	case "batch":
		h.batches = append(h.batches, data.(*sink.Batch))
	case "stopped":
		close(h.stopped)
	}
}
func (h *fakeHost) OpenFileDialog(string) (string, error)                 { return "", nil }
func (h *fakeHost) SaveFileDialog(string, string, string) (string, error) { return "", nil }

// Le rejeu depuis la GUI pousse des lots agrégés avec des alertes traduites.
func TestReplayBatches(t *testing.T) {
	a := New("test")
	h := &fakeHost{stopped: make(chan struct{})}
	a.SetHost(h)
	a.SetLang("en")
	if err := a.Replay("../../testdata/pcap/responder.pcapng"); err != nil {
		t.Fatal(err)
	}
	select {
	case <-h.stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("le rejeu ne se termine pas")
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	titles := 0
	for _, b := range h.batches {
		for _, al := range b.Alerts {
			if al.Title == "" {
				t.Fatalf("alerte non traduite : %+v", al)
			}
			titles++
		}
	}
	if titles == 0 {
		t.Fatal("aucune alerte reçue")
	}
	s := a.Snapshot()
	if len(s.Alerts) == 0 || s.Alerts[0].Title == "" {
		t.Fatal("instantané vide")
	}
	if l := a.Dissect(s.Alerts[0].ID); len(l) == 0 {
		t.Fatal("pas de dissection pour la première alerte")
	}
	if err := a.Start(StartOptions{Promisc: true}); err == nil {
		t.Fatal("le mode promiscuous exige le rappel légal")
	}
}
