package sink

import (
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/maxb1906/tamis/internal/event"
	"github.com/maxb1906/tamis/internal/source"
)

// AlertPcap écrit dans un pcapng les seules trames ayant déclenché une
// alerte, avec un commentaire (n° et code de l'alerte) lisible dans
// Wireshark. C'est la seule sortie qui contient des charges utiles : elle
// n'est créée que sur demande explicite (--pcap-alerts).
type AlertPcap struct {
	mu sync.Mutex
	w  *source.PcapngWriter
	n  int
}

// NewAlertPcap crée le sink.
func NewAlertPcap(w io.Writer) (*AlertPcap, error) {
	pw, err := source.NewPcapngWriter(w, "Tamis")
	if err != nil {
		return nil, err
	}
	return &AlertPcap{w: pw}, nil
}

// Handle implémente event.Sink (rien à faire hors des preuves).
func (p *AlertPcap) Handle(event.Event) {}

// Packet implémente event.Evidence.
func (p *AlertPcap) Packet(a *event.Alert, t time.Time, link uint16, origLen int, data []byte) {
	p.mu.Lock()
	defer p.mu.Unlock()
	comment := fmt.Sprintf("Tamis alerte #%d %s [%s] %s", a.ID, a.Code, a.Severity, a.Flow)
	_ = p.w.WritePacket(t, source.LinkType(link), origLen, data, comment)
	p.n++
}

// Count renvoie le nombre de trames écrites.
func (p *AlertPcap) Count() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.n
}

// Close implémente event.Sink.
func (p *AlertPcap) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.w.Close()
}
