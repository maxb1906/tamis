package sink

import (
	"fmt"
	"io"
	"sync"

	"github.com/maxb1906/tamis/internal/anon"
	"github.com/maxb1906/tamis/internal/event"
	"github.com/maxb1906/tamis/internal/i18n"
)

// Console affiche les nouvelles alertes au fil de l'eau (CLI).
type Console struct {
	mu   sync.Mutex
	w    io.Writer
	tr   *i18n.Translator
	anon *anon.Anonymizer
	Min  event.Severity
	// Verbose affiche aussi la preuve et la remédiation.
	Verbose bool
}

// NewConsole crée le sink.
func NewConsole(w io.Writer, tr *i18n.Translator, a *anon.Anonymizer, min event.Severity) *Console {
	return &Console{w: w, tr: tr, anon: a, Min: min}
}

// Handle implémente event.Sink.
func (c *Console) Handle(ev event.Event) {
	if ev.Kind != event.KindAlert || ev.Alert.Severity < c.Min {
		return
	}
	a := c.tr.Localized(ev.Alert)
	AnonAlert(c.anon, &a)
	c.mu.Lock()
	defer c.mu.Unlock()
	proc := ""
	if a.Process != "" {
		proc = " [" + a.Process + "]"
	}
	fmt.Fprintf(c.w, "%s  %-9s %s%s\n", a.Time.Local().Format("15:04:05"), c.tr.Severity(a.Severity), a.Title, proc)
	if c.Verbose {
		fmt.Fprintf(c.w, "          %s\n          → %s\n", a.Explain, a.Fix)
		for _, f := range a.Evidence {
			fmt.Fprintf(c.w, "          %s : %s\n", c.tr.Field(f.Name), f.Value)
		}
	}
}

// Close implémente event.Sink.
func (c *Console) Close() error { return nil }
