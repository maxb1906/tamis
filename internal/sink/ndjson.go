// Package sink contient les consommateurs d'événements : NDJSON (SIEM, jq),
// collecteur en mémoire (GUI et rapport), rapport HTML autonome et pcapng
// des seuls paquets ayant déclenché une alerte.
package sink

import (
	"bufio"
	"encoding/json"
	"io"
	"sync"
	"time"

	"github.com/maxb1906/tamis/internal/anon"
	"github.com/maxb1906/tamis/internal/event"
	"github.com/maxb1906/tamis/internal/i18n"
)

// NDJSON écrit un événement JSON par ligne. Sont écrits : les alertes
// (traduites), les résolutions de noms, les fins de flux et les
// statistiques finales. Les mises à jour d'alerte sont écrites au plus une
// fois par seconde et par alerte.
type NDJSON struct {
	mu   sync.Mutex
	w    *bufio.Writer
	c    io.Closer
	enc  *json.Encoder
	tr   *i18n.Translator
	anon *anon.Anonymizer
	// DNS : n'écrit que les réponses quand false (moins verbeux)
	AllDNS   bool
	lastFlsh time.Time
	err      error
	final    *event.Stats
}

// NewNDJSON crée le sink. a peut être nil (pas d'anonymisation).
func NewNDJSON(w io.Writer, tr *i18n.Translator, a *anon.Anonymizer) *NDJSON {
	bw := bufio.NewWriterSize(w, 64<<10)
	n := &NDJSON{w: bw, enc: json.NewEncoder(bw), tr: tr, anon: a, AllDNS: true}
	n.enc.SetEscapeHTML(false)
	if c, ok := w.(io.Closer); ok {
		n.c = c
	}
	return n
}

type ndLine struct {
	Kind  event.Kind      `json:"kind"`
	Time  time.Time       `json:"time"`
	Alert *event.Alert    `json:"alert,omitempty"`
	DNS   *event.DNSQuery `json:"dns,omitempty"`
	Flow  *event.Flow     `json:"flow,omitempty"`
	Stats *event.Stats    `json:"stats,omitempty"`
}

// Handle implémente event.Sink.
func (n *NDJSON) Handle(ev event.Event) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.err != nil {
		return
	}
	var line ndLine
	line.Kind = ev.Kind
	switch ev.Kind {
	case event.KindAlert:
		a := n.tr.Localized(ev.Alert)
		AnonAlert(n.anon, &a)
		line.Time, line.Alert = a.Time, &a
	case event.KindDNS:
		if !n.AllDNS && !ev.DNS.Response {
			return
		}
		q := *ev.DNS
		AnonDNS(n.anon, &q)
		line.Time, line.DNS = q.Time, &q
	case event.KindFlowEnd:
		f := *ev.Flow
		AnonFlow(n.anon, &f)
		line.Time, line.Flow = f.Last, &f
	case event.KindStats:
		if !ev.Stats.Running {
			s := *ev.Stats
			n.final = &s
		}
		if time.Since(n.lastFlsh) > time.Second {
			n.lastFlsh = time.Now()
			n.err = n.w.Flush()
		}
		return
	default:
		return
	}
	n.err = n.enc.Encode(line)
}

// Close écrit les statistiques finales, vide le tampon et ferme.
func (n *NDJSON) Close() error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.final != nil && n.err == nil {
		s := *n.final
		s.Interface = n.anon.String(s.Interface)
		n.err = n.enc.Encode(ndLine{Kind: event.KindStats, Time: s.Now, Stats: &s})
	}
	err := n.w.Flush()
	if n.err == nil {
		n.err = err
	}
	if n.c != nil {
		if cerr := n.c.Close(); n.err == nil {
			n.err = cerr
		}
	}
	return n.err
}

// AnonAlert anonymise une alerte (copie déjà faite par l'appelant).
func AnonAlert(a *anon.Anonymizer, al *event.Alert) {
	if a == nil {
		return
	}
	p := make(map[string]string, len(al.Params))
	for k, v := range al.Params {
		p[k] = a.String(v)
	}
	al.Params = p
	ev := make([]event.Field, len(al.Evidence))
	for i, f := range al.Evidence {
		ev[i] = event.Field{Name: f.Name, Value: a.String(f.Value)}
	}
	al.Evidence = ev
	al.Flow = a.String(al.Flow)
	al.Title = a.String(al.Title)
	al.Explain = a.String(al.Explain)
	al.Fix = a.String(al.Fix)
}

// AnonDNS anonymise une résolution.
func AnonDNS(a *anon.Anonymizer, q *event.DNSQuery) {
	if a == nil {
		return
	}
	q.Client = a.String(q.Client)
	q.Server = a.String(q.Server)
	q.Responder = a.String(q.Responder)
	q.Answers = a.Strings(q.Answers)
}

// AnonFlow anonymise un flux.
func AnonFlow(a *anon.Anonymizer, f *event.Flow) {
	if a == nil {
		return
	}
	f.Client = a.String(f.Client)
	f.Server = a.String(f.Server)
}

// AnonNoise anonymise une entrée de bruit.
func AnonNoise(a *anon.Anonymizer, n *event.Noise) {
	if a == nil {
		return
	}
	n.Source = a.String(n.Source)
	n.MAC = a.String(n.MAC)
}
