package sink

import (
	_ "embed"
	"fmt"
	"html/template"
	"io"
	"os"
	"strings"
	"time"

	"github.com/maxb1906/tamis/internal/anon"
	"github.com/maxb1906/tamis/internal/event"
	"github.com/maxb1906/tamis/internal/i18n"
)

//go:embed report.html.tmpl
var reportTmpl string

// ReportMeta complète le rapport.
type ReportMeta struct {
	Version  string
	Hostname string
	Command  string
}

// WriteReport écrit le rapport HTML autonome de la session.
func WriteReport(w io.Writer, snap Snapshot, tr *i18n.Translator, a *anon.Anonymizer, meta ReportMeta) error {
	funcs := template.FuncMap{
		"t":     func(key string, pairs ...string) string { return tr.T(key, pairs...) },
		"sev":   func(s event.Severity) string { return tr.Severity(s) },
		"field": tr.Field,
		"when": func(t time.Time) string {
			if t.IsZero() {
				return "—"
			}
			return t.Local().Format("2006-01-02 15:04:05")
		},
		"bytes": func(b uint64) string { return HumanBytes(b, tr.Lang()) },
		"join":  strings.Join,
		"anon":  a.String,
		"add":   func(x, y uint64) uint64 { return x + y },
	}
	tpl, err := template.New("report").Funcs(funcs).Parse(reportTmpl)
	if err != nil {
		return err
	}
	// alertes traduites et anonymisées
	alerts := make([]event.Alert, len(snap.Alerts))
	counts := map[event.Severity]int{}
	for i := range snap.Alerts {
		alerts[i] = tr.Localized(&snap.Alerts[i])
		AnonAlert(a, &alerts[i])
		counts[alerts[i].Severity]++
	}
	var tlsAlerts []event.Alert
	for _, al := range alerts {
		if al.Detector == "tls" {
			tlsAlerts = append(tlsAlerts, al)
		}
	}
	for i := range snap.DNS {
		snap.DNS[i].Clients = a.Strings(snap.DNS[i].Clients)
		snap.DNS[i].Servers = a.Strings(snap.DNS[i].Servers)
		snap.DNS[i].Answers = a.Strings(snap.DNS[i].Answers)
	}
	if len(snap.DNS) > 200 {
		snap.DNS = snap.DNS[:200]
	}
	for i := range snap.Flows {
		AnonFlow(a, &snap.Flows[i])
	}
	if len(snap.Flows) > 200 {
		snap.Flows = snap.Flows[:200]
	}
	for i := range snap.Processes {
		snap.Processes[i].Dests = a.Strings(snap.Processes[i].Dests)
	}
	for i := range snap.Noise {
		AnonNoise(a, &snap.Noise[i])
	}
	dur := "—"
	if !snap.Stats.Start.IsZero() && !snap.Stats.Now.IsZero() {
		dur = snap.Stats.Now.Sub(snap.Stats.Start).Round(time.Second).String()
	}
	sevs := []event.Severity{event.Critical, event.High, event.Medium, event.Low, event.Info}
	type sevCount struct {
		Sev   event.Severity
		Count int
	}
	var sc []sevCount
	for _, s := range sevs {
		sc = append(sc, sevCount{s, counts[s]})
	}
	data := map[string]any{
		"Lang": tr.Lang(), "Meta": meta, "Stats": snap.Stats, "Duration": dur,
		"Alerts": alerts, "TLS": tlsAlerts, "DNS": snap.DNS, "Flows": snap.Flows,
		"Processes": snap.Processes, "Noise": snap.Noise, "SevCounts": sc,
		"Generated": time.Now(), "Anonymized": a != nil,
		"Interface": a.String(snap.Stats.Interface),
	}
	return tpl.Execute(w, data)
}

// HumanBytes formate une taille (« 1.5 Mio » en français, « 1.5 MiB »
// en anglais).
func HumanBytes(b uint64, lang string) string {
	const unit = 1024
	suffix := "iB"
	byteU := "B"
	if lang == "fr" {
		suffix, byteU = "io", "o"
	}
	if b < unit {
		return fmt.Sprintf("%d %s", b, byteU)
	}
	div, exp := uint64(unit), 0
	for n := b / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %c%s", float64(b)/float64(div), "KMGTPE"[exp], suffix)
}

// HTMLReport est un sink qui écrit le rapport à la fermeture, à partir d'un
// collecteur partagé (qui doit être placé avant lui dans la liste des sinks).
type HTMLReport struct {
	Path      string
	Collector *Collector
	Tr        *i18n.Translator
	Anon      *anon.Anonymizer
	Meta      ReportMeta
}

// Handle implémente event.Sink.
func (h *HTMLReport) Handle(event.Event) {}

// Close écrit le rapport.
func (h *HTMLReport) Close() error {
	f, err := os.Create(h.Path)
	if err != nil {
		return err
	}
	if err := WriteReport(f, h.Collector.Snapshot(), h.Tr, h.Anon, h.Meta); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
