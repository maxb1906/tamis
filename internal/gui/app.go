// Package gui contient la logique de l'interface graphique (liée à Wails
// dans main_windows.go). Il est portable : la couche Wails est injectée via
// Host, ce qui permet de le tester sous Linux.
package gui

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/maxb1906/tamis/internal/anon"
	"github.com/maxb1906/tamis/internal/dissect"
	"github.com/maxb1906/tamis/internal/engine"
	"github.com/maxb1906/tamis/internal/event"
	"github.com/maxb1906/tamis/internal/i18n"
	"github.com/maxb1906/tamis/internal/netinfo"
	"github.com/maxb1906/tamis/internal/proc"
	"github.com/maxb1906/tamis/internal/sink"
	"github.com/maxb1906/tamis/internal/source"
)

// Host est ce que la couche Wails fournit à l'application.
type Host interface {
	Emit(name string, data any)
	OpenFileDialog(title string) (string, error)
	SaveFileDialog(title, defaultName, pattern string) (string, error)
}

// App est l'objet lié au frontend : ses méthodes exportées sont appelables
// depuis JavaScript (window.go.gui.App.*).
type App struct {
	Version string

	host   Host
	bundle *i18n.Bundle

	mu       sync.Mutex
	lang     string
	tr       *i18n.Translator
	coll     *sink.Collector
	cancel   context.CancelFunc
	done     chan struct{}
	running  bool
	runErr   string
	evidence string // fichier pcapng temporaire des preuves
	paused   bool
	legalAck bool
}

// New crée l'application.
func New(version string) *App {
	b := i18n.MustDefault()
	lang := b.Detect()
	return &App{Version: version, bundle: b, lang: lang, tr: b.Translator(lang)}
}

// SetHost branche la couche Wails (appelé au démarrage).
func (a *App) SetHost(h Host) { a.host = h }

// AppInfo décrit l'application pour le frontend.
type AppInfo struct {
	Version   string   `json:"version"`
	Lang      string   `json:"lang"`
	Languages []string `json:"languages"`
	Running   bool     `json:"running"`
	Error     string   `json:"error,omitempty"`
}

// Info renvoie l'état général.
func (a *App) Info() AppInfo {
	a.mu.Lock()
	defer a.mu.Unlock()
	return AppInfo{Version: a.Version, Lang: a.lang, Languages: a.bundle.Languages(), Running: a.running, Error: a.runErr}
}

// Catalog renvoie les traductions d'une langue (une seule source : Go).
func (a *App) Catalog(lang string) map[string]string { return a.bundle.Catalog(lang) }

// SetLang change la langue de l'interface et des alertes.
func (a *App) SetLang(lang string) map[string]string {
	a.mu.Lock()
	if a.bundle.Has(lang) {
		a.lang = lang
		a.tr = a.bundle.Translator(lang)
	}
	l := a.lang
	a.mu.Unlock()
	return a.bundle.Catalog(l)
}

// Interfaces liste les interfaces (débit calculé côté frontend à partir
// des compteurs successifs).
func (a *App) Interfaces() ([]source.Interface, error) { return source.Interfaces() }

// Backends liste les backends et leur disponibilité.
func (a *App) Backends() []source.Backend { return source.Backends() }

// StartOptions sont choisies sur le premier écran.
type StartOptions struct {
	Interface string `json:"interface"`
	Backend   string `json:"backend"`
	Promisc   bool   `json:"promisc"`
	Evidence  bool   `json:"evidence"` // garder les paquets d'alerte (pcapng)
}

// AckLegal enregistre que le rappel légal a été lu (une fois par session).
func (a *App) AckLegal() {
	a.mu.Lock()
	a.legalAck = true
	a.mu.Unlock()
}

// Start lance une capture live.
func (a *App) Start(o StartOptions) error {
	if o.Promisc {
		a.mu.Lock()
		ack := a.legalAck
		a.mu.Unlock()
		if !ack {
			return errors.New(a.tr.T("gui.legal_required"))
		}
	}
	src, err := source.Open(source.Options{Backend: o.Backend, Interface: o.Interface, Promisc: o.Promisc})
	if err != nil {
		if errors.Is(err, source.ErrUnsupported) {
			return errors.New(a.tr.T("cli.live_unsupported"))
		}
		return err
	}
	local, _ := netinfo.Gather()
	res, err := proc.Open(proc.Options{UseETW: true})
	if err != nil {
		res = proc.Nop{}
	}
	return a.run(src, local, res, true, o.Evidence)
}

// Replay rejoue un fichier choisi par l'utilisateur (pédagogie, analyse a
// posteriori). Sans chemin, une boîte de dialogue est ouverte.
func (a *App) Replay(path string) error {
	if path == "" && a.host != nil {
		p, err := a.host.OpenFileDialog(a.tr.T("gui.open_capture"))
		if err != nil || p == "" {
			return err
		}
		path = p
	}
	src, err := source.OpenFile(path)
	if err != nil {
		return err
	}
	return a.run(src, netinfo.New(), proc.Nop{}, false, true)
}

func (a *App) run(src source.Source, local *netinfo.Snapshot, res proc.Resolver, live, evidence bool) error {
	a.mu.Lock()
	if a.running {
		a.mu.Unlock()
		src.Close()
		res.Close()
		return errors.New(a.tr.T("gui.already_running"))
	}
	a.coll = sink.NewCollector()
	sinks := []event.Sink{a.coll}
	if a.evidence != "" {
		os.Remove(a.evidence)
		a.evidence = ""
	}
	if evidence {
		f, err := os.CreateTemp("", "tamis-preuves-*.pcapng")
		if err == nil {
			if ap, err := sink.NewAlertPcap(f); err == nil {
				sinks = append(sinks, ap)
				a.evidence = f.Name()
			} else {
				f.Close()
			}
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	a.cancel = cancel
	a.done = make(chan struct{})
	a.running = true
	a.runErr = ""
	a.paused = false
	coll := a.coll
	done := a.done
	a.mu.Unlock()

	eng := engine.New(engine.Options{Source: src, Local: local, Sinks: sinks, Proc: res, Live: live})
	go func() {
		err := eng.Run(ctx)
		res.Close()
		a.mu.Lock()
		a.running = false
		if err != nil {
			a.runErr = err.Error()
		}
		a.mu.Unlock()
		close(done)
	}()
	go a.pump(coll, done)
	return nil
}

// pump pousse au frontend un lot agrégé toutes les 250 ms (jamais un
// événement par paquet).
func (a *App) pump(c *sink.Collector, done chan struct{}) {
	t := time.NewTicker(250 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-t.C:
			a.flush(c)
		case <-done:
			a.flush(c)
			if a.host != nil {
				a.host.Emit("stopped", a.Info())
			}
			return
		}
	}
}

func (a *App) flush(c *sink.Collector) {
	a.mu.Lock()
	paused, tr := a.paused, a.tr
	a.mu.Unlock()
	if paused || a.host == nil {
		return
	}
	b := c.TakeBatch()
	if b == nil {
		return
	}
	for i := range b.Alerts {
		b.Alerts[i] = tr.Localized(&b.Alerts[i])
	}
	a.host.Emit("batch", b)
}

// Stop arrête la capture.
func (a *App) Stop() {
	a.mu.Lock()
	cancel, done := a.cancel, a.done
	a.mu.Unlock()
	if cancel != nil {
		cancel()
		<-done
	}
}

// Pause gèle l'affichage (la capture continue et s'agrège).
func (a *App) Pause(p bool) {
	a.mu.Lock()
	a.paused = p
	a.mu.Unlock()
}

// Snapshot renvoie l'état complet (rechargement, changement de langue).
func (a *App) Snapshot() sink.Snapshot {
	a.mu.Lock()
	c, tr := a.coll, a.tr
	a.mu.Unlock()
	if c == nil {
		return sink.Snapshot{}
	}
	s := c.Snapshot()
	for i := range s.Alerts {
		s.Alerts[i] = tr.Localized(&s.Alerts[i])
	}
	return s
}

// Dissect renvoie le détail champ par champ du paquet d'une alerte.
func (a *App) Dissect(alertID uint64) []dissect.Layer {
	a.mu.Lock()
	c := a.coll
	a.mu.Unlock()
	if c == nil {
		return nil
	}
	return c.Dissect(alertID)
}

// SaveReport écrit le rapport HTML de la session ; renvoie le chemin.
func (a *App) SaveReport(anonymize bool) (string, error) {
	a.mu.Lock()
	c, tr := a.coll, a.tr
	a.mu.Unlock()
	if c == nil || a.host == nil {
		return "", errors.New(tr.T("gui.nothing_to_save"))
	}
	p, err := a.host.SaveFileDialog(tr.T("gui.save_report"), "tamis-"+time.Now().Format("2006-01-02_1504")+".html", "*.html")
	if err != nil || p == "" {
		return "", err
	}
	f, err := os.Create(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	var an = anonymizer(anonymize)
	host, _ := os.Hostname()
	return p, sink.WriteReport(f, c.Snapshot(), tr, an, sink.ReportMeta{Version: a.Version, Hostname: an.String(host)})
}

// SaveEvidence copie le pcapng des paquets d'alerte ; renvoie le chemin.
func (a *App) SaveEvidence() (string, error) {
	a.mu.Lock()
	ev, tr, running := a.evidence, a.tr, a.running
	a.mu.Unlock()
	if ev == "" || a.host == nil {
		return "", errors.New(tr.T("gui.no_evidence"))
	}
	if running {
		return "", errors.New(tr.T("gui.stop_first"))
	}
	p, err := a.host.SaveFileDialog(tr.T("gui.save_evidence"), "tamis-preuves.pcapng", "*.pcapng")
	if err != nil || p == "" {
		return "", err
	}
	return p, copyFile(ev, p)
}

// Shutdown est appelé à la fermeture de la fenêtre.
func (a *App) Shutdown() {
	a.Stop()
	a.mu.Lock()
	if a.evidence != "" {
		os.Remove(a.evidence)
	}
	a.mu.Unlock()
}

func copyFile(from, to string) error {
	if filepath.Clean(from) == filepath.Clean(to) {
		return nil
	}
	in, err := os.Open(from)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.Create(to)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return fmt.Errorf("copie : %w", err)
	}
	return out.Close()
}

func anonymizer(on bool) *anon.Anonymizer {
	if !on {
		return nil
	}
	local, _ := netinfo.Gather()
	return anon.New(local.IsLocalAddr, nil)
}
