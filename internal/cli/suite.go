package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/maxb1906/socle/v2/suite"

	"github.com/maxb1906/tamis/internal/engine"
	"github.com/maxb1906/tamis/internal/event"
	"github.com/maxb1906/tamis/internal/i18n"
	"github.com/maxb1906/tamis/internal/netinfo"
	"github.com/maxb1906/tamis/internal/proc"
	"github.com/maxb1906/tamis/internal/sink"
	"github.com/maxb1906/tamis/internal/source"
)

// MaxSuiteDuration borne la capture en mode suite (durée toujours bornée).
const MaxSuiteDuration = 30 * time.Minute

// SuiteTool implémente « tamis suite » : le contrat de la console Géomètre
// (github.com/maxb1906/socle/suite). Capture PktMon (intégré à Windows,
// sans Npcap) pendant une durée bornée, sans mode promiscuous ni charge
// utile conservée : rapport HTML, alertes NDJSON et pcapng des seuls
// paquets d'alerte dans --out.
type SuiteTool struct{}

// Manifest implémente suite.Tool.
func (SuiteTool) Manifest() suite.Manifest {
	b := i18n.MustDefault()
	fr, nl, en := b.Translator("fr"), b.Translator("nl"), b.Translator("en")
	return suite.Manifest{
		Tool: "tamis", Version: Version, Domain: "trafic", Scope: suite.ScopeMachine,
		Profiles: []suite.Profile{{
			ID:        "capture",
			Label:     suite.T3(fr.T("suite.label"), nl.T("suite.label"), en.T("suite.label")),
			Admin:     suite.AdminRequired,
			Remote:    true,
			DurationS: 300,
			// duree : 5 min par défaut, 30 min au plus ; source : pktmon | auto ;
			// replay : rejouer un fichier pcap/pcapng (tests, analyse hors ligne).
			Params:    map[string]any{"duree": "5m", "source": "pktmon", "replay": ""},
			Footprint: suite.T3(fr.T("suite.footprint"), nl.T("suite.footprint"), en.T("suite.footprint")),
		}},
		Outputs: []string{"html", "ndjson", "pcapng"},
	}
}

// Run implémente suite.Tool.
func (SuiteTool) Run(ctx context.Context, req *suite.Request, em *suite.Emitter) (*suite.Result, error) {
	b := i18n.MustDefault()
	tr := b.Translator(req.ReportLang)
	fr, nl, en := b.Translator("fr"), b.Translator("nl"), b.Translator("en")
	dur := req.ParamDuration("duree", 5*time.Minute)
	if dur <= 0 {
		dur = 5 * time.Minute
	}
	dur = min(dur, MaxSuiteDuration)
	var src source.Source
	var local *netinfo.Snapshot
	var resolver proc.Resolver = proc.Nop{}
	replay := req.Param("replay", "")
	live := replay == ""
	if live {
		var err error
		src, err = source.Open(source.Options{Backend: req.Param("source", "pktmon")})
		if errors.Is(err, source.ErrUnsupported) {
			return &suite.Result{Status: suite.StatusError, Summary: suite.T3(fr.T("cli.live_unsupported"), nl.T("cli.live_unsupported"), en.T("cli.live_unsupported")),
				Gaps: []suite.Gap{{Reason: suite.GapNotWindows, Impact: suite.T3(fr.T("suite.no_capture"), nl.T("suite.no_capture"), en.T("suite.no_capture"))}}}, nil
		}
		if err != nil {
			msg := err.Error()
			return &suite.Result{Status: suite.StatusError, Summary: suite.T3(translateReasons(fr, msg), translateReasons(nl, msg), translateReasons(en, msg)),
				Gaps: []suite.Gap{{Reason: suite.GapNotAdmin, Impact: suite.T3(fr.T("suite.no_capture"), nl.T("suite.no_capture"), en.T("suite.no_capture"))}}}, nil
		}
		if local, err = netinfo.Gather(); err != nil {
			em.Warn("netinfo: " + err.Error())
		}
		if r, err := proc.Open(proc.Options{UseETW: true}); err == nil {
			resolver = r
			defer r.Close()
		}
	} else {
		var err error
		if src, err = source.OpenFile(replay); err != nil {
			return nil, err
		}
		local = netinfo.New()
	}
	info := src.Info()
	em.Phase("capture", suite.T3(fr.T("cli.started", "backend", info.Backend, "iface", info.Interface), nl.T("cli.started", "backend", info.Backend, "iface", info.Interface), en.T("cli.started", "backend", info.Backend, "iface", info.Interface)))

	coll := sink.NewCollector()
	alertsFile, err := os.Create(filepath.Join(req.Out, "tamis-alertes.ndjson"))
	if err != nil {
		return nil, err
	}
	pcapFile, err := os.Create(filepath.Join(req.Out, "tamis-alertes.pcapng"))
	if err != nil {
		alertsFile.Close()
		return nil, err
	}
	ap, err := sink.NewAlertPcap(pcapFile)
	if err != nil {
		alertsFile.Close()
		pcapFile.Close()
		return nil, err
	}
	host, _ := os.Hostname()
	sinks := []event.Sink{coll, sink.NewNDJSON(alertsFile, tr, nil), ap,
		&sink.HTMLReport{Path: filepath.Join(req.Out, "tamis-rapport.html"), Collector: coll, Tr: tr, Meta: sink.ReportMeta{Version: Version, Hostname: host}}}
	eng := engine.New(engine.Options{Source: src, Local: local, Sinks: sinks, Proc: resolver, Live: live, Duration: dur})
	if live {
		start := time.Now()
		tick := time.NewTicker(2 * time.Second)
		defer tick.Stop()
		go func() {
			for {
				select {
				case <-ctx.Done():
					return
				case <-tick.C:
					em.Progress(int(100 * time.Since(start) / dur))
				}
			}
		}()
	}
	runErr := eng.Run(ctx)
	alertsFile.Close()
	pcapFile.Close()
	if runErr != nil && ctx.Err() == nil {
		return nil, runErr
	}
	s := coll.Snapshot()
	res := &suite.Result{}
	for _, a := range s.Alerts {
		af, an, ae := fr.Localized(&a), nl.Localized(&a), en.Localized(&a)
		sev := suite.Severity(a.Severity.String())
		f := suite.Finding{ID: fmt.Sprintf("TAM-%s-%d", a.Code, a.ID), Severity: sev, TitleKey: "alert." + a.Code + ".title", Params: a.Params,
			Title: suite.T3(af.Title, an.Title, ae.Title), Hint: suite.T3(af.Fix, an.Fix, ae.Fix), Ref: "tamis-rapport.html"}
		res.Counts.Add(sev)
		res.Findings = append(res.Findings, f)
		em.Finding(f)
	}
	pairs := func(t *i18n.Translator) string {
		return t.T("suite.summary", "duration", dur.String(), "packets", fmt.Sprint(s.Stats.Packets), "flows", fmt.Sprint(len(s.Flows)),
			"alerts", fmt.Sprint(len(s.Alerts)), "dropped", fmt.Sprint(s.Stats.Dropped+s.Stats.SourceDrops))
	}
	res.Summary = suite.T3(pairs(fr), pairs(nl), pairs(en))
	if !info.Layer2 {
		res.Gaps = append(res.Gaps, suite.Gap{Reason: "no_layer2", Impact: suite.T3(fr.T("cli.no_layer2"), nl.T("cli.no_layer2"), en.T("cli.no_layer2"))})
	}
	return res, nil
}
