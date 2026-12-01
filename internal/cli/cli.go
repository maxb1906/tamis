// Package cli implémente l'interface en ligne de commande de Tamis (même
// binaire que la GUI) : tamis capture | read | interfaces | version.
package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/maxb1906/tamis/internal/anon"
	"github.com/maxb1906/tamis/internal/engine"
	"github.com/maxb1906/tamis/internal/event"
	"github.com/maxb1906/tamis/internal/i18n"
	"github.com/maxb1906/tamis/internal/netinfo"
	"github.com/maxb1906/tamis/internal/proc"
	"github.com/maxb1906/tamis/internal/sink"
	"github.com/maxb1906/tamis/internal/source"
)

// Version est renseignée à la compilation (-ldflags "-X …cli.Version=…").
var Version = "dev"

// IsCommand indique si args (sans le nom du programme) demande la CLI.
func IsCommand(args []string) bool {
	return len(args) > 0
}

// Main exécute la CLI et renvoie le code de sortie.
func Main(args []string, stdout, stderr io.Writer) int {
	b := i18n.MustDefault()
	tr := b.Translator(b.Detect())
	if len(args) == 0 {
		usage(stdout, tr)
		return 0
	}
	var err error
	switch args[0] {
	case "capture":
		err = runCapture(args[1:], stdout, stderr, false)
	case "read", "replay":
		err = runCapture(args[1:], stdout, stderr, true)
	case "interfaces", "ifaces":
		err = runInterfaces(stdout, tr)
	case "version", "--version", "-v":
		fmt.Fprintln(stdout, "tamis", Version)
	case "help", "-h", "--help", "/?":
		usage(stdout, tr)
	default:
		fmt.Fprintln(stderr, tr.T("cli.unknown_command", "cmd", args[0]))
		usage(stderr, tr)
		return exitUsage
	}
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		fmt.Fprintln(stderr, "tamis:", err)
		var ue usageError
		if errors.As(err, &ue) {
			return exitUsage
		}
		return exitError
	}
	return 0
}

// Codes de sortie de la CLI (contrat v2 des suites).
const (
	exitError = 3 // erreur d'exécution
	exitUsage = 7 // mauvaise utilisation (option, fichier manquant)
)

// usageError signale une erreur d'utilisation (code 7).
type usageError struct{ err error }

func (e usageError) Error() string { return e.err.Error() }
func (e usageError) Unwrap() error { return e.err }

func usage(w io.Writer, tr *i18n.Translator) {
	fmt.Fprintln(w, tr.T("cli.usage", "version", Version))
}

type options struct {
	iface, backend, filter       string
	promisc                      bool
	duration                     time.Duration
	report, ndjson, pcapAlerts   string
	anonymize, verbose, quiet    bool
	lang, minSev                 string
	localIPs, gateways, ipv6Mode string
	noETW                        bool
}

func (o *options) flags(fs *flag.FlagSet, file bool) {
	if !file {
		fs.StringVar(&o.iface, "i", "", "interface")
		fs.StringVar(&o.iface, "interface", "", "interface")
		fs.StringVar(&o.backend, "source", "auto", "auto|npcap|pktmon|rawsock")
		fs.BoolVar(&o.promisc, "promisc", false, "promiscuous")
		fs.StringVar(&o.filter, "filter", "", "BPF (npcap)")
		fs.DurationVar(&o.duration, "duration", 0, "durée")
		fs.BoolVar(&o.noETW, "no-etw", false, "sans ETW Kernel-Network")
	} else {
		fs.StringVar(&o.localIPs, "local-ip", "", "IP du poste (liste)")
		fs.StringVar(&o.gateways, "gateway", "", "passerelle ip=mac (liste)")
		fs.StringVar(&o.ipv6Mode, "ipv6", "unknown", "unknown|none|present")
	}
	fs.StringVar(&o.report, "report", "", "rapport HTML")
	fs.StringVar(&o.ndjson, "ndjson", "", "NDJSON (- = sortie standard)")
	fs.StringVar(&o.pcapAlerts, "pcap-alerts", "", "pcapng des paquets d'alerte")
	fs.BoolVar(&o.anonymize, "anonymize", false, "anonymiser les adresses tierces")
	fs.StringVar(&o.lang, "lang", "", "fr|en")
	fs.StringVar(&o.minSev, "min-severity", "low", "info|low|medium|high|critical")
	fs.BoolVar(&o.verbose, "verbose", false, "détail des alertes")
	fs.BoolVar(&o.quiet, "q", false, "silencieux")
}

// parseInterleaved accepte les drapeaux avant ou après les arguments.
func parseInterleaved(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		args = fs.Args()
		if len(args) == 0 {
			return pos, nil
		}
		pos = append(pos, args[0])
		args = args[1:]
	}
}

func runCapture(args []string, stdout, stderr io.Writer, file bool) error {
	name := "capture"
	if file {
		name = "read"
	}
	b := i18n.MustDefault()
	var o options
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	o.flags(fs, file)
	pos, err := parseInterleaved(fs, args)
	if err != nil {
		return usageError{err}
	}
	lang := o.lang
	if lang == "" {
		lang = b.Detect()
	}
	tr := b.Translator(lang)
	minSev, err := event.ParseSeverity(o.minSev)
	if err != nil {
		return usageError{err}
	}

	var src source.Source
	var local *netinfo.Snapshot
	var resolver proc.Resolver = proc.Nop{}
	live := !file
	if file {
		if len(pos) != 1 {
			return usageError{errors.New(tr.T("cli.read_needs_file"))}
		}
		fsrc, err := source.OpenFile(pos[0])
		if err != nil {
			return err
		}
		src = fsrc
		local, err = localFromFlags(o)
		if err != nil {
			return err
		}
	} else {
		if o.promisc {
			fmt.Fprintln(stderr, tr.T("legal.short"))
		}
		src, err = source.Open(source.Options{Backend: o.backend, Interface: o.iface, Promisc: o.promisc, Filter: o.filter})
		if err != nil {
			if errors.Is(err, source.ErrUnsupported) {
				return errors.New(tr.T("cli.live_unsupported"))
			}
			return errors.New(translateReasons(tr, err.Error()))
		}
		local, err = netinfo.Gather()
		if err != nil {
			fmt.Fprintln(stderr, "netinfo:", err)
		}
		resolver, err = proc.Open(proc.Options{UseETW: !o.noETW})
		if err != nil {
			fmt.Fprintln(stderr, "proc:", err)
			resolver = proc.Nop{}
		}
		defer resolver.Close()
	}
	info := src.Info()
	if !o.quiet {
		if file {
			fmt.Fprintln(stderr, tr.T("cli.reading", "file", info.Interface))
		} else {
			fmt.Fprintln(stderr, tr.T("cli.started", "backend", info.Backend, "iface", info.Interface))
		}
		if !info.Layer2 {
			fmt.Fprintln(stderr, tr.T("cli.no_layer2"))
		}
	}

	var an *anon.Anonymizer
	if o.anonymize {
		an = anon.New(local.IsLocalAddr, nil)
	}
	coll := sink.NewCollector()
	sinks := []event.Sink{coll}
	if !o.quiet {
		cw := stdout
		if o.ndjson == "-" {
			cw = stderr
		}
		c := sink.NewConsole(cw, tr, an, minSev)
		c.Verbose = o.verbose
		sinks = append(sinks, c)
	}
	if o.ndjson != "" {
		var w io.Writer = stdout
		if o.ndjson != "-" {
			f, err := os.Create(o.ndjson)
			if err != nil {
				return err
			}
			w = f
		}
		sinks = append(sinks, sink.NewNDJSON(w, tr, an))
	}
	var ap *sink.AlertPcap
	if o.pcapAlerts != "" {
		f, err := os.Create(o.pcapAlerts)
		if err != nil {
			return err
		}
		if ap, err = sink.NewAlertPcap(f); err != nil {
			return err
		}
		sinks = append(sinks, ap)
	}
	if o.report != "" {
		host, _ := os.Hostname()
		sinks = append(sinks, &sink.HTMLReport{Path: o.report, Collector: coll, Tr: tr, Anon: an,
			Meta: sink.ReportMeta{Version: Version, Hostname: an.String(host)}})
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	eng := engine.New(engine.Options{Source: src, Local: local, Sinks: sinks, Proc: resolver, Live: live, Duration: o.duration})
	err = eng.Run(ctx)
	s := coll.Snapshot()
	if !o.quiet {
		counts := map[event.Severity]int{}
		for _, a := range s.Alerts {
			counts[a.Severity]++
		}
		fmt.Fprintln(stderr, tr.T("cli.summary",
			"packets", fmt.Sprint(s.Stats.Packets), "flows", fmt.Sprint(len(s.Flows)), "alerts", fmt.Sprint(len(s.Alerts)),
			"critical", fmt.Sprint(counts[event.Critical]), "high", fmt.Sprint(counts[event.High]),
			"dropped", fmt.Sprint(s.Stats.Dropped+s.Stats.SourceDrops)))
		if o.report != "" && err == nil {
			fmt.Fprintln(stderr, tr.T("cli.report_written", "path", o.report))
		}
		if ap != nil {
			fmt.Fprintln(stderr, tr.T("cli.pcap_written", "path", o.pcapAlerts, "n", fmt.Sprint(ap.Count())))
		}
	}
	return err
}

// localFromFlags construit la configuration de référence d'un rejeu.
func localFromFlags(o options) (*netinfo.Snapshot, error) {
	s := netinfo.New()
	for _, v := range splitList(o.localIPs) {
		ip, err := netip.ParseAddr(v)
		if err != nil {
			return nil, fmt.Errorf("--local-ip : %w", err)
		}
		s.Addrs = append(s.Addrs, ip)
	}
	for _, v := range splitList(o.gateways) {
		ipS, macS, hasMAC := strings.Cut(v, "=")
		ip, err := netip.ParseAddr(ipS)
		if err != nil {
			return nil, fmt.Errorf("--gateway : %w", err)
		}
		s.Gateways = append(s.Gateways, ip)
		if hasMAC {
			m, err := netinfo.ParseMAC(macS)
			if err != nil {
				return nil, fmt.Errorf("--gateway : %w", err)
			}
			s.ARP[ip] = m
		}
	}
	switch o.ipv6Mode {
	case netinfo.IPv6Unknown, netinfo.IPv6None, netinfo.IPv6Present:
		s.IPv6Mode = o.ipv6Mode
	default:
		return nil, fmt.Errorf("--ipv6 : %q (unknown|none|present)", o.ipv6Mode)
	}
	return s, nil
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func runInterfaces(w io.Writer, tr *i18n.Translator) error {
	fmt.Fprintln(w, tr.T("cli.backends"))
	for _, b := range source.Backends() {
		state := tr.T("cli.available")
		if !b.Available {
			state = tr.T("cli.unavailable") + " — " + tr.T(b.Reason)
		}
		l2 := ""
		if b.Layer2 {
			l2 = " (L2)"
		}
		fmt.Fprintf(w, "  %-8s%s %s %s\n", b.Name, l2, state, b.Detail)
	}
	ifs, err := source.Interfaces()
	if err != nil {
		return err
	}
	fmt.Fprintln(w, tr.T("cli.interfaces"))
	for _, i := range ifs {
		if i.Loopback {
			continue
		}
		up := "down"
		if i.Up {
			up = "up"
		}
		fmt.Fprintf(w, "  [%d] %-20s %-4s %-17s %s\n      %s\n", i.Index, i.Name, up, i.MAC, strings.Join(i.Addresses, ", "), i.Description)
	}
	return nil
}

// translateReasons traduit les clés « backend.reason.* » contenues dans un
// message d'erreur de source.
func translateReasons(tr *i18n.Translator, msg string) string {
	for _, k := range []string{"npcap_missing", "pktmon_missing", "pktmon_busy", "admin", "not_windows"} {
		key := "backend.reason." + k
		msg = strings.ReplaceAll(msg, key, tr.T(key))
	}
	return msg
}
