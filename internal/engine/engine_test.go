package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/maxb1906/tamis/internal/event"
	"github.com/maxb1906/tamis/internal/i18n"
	"github.com/maxb1906/tamis/internal/netinfo"
	"github.com/maxb1906/tamis/internal/pktgen"
	"github.com/maxb1906/tamis/internal/sink"
	"github.com/maxb1906/tamis/internal/source"
)

const corpus = "../../testdata/pcap"

func scenario(t *testing.T, name string) pktgen.Scenario {
	for _, s := range pktgen.Scenarios() {
		if s.Name == name {
			return s
		}
	}
	t.Fatalf("scénario %q inconnu", name)
	return pktgen.Scenario{}
}

type result struct {
	snap    sink.Snapshot
	ndjson  []map[string]any
	evPcap  []byte
	stats   event.Stats
	disable []string
}

// replay rejoue un pcap du corpus avec la configuration locale du scénario.
func replay(t *testing.T, name string, local *netinfo.Snapshot) result {
	t.Helper()
	src, err := source.OpenFile(filepath.Join(corpus, name+".pcapng"))
	if err != nil {
		t.Fatal(err)
	}
	coll := sink.NewCollector()
	var nd, pc bytes.Buffer
	tr := i18n.MustDefault().Translator("fr")
	ap, err := sink.NewAlertPcap(&pc)
	if err != nil {
		t.Fatal(err)
	}
	e := New(Options{Source: src, Local: local, Sinks: []event.Sink{coll, sink.NewNDJSON(&nd, tr, nil), ap}})
	if err := e.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	var lines []map[string]any
	for _, l := range bytes.Split(bytes.TrimSpace(nd.Bytes()), []byte("\n")) {
		if len(l) == 0 {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal(l, &m); err != nil {
			t.Fatalf("NDJSON invalide : %v : %s", err, l)
		}
		lines = append(lines, m)
	}
	snap := coll.Snapshot()
	return result{snap: snap, ndjson: lines, evPcap: pc.Bytes(), stats: snap.Stats, disable: e.Disabled()}
}

func (r result) find(code string) *event.Alert {
	for i := range r.snap.Alerts {
		if r.snap.Alerts[i].Code == code {
			return &r.snap.Alerts[i]
		}
	}
	return nil
}

func (r result) expect(t *testing.T, code string, sev event.Severity) *event.Alert {
	t.Helper()
	a := r.find(code)
	if a == nil {
		var got []string
		for _, x := range r.snap.Alerts {
			got = append(got, x.Code+"/"+x.Severity.String())
		}
		t.Fatalf("alerte %s attendue, obtenu : %v", code, got)
	}
	if a.Severity != sev {
		t.Fatalf("%s : sévérité %s, attendu %s", code, a.Severity, sev)
	}
	return a
}

func evidence(a *event.Alert, name string) string {
	for _, f := range a.Evidence {
		if f.Name == name {
			return f.Value
		}
	}
	return ""
}

// Le corpus versionné doit correspondre aux scénarios (go run ./tools/genpcap).
func TestCorpusUpToDate(t *testing.T) {
	for _, s := range pktgen.Scenarios() {
		got, err := os.ReadFile(filepath.Join(corpus, s.Name+".pcapng"))
		if err != nil {
			t.Fatal(err)
		}
		var buf bytes.Buffer
		w, _ := source.NewPcapngWriter(&buf, "Tamis genpcap")
		for _, f := range s.Frames {
			_ = w.WritePacket(f.T, source.LinkEthernet, len(f.Data), f.Data, "")
		}
		_ = w.Flush()
		if !bytes.Equal(got, buf.Bytes()) {
			t.Errorf("%s.pcapng n'est plus à jour : lancer go run ./tools/genpcap", s.Name)
		}
	}
}

func TestARPSpoof(t *testing.T) {
	r := replay(t, "arp-spoof", scenario(t, "arp-spoof").Local)
	a := r.expect(t, "arp_gateway_changed", event.Critical)
	if evidence(a, "new_mac") != "de:ad:be:ef:00:01" || evidence(a, "old_mac") != "66:77:88:99:aa:bb" {
		t.Fatalf("preuve : %+v", a.Evidence)
	}
	r.expect(t, "arp_unsolicited", event.Critical)
	if a.Count < 2 {
		t.Fatalf("les annonces répétées doivent être fusionnées (compte %d)", a.Count)
	}
	if len(r.evPcap) < 100 {
		t.Fatal("le pcapng de preuve devrait contenir les trames ARP")
	}
	// relu : c'est un pcapng valide
	src, err := source.NewReader(bytes.NewReader(r.evPcap))
	if err != nil {
		t.Fatal(err)
	}
	p := source.NewPacket()
	if err := src.ReadPacket(p); err != nil {
		t.Fatal(err)
	}
}

func TestResponder(t *testing.T) {
	r := replay(t, "responder", scenario(t, "responder").Local)
	r.expect(t, "llmnr_query", event.Medium)
	r.expect(t, "nbns_query", event.Medium)
	w := r.expect(t, "poison_wpad", event.Critical)
	if w.Aplomb != "SYS-004" || evidence(w, "responder") != "192.168.1.66" {
		t.Fatalf("wpad : %+v", w)
	}
	r.expect(t, "poison_many_names", event.Critical)
	r.expect(t, "poison_nxdomain", event.High)
}

func TestMitm6(t *testing.T) {
	r := replay(t, "mitm6", scenario(t, "mitm6").Local)
	a := r.expect(t, "ipv6_mitm6", event.Critical)
	if evidence(a, "dns_servers") != "fe80::dead:beef" {
		t.Fatalf("preuve : %+v", a.Evidence)
	}
	r.expect(t, "ipv6_rogue_ra", event.High) // durée de vie nulle : un cran en dessous
	r.expect(t, "ipv6_dhcpv6_solicit", event.Info)
}

func TestTLSLegacy(t *testing.T) {
	r := replay(t, "tls-legacy", scenario(t, "tls-legacy").Local)
	c := r.expect(t, "tls_client_obsolete", event.High)
	if evidence(c, "sni") != "legacy.example.com" || evidence(c, "version_offered") != "TLS 1.0" {
		t.Fatalf("ClientHello : %+v", c.Evidence)
	}
	r.expect(t, "tls_server_obsolete", event.High)
	r.expect(t, "tls_server_weak_cipher", event.High)
	r.expect(t, "tls_client_weak_ciphers", event.Low)
	for _, a := range r.snap.Alerts {
		if strings.Contains(a.Flow, "198.51.100.20") {
			t.Fatalf("le flux TLS 1.3 ne doit rien déclencher : %s", a.Code)
		}
	}
	var legacy *event.Flow
	for i := range r.snap.Flows {
		if r.snap.Flows[i].SNI == "legacy.example.com" {
			legacy = &r.snap.Flows[i]
		}
	}
	if legacy == nil || legacy.Domain != "legacy.example.com" || legacy.TLSVersion != "TLS 1.0" || legacy.JA4 == "" {
		t.Fatalf("flux legacy : %+v", legacy)
	}
}

func TestDNSVolume(t *testing.T) {
	r := replay(t, "dns-volume", scenario(t, "dns-volume").Local)
	r.expect(t, "dns_clear", event.Low)
	n := r.expect(t, "dns_nxdomain_rate", event.Low)
	if n.Params["ratio"] == "" {
		t.Fatal("taux absent")
	}
	r.expect(t, "dns_dot", event.Info)
	r.expect(t, "dns_doh", event.Info)
	tcp := false
	for _, d := range r.snap.DNS {
		if d.Transport == "dns-tcp" && d.Name == "big.example.org" && d.Responses == 1 {
			tcp = true
		}
	}
	if !tcp {
		t.Fatal("DNS sur TCP non décodé")
	}
	if len(r.snap.DNS) < 100 {
		t.Fatalf("%d noms dans l'onglet DNS", len(r.snap.DNS))
	}
}

func TestIPv6Fragments(t *testing.T) {
	r := replay(t, "ipv6-frag", scenario(t, "ipv6-frag").Local)
	if r.stats.DecodeErrors != 0 {
		t.Fatalf("%d erreurs de décodage", r.stats.DecodeErrors)
	}
	found := map[string]bool{}
	for _, d := range r.snap.DNS {
		found[d.Name] = true
	}
	if !found["ipv6.example.net"] || !found["frag4.example.net"] {
		t.Fatalf("noms décodés : %v", found)
	}
}

func TestNoisy(t *testing.T) {
	r := replay(t, "noisy", scenario(t, "noisy").Local)
	a := r.expect(t, "noise_chatty", event.Info)
	if a.Params["protocol"] != "SSDP" {
		t.Fatalf("protocole %q", a.Params["protocol"])
	}
	if len(r.snap.Noise) == 0 || r.snap.Noise[0].Protocol != "SSDP" {
		t.Fatalf("classement du bruit : %+v", r.snap.Noise)
	}
}

// Zéro faux positif sur une capture saine de 30 minutes : seules restent
// des informations (DNS en clair vers le résolveur, par définition).
func TestHealthyNoFalsePositive(t *testing.T) {
	r := replay(t, "healthy", scenario(t, "healthy").Local)
	for _, a := range r.snap.Alerts {
		if a.Severity >= event.Medium {
			t.Errorf("faux positif : %s (%s) %+v", a.Code, a.Severity, a.Evidence)
		}
	}
	allowed := map[string]bool{"dns_clear": true}
	for _, a := range r.snap.Alerts {
		if !allowed[a.Code] {
			t.Errorf("alerte inattendue sur la capture saine : %s", a.Code)
		}
	}
	if r.stats.Packets != uint64(len(scenario(t, "healthy").Frames)) || r.stats.Dropped != 0 {
		t.Fatalf("stats : %+v", r.stats)
	}
	if len(r.snap.Processes) == 0 {
		t.Fatal("table des flux vide")
	}
}

// Sans couche 2 (raw socket), les détecteurs ARP sont désactivés et le disent.
func TestLayer2Disabled(t *testing.T) {
	src, _ := source.OpenFile(filepath.Join(corpus, "arp-spoof.pcapng"))
	e := New(Options{Source: noL2{src}})
	if len(e.Disabled()) != 1 || e.Disabled()[0] != "arp" {
		t.Fatalf("désactivés : %v", e.Disabled())
	}
	_ = src.Close()
}

type noL2 struct{ *source.FileSource }

func (n noL2) Info() source.Info { i := n.FileSource.Info(); i.Layer2 = false; return i }

func TestAnonymizedReport(t *testing.T) {
	r := replay(t, "responder", scenario(t, "responder").Local)
	var buf bytes.Buffer
	tr := i18n.MustDefault().Translator("en")
	if err := sink.WriteReport(&buf, r.snap, tr, nil, sink.ReportMeta{Version: "test"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "192.168.1.66") || !strings.Contains(buf.String(), "<html") {
		t.Fatal("rapport incomplet")
	}
}
