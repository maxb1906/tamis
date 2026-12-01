package main

import (
	"path/filepath"
	"testing"

	"github.com/maxb1906/socle/v2/suite/conformance"
)

// TestSuiteConformance vérifie « tamis suite » avec le kit de la suite, en
// rejouant une capture de test (la capture PktMon réelle exige Windows et
// les droits administrateur).
func TestSuiteConformance(t *testing.T) {
	if testing.Short() {
		t.Skip("compile l'exe")
	}
	pcap, _ := filepath.Abs(filepath.Join("testdata", "pcap", "responder.pcapng"))
	exe := conformance.Build(t, ".", "")
	r := conformance.Test(t, conformance.Options{Command: []string{exe}, Tool: "tamis", Params: map[string]any{"replay": pcap}})
	if len(r.Results) != 1 || r.Results[0].Counts.Total() == 0 || len(r.Results[0].Artifacts) != 3 {
		t.Fatalf("résultat : %+v", r.Results)
	}
}
