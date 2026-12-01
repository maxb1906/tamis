package cli

import (
	"bytes"
	"testing"
)

func TestExitCodes(t *testing.T) {
	var o, e bytes.Buffer
	if c := Main([]string{"inconnue"}, &o, &e); c != exitUsage {
		t.Errorf("commande inconnue : %d", c)
	}
	if c := Main([]string{"read"}, &o, &e); c != exitUsage {
		t.Errorf("read sans fichier : %d", c)
	}
	if c := Main([]string{"read", "--option-inconnue", "x.pcap"}, &o, &e); c != exitUsage {
		t.Errorf("option inconnue : %d", c)
	}
	if c := Main([]string{"read", "absent.pcapng"}, &o, &e); c != exitError {
		t.Errorf("fichier absent : %d", c)
	}
	if c := Main([]string{"version"}, &o, &e); c != 0 {
		t.Errorf("version : %d", c)
	}
}
