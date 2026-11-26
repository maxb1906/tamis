// Commande genpcap : régénère le corpus de captures de référence
// (testdata/pcap) à partir des scénarios de internal/pktgen.
//
//	go run ./tools/genpcap
package main

import (
	"bytes"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"

	"github.com/maxb1906/tamis/internal/pktgen"
	"github.com/maxb1906/tamis/internal/source"
)

func main() {
	out := flag.String("o", "testdata/pcap", "dossier de sortie")
	flag.Parse()
	if err := os.MkdirAll(*out, 0o755); err != nil {
		log.Fatal(err)
	}
	for _, s := range pktgen.Scenarios() {
		data, err := Encode(s)
		if err != nil {
			log.Fatal(err)
		}
		p := filepath.Join(*out, s.Name+".pcapng")
		if err := os.WriteFile(p, data, 0o644); err != nil {
			log.Fatal(err)
		}
		fmt.Printf("%-28s %5d trames  %s\n", p, len(s.Frames), s.Description)
	}
}

// Encode sérialise un scénario en pcapng.
func Encode(s pktgen.Scenario) ([]byte, error) {
	var buf bytes.Buffer
	w, err := source.NewPcapngWriter(&buf, "Tamis genpcap")
	if err != nil {
		return nil, err
	}
	for _, f := range s.Frames {
		if err := w.WritePacket(f.T, source.LinkEthernet, len(f.Data), f.Data, ""); err != nil {
			return nil, err
		}
	}
	if err := w.Flush(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
