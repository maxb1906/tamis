package engine

import (
	"bytes"
	"context"
	"testing"

	"github.com/maxb1906/tamis/internal/event"
	"github.com/maxb1906/tamis/internal/pktgen"
	"github.com/maxb1906/tamis/internal/sink"
	"github.com/maxb1906/tamis/internal/source"
)

// corpusBytes concatène les scénarios en un seul pcapng d'environ n trames.
func corpusBytes(b *testing.B, n int) ([]byte, int) {
	var buf bytes.Buffer
	w, _ := source.NewPcapngWriter(&buf, "bench")
	count := 0
	for count < n {
		for _, s := range pktgen.Scenarios() {
			for _, f := range s.Frames {
				_ = w.WritePacket(f.T, source.LinkEthernet, len(f.Data), f.Data, "")
				count++
			}
		}
	}
	_ = w.Flush()
	return buf.Bytes(), count
}

// BenchmarkPipeline mesure le débit du pipeline complet (décodage, flux,
// 7 détecteurs, collecteur) en paquets par seconde.
func BenchmarkPipeline(b *testing.B) {
	data, n := corpusBytes(b, 100000)
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		src, err := source.NewReader(bytes.NewReader(data))
		if err != nil {
			b.Fatal(err)
		}
		e := New(Options{Source: src, Local: pktgen.VictimLocal("present"), Sinks: []event.Sink{sink.NewCollector()}})
		if err := e.Run(context.Background()); err != nil {
			b.Fatal(err)
		}
	}
	b.ReportMetric(float64(n*b.N)/b.Elapsed().Seconds(), "pkt/s")
}
