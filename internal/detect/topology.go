package detect

import (
	"net/netip"
	"strings"
	"time"

	"github.com/maxb1906/tamis/internal/decode"
)

// Topology alimente la table « Flux par processus » : il retient les
// réponses DNS (adresse → nom demandé) pour étiqueter chaque nouveau flux
// avec le domaine qui a mené à son adresse de destination, et reporte SNI,
// ALPN, version TLS et JA4 dans le flux. Il ne lève pas d'alerte.
type Topology struct {
	names map[netip.Addr]string
	order []netip.Addr
	cfg   Config
}

const topologyMaxNames = 16384

// NewTopology crée le détecteur.
func NewTopology(cfg Config) *Topology {
	return &Topology{cfg: cfg, names: make(map[netip.Addr]string, 1024)}
}

func (d *Topology) Name() string            { return "topology" }
func (d *Topology) Layer2() bool            { return false }
func (d *Topology) Tick(time.Time, Emitter) {}

// NameOf renvoie le dernier nom DNS associé à une adresse.
func (d *Topology) NameOf(a netip.Addr) string { return d.names[a] }

func (d *Topology) remember(a netip.Addr, name string) {
	if _, ok := d.names[a]; !ok {
		if len(d.order) >= topologyMaxNames {
			old := d.order[0]
			d.order = d.order[1:]
			delete(d.names, old)
		}
		d.order = append(d.order, a)
	}
	d.names[a] = name
}

func (d *Topology) Observe(o *Obs, _ Emitter) {
	if m := o.DNS; m != nil && m.QR && o.DNSFamily == NameDNS && m.NQuestions > 0 {
		qname := strings.TrimSuffix(SafeName(m.Name(m.Questions[0].Name)), ".")
		for i := 0; i < m.NRecords; i++ {
			r := &m.Records[i]
			if r.Section != decode.DNSAnswer {
				continue
			}
			switch {
			case r.Type == decode.DNSTypeA && len(r.Data) == 4:
				d.remember(netip.AddrFrom4([4]byte(r.Data)), qname)
			case r.Type == decode.DNSTypeAAAA && len(r.Data) == 16:
				d.remember(netip.AddrFrom16([16]byte(r.Data)), qname)
			}
		}
	}
	fl := o.Flow
	if fl == nil {
		return
	}
	if fl.Domain == "" && fl.PktsOut+fl.PktsIn <= 2 {
		fl.Domain = d.names[fl.Server.Addr()]
	}
	if h := o.TLS; h != nil {
		switch h.Type {
		case decode.TLSClientHello:
			if len(h.SNI) > 0 {
				fl.SNI = SafeName(h.SNI)
			}
			if a := h.FirstALPN(); len(a) > 0 {
				fl.ALPN = SafeName(a)
			}
			fl.TLSClient = h.MaxVersion()
			if fl.TLSVersion == 0 {
				fl.TLSVersion = fl.TLSClient
			}
			var buf [decode.JA4Len]byte
			fl.JA4 = string(h.JA4(buf[:0], false))
		case decode.TLSServerHello:
			fl.TLSVersion = h.NegotiatedVersion()
			fl.Cipher = h.CipherSuite
			if a := h.FirstALPN(); len(a) > 0 {
				fl.ALPN = SafeName(a)
			}
		}
	}
}
