package detect

import (
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/maxb1906/tamis/internal/decode"
	"github.com/maxb1906/tamis/internal/event"
)

// suspiciousNames sont des noms qui ne devraient jamais recevoir de réponse
// en multidiffusion : une réponse est la signature d'un outil comme
// Responder.
var suspiciousNames = map[string]bool{
	"wpad": true, "isatap": true, "proxy": true, "wpad.local": true, "isatap.local": true,
}

// NameSpoof surveille LLMNR, NBT-NS et mDNS : requêtes émises par le poste
// (configuration à durcir, cf. Aplomb) et réponses d'un hôte tiers à des
// noms qui ne devraient pas exister.
type NameSpoof struct {
	cfg       Config
	queriers  map[string]bool                // famille|hôte déjà signalé
	nxNames   map[string]time.Time           // noms en NXDOMAIN dans le DNS
	responder map[netip.Addr]*responderState // réponses par hôte
}

type responderState struct {
	names map[string]time.Time // nom (A/AAAA/NB) → dernière réponse
	mac   [6]byte
}

const (
	poisonWindow   = 5 * time.Minute
	poisonMinNames = 3
)

// NewNameSpoof crée le détecteur.
func NewNameSpoof(cfg Config) *NameSpoof {
	return &NameSpoof{
		cfg: cfg, queriers: map[string]bool{}, nxNames: map[string]time.Time{},
		responder: map[netip.Addr]*responderState{},
	}
}

func (d *NameSpoof) Name() string { return "namespoof" }
func (d *NameSpoof) Layer2() bool { return false }

// baseName normalise un nom pour comparaison : minuscules, sans point
// final ni suffixe « .local » pour mDNS.
func baseName(family string, raw []byte) string {
	var nb [16]byte
	if family == NameNBNS {
		n, _, ok := decode.NetBIOSName(raw, nb[:])
		if !ok {
			return ""
		}
		return strings.ToLower(SafeName(n))
	}
	s := strings.ToLower(strings.TrimSuffix(SafeName(raw), "."))
	if family == NameMDNS {
		s = strings.TrimSuffix(s, ".local")
	}
	return s
}

func firstLabel(s string) string {
	if i := strings.IndexByte(s, '.'); i >= 0 {
		return s[:i]
	}
	return s
}

func (d *NameSpoof) Observe(o *Obs, out Emitter) {
	m := o.DNS
	if m == nil {
		return
	}
	f := o.Frame
	if o.DNSFamily == NameDNS {
		// mémorise les noms inexistants dans le DNS : une réponse LLMNR/NBT-NS
		// à l'un d'eux est suspecte
		if m.QR && m.RCode == decode.DNSRCodeNXDomain && m.NQuestions > 0 {
			d.nxNames = bounded(d.nxNames, 4096)
			d.nxNames[firstLabel(baseName(NameDNS, m.Name(m.Questions[0].Name)))] = o.Time
		}
		return
	}
	fam := o.DNSFamily
	if !m.QR {
		d.query(o, out, fam)
		return
	}
	// mDNS : les annonces non sollicitées des équipements (imprimantes,
	// Chromecast…) sont normales ; on ne retient que les A/AAAA.
	st := d.responder[f.Src]
	for i := 0; i < m.NRecords; i++ {
		r := &m.Records[i]
		if r.Section != decode.DNSAnswer {
			continue
		}
		if r.Type != decode.DNSTypeA && r.Type != decode.DNSTypeAAAA && !(fam == NameNBNS && r.Type == decode.NBNSTypeNB) {
			continue
		}
		name := baseName(fam, m.Name(r.Name))
		if name == "" || strings.HasPrefix(name, "_") {
			continue
		}
		if st == nil {
			d.responder = bounded(d.responder, 4096)
			st = &responderState{names: map[string]time.Time{}}
			if f.HasEth {
				st.mac = f.Eth.Src
			}
			d.responder[f.Src] = st
		}
		if len(st.names) < 256 {
			st.names[name] = o.Time
		}
		answer := RecordString(fam, m, r)
		lbl := firstLabel(name)

		// 1. réponse à un nom qui ne devrait pas exister
		if suspiciousNames[name] || suspiciousNames[lbl] {
			a := newAlert(o, o.Time, d.Name(), "poison_wpad", event.Critical, fam+"|"+f.Src.String()+"|"+lbl)
			d.fill(a, o, fam, name, answer)
			out.Alert(a)
		}
		// 2. réponse à un nom inexistant dans le DNS
		if t, ok := d.nxNames[lbl]; ok && o.Time.Sub(t) < 10*time.Minute && fam != NameMDNS {
			a := newAlert(o, o.Time, d.Name(), "poison_nxdomain", event.High, fam+"|"+f.Src.String()+"|"+lbl)
			d.fill(a, o, fam, name, answer)
			out.Alert(a)
		}
	}
	// 3. un même hôte qui répond pour beaucoup de noms différents
	if st != nil {
		n := 0
		var names []string
		for nm, t := range st.names {
			if o.Time.Sub(t) <= poisonWindow {
				n++
				names = append(names, nm)
			}
		}
		if n >= poisonMinNames {
			sort.Strings(names)
			if len(names) > 10 {
				names = names[:10]
			}
			a := newAlert(o, o.Time, d.Name(), "poison_many_names", event.Critical, fam+"|"+f.Src.String())
			a.Params["protocol"] = familyLabel(fam)
			a.Params["responder"] = f.Src.String()
			a.Params["count"] = strconv.Itoa(n)
			ev(a, "protocol", familyLabel(fam))
			ev(a, "responder", f.Src.String())
			if st.mac != [6]byte{} {
				ev(a, "responder_mac", MACString(st.mac))
			}
			ev(a, "names", strings.Join(names, ", "))
			out.Alert(a)
		}
	}
}

func (d *NameSpoof) fill(a *event.Alert, o *Obs, fam, name, answer string) {
	f := o.Frame
	a.Params["protocol"] = familyLabel(fam)
	a.Params["name"] = name
	a.Params["responder"] = f.Src.String()
	ev(a, "protocol", familyLabel(fam))
	ev(a, "name", name)
	ev(a, "responder", f.Src.String())
	if f.HasEth {
		ev(a, "responder_mac", MACString(f.Eth.Src))
	}
	ev(a, "answer", answer)
	ev(a, "victim", f.Dst.String())
	if fam == NameLLMNR {
		a.Aplomb = "SYS-004"
	} else if fam == NameNBNS {
		a.Aplomb = "SYS-005"
	}
}

func (d *NameSpoof) query(o *Obs, out Emitter, fam string) {
	f := o.Frame
	m := o.DNS
	if m.NQuestions == 0 || !d.cfg.Local.IsLocal(f.Src) {
		return
	}
	name := baseName(fam, m.Name(m.Questions[0].Name))
	key := fam + "|" + f.Src.String()
	if d.queriers[key] {
		return
	}
	d.queriers = bounded(d.queriers, 4096)
	d.queriers[key] = true
	sev := event.Medium
	code := "llmnr_query"
	switch fam {
	case NameNBNS:
		code = "nbns_query"
	case NameMDNS:
		code = "mdns_query"
		sev = event.Info
	}
	a := newAlert(o, o.Time, d.Name(), code, sev, f.Src.String())
	a.Params["host"] = f.Src.String()
	a.Params["name"] = name
	ev(a, "host", f.Src.String())
	ev(a, "name", name)
	ev(a, "type", DNSTypeName(m.Questions[0].Type))
	switch fam {
	case NameLLMNR:
		a.Aplomb = "SYS-004"
	case NameNBNS:
		a.Aplomb = "SYS-005"
	}
	out.Alert(a)
}

func familyLabel(f string) string {
	switch f {
	case NameLLMNR:
		return "LLMNR"
	case NameNBNS:
		return "NBT-NS"
	case NameMDNS:
		return "mDNS"
	}
	return "DNS"
}

func (d *NameSpoof) Tick(now time.Time, _ Emitter) {
	for ip, st := range d.responder {
		for n, t := range st.names {
			if now.Sub(t) > poisonWindow {
				delete(st.names, n)
			}
		}
		if len(st.names) == 0 {
			delete(d.responder, ip)
		}
	}
}
