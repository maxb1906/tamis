package sink

import (
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/maxb1906/tamis/internal/dissect"
	"github.com/maxb1906/tamis/internal/event"
)

// Bornes mémoire du collecteur (objectif : < 50 Mo sur une heure).
const (
	maxAlerts   = 5000
	maxDNSKeys  = 20000
	maxFlows    = 20000
	maxDissects = 2000
)

// DNSAgg agrège les résolutions d'un nom.
type DNSAgg struct {
	Name      string    `json:"name"`
	Type      string    `json:"type"`
	Transport string    `json:"transport"`
	Queries   int       `json:"queries"`
	Responses int       `json:"responses"`
	NXDomain  int       `json:"nxdomain"`
	RCode     string    `json:"rcode,omitempty"`
	Clients   []string  `json:"clients"`
	Servers   []string  `json:"servers"`
	Answers   []string  `json:"answers,omitempty"`
	Processes []string  `json:"processes,omitempty"`
	First     time.Time `json:"first"`
	Last      time.Time `json:"last"`
}

type dnsKey struct{ name, typ, transport string }

// ProcAgg agrège les flux d'un processus.
type ProcAgg struct {
	Process   string   `json:"process"`
	PID       uint32   `json:"pid"`
	Path      string   `json:"exe,omitempty"`
	Service   string   `json:"service,omitempty"`
	Publisher string   `json:"publisher,omitempty"`
	Flows     int      `json:"flows"`
	BytesOut  uint64   `json:"bytesOut"`
	BytesIn   uint64   `json:"bytesIn"`
	Dests     []string `json:"dests"` // domaines / SNI / IP les plus vus
}

// Batch est un lot de changements envoyé périodiquement au frontend.
type Batch struct {
	Alerts []event.Alert `json:"alerts,omitempty"` // nouvelles ou mises à jour
	DNS    []DNSAgg      `json:"dns,omitempty"`
	Flows  []event.Flow  `json:"flows,omitempty"`
	Noise  []event.Noise `json:"noise,omitempty"`
	Stats  *event.Stats  `json:"stats,omitempty"`
}

// Collector garde en mémoire l'état agrégé de la session. Il sert à la GUI
// (lots périodiques) et au rapport HTML. Il est sûr pour un usage
// concurrent : le pipeline écrit, la GUI lit.
type Collector struct {
	mu       sync.Mutex
	alerts   map[uint64]*event.Alert
	order    []uint64
	dns      map[dnsKey]*DNSAgg
	flows    map[uint64]*event.Flow
	noise    []event.Noise
	stats    event.Stats
	dissects map[uint64][]dissect.Layer

	dirtyAlerts map[uint64]bool
	dirtyDNS    map[dnsKey]bool
	dirtyFlows  map[uint64]bool
	dirtyNoise  bool
	dirtyStats  bool
}

// NewCollector crée un collecteur vide.
func NewCollector() *Collector {
	return &Collector{
		alerts: map[uint64]*event.Alert{}, dns: map[dnsKey]*DNSAgg{}, flows: map[uint64]*event.Flow{},
		dissects: map[uint64][]dissect.Layer{}, dirtyAlerts: map[uint64]bool{}, dirtyDNS: map[dnsKey]bool{},
		dirtyFlows: map[uint64]bool{},
	}
}

func addUniq(list []string, v string, max int) []string {
	if v == "" {
		return list
	}
	for _, x := range list {
		if x == v {
			return list
		}
	}
	if len(list) >= max {
		return list
	}
	return append(list, v)
}

// Handle implémente event.Sink.
func (c *Collector) Handle(ev event.Event) {
	c.mu.Lock()
	defer c.mu.Unlock()
	switch ev.Kind {
	case event.KindAlert, event.KindAlertUpdate:
		a := *ev.Alert
		if old, ok := c.alerts[a.ID]; ok {
			*old = a
		} else {
			if len(c.order) >= maxAlerts {
				// on oublie la plus ancienne alerte de faible sévérité
				for i, id := range c.order {
					if c.alerts[id].Severity < event.High {
						delete(c.alerts, id)
						delete(c.dissects, id)
						c.order = append(c.order[:i], c.order[i+1:]...)
						break
					}
				}
				if len(c.order) >= maxAlerts {
					return
				}
			}
			c.alerts[a.ID] = &a
			c.order = append(c.order, a.ID)
		}
		c.dirtyAlerts[a.ID] = true
	case event.KindDNS:
		q := ev.DNS
		k := dnsKey{strings.ToLower(q.Name), q.Type, q.Transport}
		agg := c.dns[k]
		if agg == nil {
			if len(c.dns) >= maxDNSKeys {
				return
			}
			agg = &DNSAgg{Name: q.Name, Type: q.Type, Transport: q.Transport, First: q.Time}
			c.dns[k] = agg
		}
		if q.Response {
			agg.Responses++
			agg.RCode = q.RCode
			if q.RCode == "NXDOMAIN" {
				agg.NXDomain++
			}
			for _, a := range q.Answers {
				agg.Answers = addUniq(agg.Answers, a, 8)
			}
		} else {
			agg.Queries++
		}
		agg.Clients = addUniq(agg.Clients, q.Client, 8)
		agg.Servers = addUniq(agg.Servers, q.Server, 4)
		agg.Processes = addUniq(agg.Processes, q.Process, 4)
		if q.Time.After(agg.Last) {
			agg.Last = q.Time
		}
		c.dirtyDNS[k] = true
	case event.KindFlow, event.KindFlowEnd:
		f := *ev.Flow
		if _, ok := c.flows[f.ID]; !ok && len(c.flows) >= maxFlows {
			c.evictFlow()
		}
		c.flows[f.ID] = &f
		c.dirtyFlows[f.ID] = true
	case event.KindNoise:
		c.noise = append(c.noise[:0], ev.Noise...)
		c.dirtyNoise = true
	case event.KindStats:
		c.stats = *ev.Stats
		c.dirtyStats = true
	}
}

// evictFlow retire le plus ancien flux terminé (ou le plus ancien tout court).
func (c *Collector) evictFlow() {
	var victim uint64
	var oldest time.Time
	for id, f := range c.flows {
		if f.Ended && (victim == 0 || f.Last.Before(oldest)) {
			victim, oldest = id, f.Last
		}
	}
	if victim == 0 {
		for id, f := range c.flows {
			if victim == 0 || f.Last.Before(oldest) {
				victim, oldest = id, f.Last
			}
		}
	}
	delete(c.flows, victim)
	delete(c.dirtyFlows, victim)
}

// Packet implémente event.Evidence : la première trame de chaque alerte est
// disséquée (en-têtes et métadonnées seulement) pour la vue détaillée.
func (c *Collector) Packet(a *event.Alert, _ time.Time, link uint16, _ int, data []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.dissects[a.ID]; ok || len(c.dissects) >= maxDissects {
		return
	}
	c.dissects[a.ID] = dissect.Packet(int(link), data)
}

// Close implémente event.Sink.
func (c *Collector) Close() error { return nil }

// Dissect renvoie la vue champ par champ du paquet d'une alerte.
func (c *Collector) Dissect(id uint64) []dissect.Layer {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.dissects[id]
}

// TakeBatch renvoie les changements depuis le dernier appel (nil si rien).
func (c *Collector) TakeBatch() *Batch {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.dirtyAlerts) == 0 && len(c.dirtyDNS) == 0 && len(c.dirtyFlows) == 0 && !c.dirtyNoise && !c.dirtyStats {
		return nil
	}
	b := &Batch{}
	for id := range c.dirtyAlerts {
		if a, ok := c.alerts[id]; ok {
			b.Alerts = append(b.Alerts, *a)
		}
	}
	sort.Slice(b.Alerts, func(i, j int) bool { return b.Alerts[i].ID < b.Alerts[j].ID })
	for k := range c.dirtyDNS {
		if d, ok := c.dns[k]; ok {
			b.DNS = append(b.DNS, cloneDNS(d))
		}
	}
	for id := range c.dirtyFlows {
		if f, ok := c.flows[id]; ok {
			b.Flows = append(b.Flows, *f)
		}
	}
	if c.dirtyNoise {
		b.Noise = append([]event.Noise(nil), c.noise...)
	}
	if c.dirtyStats {
		s := c.stats
		b.Stats = &s
	}
	clear(c.dirtyAlerts)
	clear(c.dirtyDNS)
	clear(c.dirtyFlows)
	c.dirtyNoise, c.dirtyStats = false, false
	return b
}

func cloneDNS(d *DNSAgg) DNSAgg {
	c := *d
	c.Clients = append([]string(nil), d.Clients...)
	c.Servers = append([]string(nil), d.Servers...)
	c.Answers = append([]string(nil), d.Answers...)
	c.Processes = append([]string(nil), d.Processes...)
	return c
}

// Snapshot est l'état complet (rapport, rechargement de la GUI).
type Snapshot struct {
	Alerts    []event.Alert `json:"alerts"`
	DNS       []DNSAgg      `json:"dns"`
	Flows     []event.Flow  `json:"flows"`
	Processes []ProcAgg     `json:"processes"`
	Noise     []event.Noise `json:"noise"`
	Stats     event.Stats   `json:"stats"`
}

// Snapshot renvoie une copie de l'état complet. Les alertes sont triées par
// sévérité décroissante puis par heure.
func (c *Collector) Snapshot() Snapshot {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := Snapshot{Stats: c.stats, Noise: append([]event.Noise(nil), c.noise...)}
	for _, id := range c.order {
		s.Alerts = append(s.Alerts, *c.alerts[id])
	}
	sort.SliceStable(s.Alerts, func(i, j int) bool {
		if s.Alerts[i].Severity != s.Alerts[j].Severity {
			return s.Alerts[i].Severity > s.Alerts[j].Severity
		}
		return s.Alerts[i].Time.Before(s.Alerts[j].Time)
	})
	for _, d := range c.dns {
		s.DNS = append(s.DNS, cloneDNS(d))
	}
	sort.Slice(s.DNS, func(i, j int) bool {
		if s.DNS[i].Queries+s.DNS[i].Responses != s.DNS[j].Queries+s.DNS[j].Responses {
			return s.DNS[i].Queries+s.DNS[i].Responses > s.DNS[j].Queries+s.DNS[j].Responses
		}
		return s.DNS[i].Name < s.DNS[j].Name
	})
	procs := map[string]*ProcAgg{}
	dests := map[string]map[string]uint64{}
	for _, f := range c.flows {
		s.Flows = append(s.Flows, *f)
		key := f.Process
		if key == "" {
			key = "?"
		}
		key += "|" + itoa(f.PID)
		p := procs[key]
		if p == nil {
			p = &ProcAgg{Process: f.Process, PID: f.PID, Path: f.ExePath, Service: f.Service, Publisher: f.Publisher}
			procs[key] = p
			dests[key] = map[string]uint64{}
		}
		p.Flows++
		p.BytesOut += f.BytesOut
		p.BytesIn += f.BytesIn
		d := f.SNI
		if d == "" {
			d = f.Domain
		}
		if d == "" {
			d = f.Server
		}
		dests[key][d] += f.BytesOut + f.BytesIn
	}
	sort.Slice(s.Flows, func(i, j int) bool {
		return s.Flows[i].BytesIn+s.Flows[i].BytesOut > s.Flows[j].BytesIn+s.Flows[j].BytesOut
	})
	for k, p := range procs {
		ds := dests[k]
		names := make([]string, 0, len(ds))
		for n := range ds {
			names = append(names, n)
		}
		sort.Slice(names, func(i, j int) bool {
			if ds[names[i]] != ds[names[j]] {
				return ds[names[i]] > ds[names[j]]
			}
			return names[i] < names[j]
		})
		if len(names) > 8 {
			names = names[:8]
		}
		p.Dests = names
		s.Processes = append(s.Processes, *p)
	}
	sort.Slice(s.Processes, func(i, j int) bool {
		return s.Processes[i].BytesIn+s.Processes[i].BytesOut > s.Processes[j].BytesIn+s.Processes[j].BytesOut
	})
	return s
}

func itoa(v uint32) string {
	if v == 0 {
		return "0"
	}
	var b [10]byte
	i := len(b)
	for v > 0 {
		i--
		b[i] = byte('0' + v%10)
		v /= 10
	}
	return string(b[i:])
}
