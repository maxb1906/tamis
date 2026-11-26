// Package detect contient les détecteurs de sécurité de Tamis, un par
// fichier, derrière l'interface Detector.
//
// Les détecteurs reçoivent des observations (trame décodée + messages
// applicatifs + flux) depuis le goroutine de traitement et produisent des
// alertes. Ils raisonnent sur l'horodatage des paquets, pas sur l'horloge
// murale, pour que le rejeu d'un pcap donne exactement les mêmes alertes.
package detect

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/maxb1906/tamis/internal/decode"
	"github.com/maxb1906/tamis/internal/event"
	"github.com/maxb1906/tamis/internal/flow"
	"github.com/maxb1906/tamis/internal/netinfo"
)

// Famille d'un message de résolution de noms.
const (
	NameDNS   = "dns"
	NameMDNS  = "mdns"
	NameLLMNR = "llmnr"
	NameNBNS  = "nbns"
)

// Obs est une observation : un paquet et ce qui en a été décodé. Les
// pointeurs vers des messages sont nil quand le message est absent. Tout
// est réutilisé au paquet suivant : un détecteur copie ce qu'il garde.
type Obs struct {
	Time  time.Time
	Frame *decode.Frame
	Len   int // longueur sur le fil

	Flow     *flow.Flow
	ToServer bool

	DNS       *decode.DNS
	DNSFamily string // NameDNS, NameMDNS, NameLLMNR, NameNBNS
	DNSTCP    bool

	TLS    *decode.TLSHello
	NDP    *decode.NDP
	DHCPv6 *decode.DHCPv6
	DHCP   *decode.DHCP
	SSDP   *decode.SSDP
}

// Emitter reçoit les productions des détecteurs.
type Emitter interface {
	Alert(a *event.Alert)
	DNS(q *event.DNSQuery)
	Noise(n []event.Noise)
}

// Detector est un détecteur.
type Detector interface {
	Name() string
	// Layer2 indique que le détecteur a besoin des trames Ethernet (ARP,
	// NDP) : il est désactivé avec le backend raw socket.
	Layer2() bool
	Observe(o *Obs, out Emitter)
	// Tick est appelé environ une fois par seconde (temps des paquets).
	Tick(now time.Time, out Emitter)
}

// Config regroupe les réglages des détecteurs.
type Config struct {
	Local *netinfo.Snapshot

	// Broadcasts bruyants : paquets par minute et par source au-delà
	// desquels une alerte d'information est levée.
	NoiseThreshold int
	// ARP : nombre de réponses non sollicitées en 30 s avant alerte.
	ARPUnsolicitedBurst int
	// ARP : nombre d'ARP gratuits d'une même MAC en 60 s avant alerte.
	ARPGratuitousBurst int
	// ARP : MAC autorisées à changer (failover connu).
	ARPWhitelist []netinfo.MAC
	// NXDOMAIN : taux (0-1) au-delà duquel on alerte, après NXMinQueries.
	NXRatio      float64
	NXMinQueries int
}

// DefaultConfig renvoie les seuils par défaut.
func DefaultConfig(local *netinfo.Snapshot) Config {
	if local == nil {
		local = netinfo.New()
	}
	return Config{
		Local:               local,
		NoiseThreshold:      120,
		ARPUnsolicitedBurst: 5,
		ARPGratuitousBurst:  5,
		NXRatio:             0.3,
		NXMinQueries:        20,
	}
}

// All renvoie les 7 détecteurs du cadrage (§5).
func All(cfg Config) []Detector {
	// Topology passe en premier : il reporte SNI et JA4 dans le flux avant
	// que les autres détecteurs ne s'en servent.
	return []Detector{
		NewTopology(cfg),
		NewDNSClear(cfg),
		NewTLSObsolete(cfg),
		NewARP(cfg),
		NewNameSpoof(cfg),
		NewIPv6Hostile(cfg),
		NewNoise(cfg),
	}
}

// ---------------------------------------------------------------- utilitaires

func newAlert(o *Obs, t time.Time, detector, code string, sev event.Severity, key string) *event.Alert {
	a := &event.Alert{
		Time: t, LastSeen: t, Detector: detector, Code: code, Severity: sev,
		Key: detector + "|" + code + "|" + key, Params: map[string]string{}, Count: 1,
	}
	if o != nil && o.Flow != nil {
		a.Flow = FlowString(o.Flow)
		a.PID = o.Flow.PID
		a.Process = o.Flow.Process
	}
	return a
}

// ev ajoute un champ de preuve.
func ev(a *event.Alert, name, value string) {
	a.Evidence = append(a.Evidence, event.Field{Name: name, Value: value})
}

// FlowString décrit un flux en une ligne.
func FlowString(f *flow.Flow) string {
	p := "udp"
	if f.Proto == decode.ProtoTCP {
		p = "tcp"
	}
	return fmt.Sprintf("%s %s → %s", p, f.Client, f.Server)
}

// MACString formate une adresse MAC.
func MACString(m [6]byte) string { return netinfo.MAC(m).String() }

// SafeName rend un nom de domaine affichable : octets non imprimables
// échappés, longueur bornée.
func SafeName(b []byte) string {
	clean := len(b) <= 300
	for _, c := range b {
		if c < 0x21 || c >= 0x7f || c == '\\' {
			clean = false
			break
		}
	}
	if clean {
		return string(b) // cas courant : une seule allocation
	}
	var sb strings.Builder
	sb.Grow(len(b) + 8)
	for _, c := range b {
		if len(b) > 0 && sb.Len() > 300 {
			sb.WriteString("…")
			break
		}
		if c >= 0x21 && c < 0x7f && c != '\\' {
			sb.WriteByte(c)
		} else {
			fmt.Fprintf(&sb, "\\x%02x", c)
		}
	}
	return sb.String()
}

// DNSTypeName renvoie le nom d'un type d'enregistrement.
func DNSTypeName(t uint16) string {
	switch t {
	case decode.DNSTypeA:
		return "A"
	case decode.DNSTypeNS:
		return "NS"
	case decode.DNSTypeCNAME:
		return "CNAME"
	case decode.DNSTypeSOA:
		return "SOA"
	case decode.DNSTypePTR:
		return "PTR"
	case decode.DNSTypeMX:
		return "MX"
	case decode.DNSTypeTXT:
		return "TXT"
	case decode.DNSTypeAAAA:
		return "AAAA"
	case decode.DNSTypeSRV:
		return "SRV"
	case decode.DNSTypeHTTPS:
		return "HTTPS"
	case decode.DNSTypeANY:
		return "ANY"
	case decode.NBNSTypeNB:
		return "NB"
	}
	return fmt.Sprintf("TYPE%d", t)
}

// RCodeName renvoie le nom d'un code de réponse DNS.
func RCodeName(r uint8) string {
	switch r {
	case 0:
		return "NOERROR"
	case 1:
		return "FORMERR"
	case 2:
		return "SERVFAIL"
	case 3:
		return "NXDOMAIN"
	case 4:
		return "NOTIMP"
	case 5:
		return "REFUSED"
	}
	return fmt.Sprintf("RCODE%d", r)
}

// window compte des événements dans une fenêtre glissante.
type window struct {
	times []time.Time
}

func (w *window) add(t time.Time, span time.Duration) int {
	w.times = append(w.times, t)
	cut := 0
	for cut < len(w.times) && t.Sub(w.times[cut]) > span {
		cut++
	}
	if cut > 0 {
		w.times = append(w.times[:0], w.times[cut:]...)
	}
	return len(w.times)
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func addrOf(b [4]byte) netip.Addr { return netip.AddrFrom4(b) }

// bounded évite qu'une table d'état grossisse sans fin face à un flot
// hostile : au-delà de max entrées, la table est vidée.
func bounded[K comparable, V any](m map[K]V, max int) map[K]V {
	if len(m) >= max {
		return make(map[K]V, 64)
	}
	return m
}
