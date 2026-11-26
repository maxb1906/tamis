// Package event définit les événements produits par le pipeline (alertes,
// requêtes DNS, flux, bruit, statistiques) et l'interface des sinks qui les
// consomment. Ce sont des métadonnées : aucune charge utile n'y figure.
package event

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// Severity est la sévérité d'une alerte.
type Severity int

const (
	Info Severity = iota
	Low
	Medium
	High
	Critical
)

var sevNames = [...]string{"info", "low", "medium", "high", "critical"}

func (s Severity) String() string {
	if s < 0 || int(s) >= len(sevNames) {
		return "info"
	}
	return sevNames[s]
}

// ParseSeverity lit une sévérité ("info", "high"…).
func ParseSeverity(s string) (Severity, error) {
	for i, n := range sevNames {
		if strings.EqualFold(s, n) {
			return Severity(i), nil
		}
	}
	return Info, fmt.Errorf("sévérité inconnue : %q", s)
}

// MarshalJSON écrit la sévérité sous forme de texte.
func (s Severity) MarshalJSON() ([]byte, error) { return json.Marshal(s.String()) }

// UnmarshalJSON lit une sévérité textuelle.
func (s *Severity) UnmarshalJSON(b []byte) error {
	var str string
	if err := json.Unmarshal(b, &str); err != nil {
		return err
	}
	v, err := ParseSeverity(str)
	*s = v
	return err
}

// Field est un champ de preuve (nom technique, valeur lisible).
type Field struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// Alert est une alerte de détecteur.
type Alert struct {
	ID       uint64            `json:"id"`
	Time     time.Time         `json:"time"`
	LastSeen time.Time         `json:"lastSeen"`
	Detector string            `json:"detector"`
	Code     string            `json:"code"` // préfixe des clés i18n : alert.<code>.title/explain/fix
	Severity Severity          `json:"severity"`
	Params   map[string]string `json:"params,omitempty"`
	Evidence []Field           `json:"evidence,omitempty"`
	Flow     string            `json:"flow,omitempty"`
	PID      uint32            `json:"pid,omitempty"`
	Process  string            `json:"process,omitempty"`
	Aplomb   string            `json:"aplomb,omitempty"` // contrôle Aplomb associé
	Count    int               `json:"count"`

	// Key sert au dédoublonnage : deux alertes de même Key sont fusionnées.
	Key string `json:"-"`

	// Textes traduits, remplis par i18n.Localize avant l'écriture.
	Title   string `json:"title,omitempty"`
	Explain string `json:"explain,omitempty"`
	Fix     string `json:"fix,omitempty"`
}

// DNSQuery est une résolution de nom observée (DNS, mDNS, LLMNR, NBT-NS).
type DNSQuery struct {
	Time      time.Time `json:"time"`
	Transport string    `json:"transport"` // dns, dns-tcp, mdns, llmnr, nbns
	Client    string    `json:"client"`
	Server    string    `json:"server"`
	Name      string    `json:"name"`
	Type      string    `json:"type"`
	RCode     string    `json:"rcode,omitempty"`
	Answers   []string  `json:"answers,omitempty"`
	Responder string    `json:"responder,omitempty"` // hôte qui a répondu (multidiffusion)
	PID       uint32    `json:"pid,omitempty"`
	Process   string    `json:"process,omitempty"`
	Response  bool      `json:"response"`
}

// Flow est l'état d'un flux (5-uplet) pour la vue « Flux par processus ».
type Flow struct {
	ID         uint64    `json:"id"`
	Proto      string    `json:"proto"`
	Client     string    `json:"client"`
	ClientPort uint16    `json:"clientPort"`
	Server     string    `json:"server"`
	ServerPort uint16    `json:"serverPort"`
	Domain     string    `json:"domain,omitempty"`
	SNI        string    `json:"sni,omitempty"`
	ALPN       string    `json:"alpn,omitempty"`
	TLSVersion string    `json:"tlsVersion,omitempty"`
	JA4        string    `json:"ja4,omitempty"`
	PID        uint32    `json:"pid,omitempty"`
	Process    string    `json:"process,omitempty"`
	ExePath    string    `json:"exe,omitempty"`
	Service    string    `json:"service,omitempty"`
	Publisher  string    `json:"publisher,omitempty"`
	PktsOut    uint64    `json:"pktsOut"`
	PktsIn     uint64    `json:"pktsIn"`
	BytesOut   uint64    `json:"bytesOut"`
	BytesIn    uint64    `json:"bytesIn"`
	First      time.Time `json:"first"`
	Last       time.Time `json:"last"`
	Ended      bool      `json:"ended"`
}

// Noise est le compteur de bruit d'une source pour un protocole.
type Noise struct {
	Source   string  `json:"source"`
	MAC      string  `json:"mac,omitempty"`
	Protocol string  `json:"protocol"`
	Packets  uint64  `json:"packets"`
	Bytes    uint64  `json:"bytes"`
	PerMin   float64 `json:"perMin"` // sur la dernière minute
	Detail   string  `json:"detail,omitempty"`
}

// Stats décrit l'état de la session de capture.
type Stats struct {
	Start        time.Time `json:"start"`
	Now          time.Time `json:"now"`
	Backend      string    `json:"backend"`
	Interface    string    `json:"interface"`
	Layer2       bool      `json:"layer2"`
	Promisc      bool      `json:"promisc"`
	Packets      uint64    `json:"packets"`
	Bytes        uint64    `json:"bytes"`
	Dropped      uint64    `json:"dropped"`      // perdus par le pipeline (anneau plein)
	SourceDrops  uint64    `json:"sourceDrops"`  // perdus par le pilote
	DecodeErrors uint64    `json:"decodeErrors"` // paquets malformés (ignorés)
	Flows        int       `json:"flows"`
	Alerts       int       `json:"alerts"`
	PPS          float64   `json:"pps"`
	BPS          float64   `json:"bps"`
	Disabled     []string  `json:"disabled,omitempty"` // détecteurs désactivés (pas de couche 2…)
	Running      bool      `json:"running"`
}

// Kind identifie le type d'un Event.
type Kind string

const (
	KindAlert       Kind = "alert"
	KindAlertUpdate Kind = "alert_update"
	KindDNS         Kind = "dns"
	KindFlow        Kind = "flow"
	KindFlowEnd     Kind = "flow_end"
	KindNoise       Kind = "noise"
	KindStats       Kind = "stats"
)

// Event est l'enveloppe transportée par le bus vers les sinks.
type Event struct {
	Kind  Kind      `json:"kind"`
	Alert *Alert    `json:"alert,omitempty"`
	DNS   *DNSQuery `json:"dns,omitempty"`
	Flow  *Flow     `json:"flow,omitempty"`
	Noise []Noise   `json:"noise,omitempty"`
	Stats *Stats    `json:"stats,omitempty"`
}

// Sink consomme les événements. Handle est appelé depuis le goroutine de
// traitement : il doit être rapide et ne jamais bloquer (agréger plutôt
// qu'attendre). Les pointeurs reçus ne doivent pas être modifiés.
type Sink interface {
	Handle(Event)
	Close() error
}

// Evidence est implémenté par les sinks qui veulent les trames brutes des
// paquets ayant déclenché une alerte (pcapng de preuve).
type Evidence interface {
	Packet(a *Alert, t time.Time, link uint16, origLen int, data []byte)
}
