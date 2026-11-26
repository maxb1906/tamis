// Package source définit l'interface commune des backends de capture
// (Npcap, PktMon ETW, raw socket) et fournit une source « fichier » qui rejoue
// des captures pcap/pcapng. Seule cette dernière est portable : les backends
// live sont dans des fichiers _windows.go.
package source

import (
	"errors"
	"time"
)

// LinkType est le type de lien d'une trame, au sens des valeurs LINKTYPE_*
// de libpcap (identiques dans les fichiers pcap et pcapng).
type LinkType uint16

const (
	LinkEthernet LinkType = 1   // Ethernet II (avec 802.1Q éventuel)
	LinkRaw      LinkType = 101 // IP brut, version lue dans le premier quartet
	LinkIPv4     LinkType = 228 // IPv4 brut
	LinkIPv6     LinkType = 229 // IPv6 brut
	LinkNull     LinkType = 0   // BSD loopback (famille sur 4 octets)
	LinkLinuxSLL LinkType = 113 // Linux « cooked » v1
)

// MaxSnap est la taille maximale d'une trame copiée dans un Packet.
const MaxSnap = 65535

// Packet est une trame capturée. Data pointe dans Buf, qui est réutilisé d'un
// appel à l'autre : le consommateur ne doit pas conserver Data au-delà du
// traitement du paquet.
type Packet struct {
	Time   time.Time
	Link   LinkType
	Length int    // longueur d'origine sur le fil
	Data   []byte // octets capturés (≤ Length)
	Buf    []byte // tampon de travail, alloué une fois
}

// initialBuf est la taille initiale du tampon d'un Packet : assez pour une
// trame Ethernet standard ; il grandit (une fois) pour les trames plus
// grandes. 4096 paquets en attente occupent ainsi 8 Mo, pas 256.
const initialBuf = 2048

// NewPacket alloue un Packet.
func NewPacket() *Packet {
	return &Packet{Buf: make([]byte, initialBuf)}
}

// Grow garantit un tampon d'au moins n octets (borné à MaxSnap).
func (p *Packet) Grow(n int) []byte {
	if n > MaxSnap {
		n = MaxSnap
	}
	if len(p.Buf) < n {
		p.Buf = make([]byte, max(n, 2*len(p.Buf)))
		if len(p.Buf) > MaxSnap {
			p.Buf = p.Buf[:MaxSnap]
		}
	}
	return p.Buf
}

// Fill copie data dans le tampon du paquet (tronqué à MaxSnap).
func (p *Packet) Fill(t time.Time, link LinkType, origLen int, data []byte) {
	p.Grow(len(data))
	n := copy(p.Buf, data)
	p.Data = p.Buf[:n]
	p.Time = t
	p.Link = link
	if origLen < n {
		origLen = n
	}
	p.Length = origLen
}

// Stats décrit les compteurs d'une source.
type Stats struct {
	Received uint64 // trames reçues par la source
	Dropped  uint64 // trames perdues côté noyau/pilote, si connu
}

// Info décrit une source ouverte, pour l'affichage.
type Info struct {
	Backend   string // "npcap", "pktmon", "rawsock", "file"
	Interface string // nom lisible de l'interface ou chemin du fichier
	Layer2    bool   // la source voit les trames Ethernet (ARP, NDP)
	Promisc   bool
	Live      bool
}

// Source est un backend de capture.
type Source interface {
	Info() Info
	// ReadPacket remplit p avec la trame suivante. Elle renvoie io.EOF en
	// fin de fichier, ErrClosed après Close, ou ErrTimeout si aucune trame
	// n'est arrivée dans le délai interne (l'appelant peut réessayer).
	ReadPacket(p *Packet) error
	Stats() Stats
	Close() error
}

var (
	ErrClosed      = errors.New("source fermée")
	ErrTimeout     = errors.New("délai de lecture dépassé")
	ErrUnsupported = errors.New("backend non disponible sur ce système")
)

// Options regroupe les paramètres d'ouverture d'une source live.
type Options struct {
	Backend   string // "auto", "npcap", "pktmon", "rawsock"
	Interface string // nom, nom convivial, GUID, index ou IP de l'interface
	Promisc   bool
	Snaplen   int
	Filter    string // filtre BPF (Npcap uniquement)
}

// Interface décrit une interface réseau proposée à la capture.
type Interface struct {
	Index        int      `json:"index"`
	Name         string   `json:"name"`        // nom convivial ("Ethernet", "Wi-Fi")
	Description  string   `json:"description"` // description du pilote
	GUID         string   `json:"guid"`        // {xxxxxxxx-…} sous Windows
	MAC          string   `json:"mac"`
	Addresses    []string `json:"addresses"`
	Up           bool     `json:"up"`
	Loopback     bool     `json:"loopback"`
	RxBytes      uint64   `json:"rxBytes"`
	TxBytes      uint64   `json:"txBytes"`
	SpeedBitsSec uint64   `json:"speed"`
}

// Backend décrit la disponibilité d'un backend live.
type Backend struct {
	Name      string `json:"name"`
	Available bool   `json:"available"`
	Layer2    bool   `json:"layer2"`
	Reason    string `json:"reason,omitempty"` // clé i18n expliquant l'indisponibilité
	Detail    string `json:"detail,omitempty"` // version, message système…
}

// BackendOrder est l'ordre de sélection automatique (cf. cadrage §3).
var BackendOrder = []string{"npcap", "pktmon", "rawsock"}
