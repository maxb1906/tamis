// Package netinfo décrit la configuration réseau locale qui sert de
// référence aux détecteurs : adresses du poste, passerelles, table ARP du
// système prise au démarrage, routeurs IPv6 attendus.
package netinfo

import (
	"fmt"
	"net"
	"net/netip"
	"strings"
)

// MAC est une adresse Ethernet.
type MAC [6]byte

func (m MAC) String() string {
	return fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", m[0], m[1], m[2], m[3], m[4], m[5])
}

// IsZero indique une adresse nulle.
func (m MAC) IsZero() bool { return m == MAC{} }

// ParseMAC lit une adresse MAC (séparateurs « : » ou « - »).
func ParseMAC(s string) (MAC, error) {
	hw, err := net.ParseMAC(strings.ReplaceAll(s, "-", ":"))
	if err != nil || len(hw) != 6 {
		return MAC{}, fmt.Errorf("adresse MAC invalide : %q", s)
	}
	var m MAC
	copy(m[:], hw)
	return m, nil
}

// Snapshot est la configuration réseau de référence.
type Snapshot struct {
	// Known vaut true quand l'instantané vient du système (capture live).
	// Pour un fichier rejoué, il est construit à partir des options.
	Known bool

	Addrs     []netip.Addr // adresses du poste
	MACs      []MAC        // adresses MAC du poste
	Gateways  []netip.Addr // passerelles IPv4 par défaut
	Gateways6 []netip.Addr // routeurs IPv6 par défaut
	DNS       []netip.Addr // résolveurs configurés
	ARP       map[netip.Addr]MAC

	// IPv6Mode : "unknown", "none" (réseau IPv4 seul : tout RA ou DHCPv6
	// serveur est suspect) ou "present" (routeurs IPv6 légitimes listés
	// dans Gateways6).
	IPv6Mode string
}

// Modes IPv6.
const (
	IPv6Unknown = "unknown"
	IPv6None    = "none"
	IPv6Present = "present"
)

// New renvoie un instantané vide.
func New() *Snapshot {
	return &Snapshot{ARP: map[netip.Addr]MAC{}, IPv6Mode: IPv6Unknown}
}

// IsLocal indique si a est une adresse du poste. Sans information (fichier
// rejoué sans --local-ip), toutes les adresses sont considérées locales.
func (s *Snapshot) IsLocal(a netip.Addr) bool {
	if s == nil || len(s.Addrs) == 0 {
		return true
	}
	for _, x := range s.Addrs {
		if x == a {
			return true
		}
	}
	return false
}

// IsLocalAddr indique strictement si a est une adresse connue du poste
// (faux quand les adresses sont inconnues).
func (s *Snapshot) IsLocalAddr(a netip.Addr) bool {
	if s == nil {
		return false
	}
	for _, x := range s.Addrs {
		if x == a {
			return true
		}
	}
	return false
}

// HasLocal indique si les adresses du poste sont connues.
func (s *Snapshot) HasLocal() bool { return s != nil && len(s.Addrs) > 0 }

// IsLocalMAC indique si m est une MAC du poste.
func (s *Snapshot) IsLocalMAC(m MAC) bool {
	if s == nil {
		return false
	}
	for _, x := range s.MACs {
		if x == m {
			return true
		}
	}
	return false
}

// IsGateway indique si a est une passerelle (IPv4 ou IPv6).
func (s *Snapshot) IsGateway(a netip.Addr) bool {
	if s == nil {
		return false
	}
	for _, g := range s.Gateways {
		if g == a {
			return true
		}
	}
	for _, g := range s.Gateways6 {
		if g == a {
			return true
		}
	}
	return false
}

// IsKnownRouter6 indique si a est un routeur IPv6 attendu.
func (s *Snapshot) IsKnownRouter6(a netip.Addr) bool {
	if s == nil {
		return false
	}
	for _, g := range s.Gateways6 {
		if g == a {
			return true
		}
	}
	return false
}

// Interfaces liste les interfaces du système via la bibliothèque standard
// (repli portable ; Windows a une version plus riche dans source).
func Interfaces() ([]net.Interface, error) { return net.Interfaces() }
