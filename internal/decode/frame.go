// Package decode contient les décodeurs binaires de Tamis, écrits à la main.
//
// Règles communes à tous les décodeurs :
//   - ils travaillent sur des []byte par offsets et renvoient des vues sur le
//     tampon d'origine : aucune allocation sur le chemin chaud ;
//   - toutes les bornes sont vérifiées : un paquet malformé produit une
//     erreur, jamais un panic (chaque décodeur a son test de fuzzing) ;
//   - les vues renvoyées ne sont valides que tant que le tampon du paquet
//     n'est pas réutilisé.
package decode

import (
	"errors"
	"net/netip"
)

// Erreurs de décodage. Elles sont des valeurs fixes (pas d'allocation).
var (
	ErrTruncated   = errors.New("paquet tronqué")
	ErrMalformed   = errors.New("paquet malformé")
	ErrUnsupported = errors.New("protocole non pris en charge")
)

// Types de lien acceptés par Frame.Decode (valeurs LINKTYPE_* de libpcap).
const (
	LinkNull     = 0
	LinkEthernet = 1
	LinkRaw      = 101
	LinkLinuxSLL = 113
	LinkIPv4     = 228
	LinkIPv6     = 229
)

// EtherTypes utiles.
const (
	EtherTypeIPv4 = 0x0800
	EtherTypeARP  = 0x0806
	EtherTypeVLAN = 0x8100
	EtherTypeQinQ = 0x88a8
	EtherTypeIPv6 = 0x86dd
)

// Numéros de protocole IP.
const (
	ProtoICMP   = 1
	ProtoTCP    = 6
	ProtoUDP    = 17
	ProtoICMPv6 = 58
)

// Frame regroupe les couches décodées d'une trame, de la couche 2 à la
// couche 4. Une Frame est réutilisée d'un paquet à l'autre.
type Frame struct {
	HasEth bool
	Eth    Ethernet
	VLAN   uint16 // identifiant VLAN (0 si absent)

	HasARP bool
	ARP    ARP

	IPVersion uint8 // 0, 4 ou 6
	IPv4      IPv4
	IPv6      IPv6
	Src, Dst  netip.Addr
	Proto     uint8 // protocole de couche 4
	TTL       uint8 // TTL ou Hop Limit
	Fragment  bool  // fragment IP (premier compris) : pas de couche 4 avant réassemblage

	HasTCP    bool
	TCP       TCP
	HasUDP    bool
	UDP       UDP
	HasICMPv6 bool
	ICMPv6    ICMPv6

	// Payload est la charge utile de couche 4 (vue sur le paquet).
	Payload []byte
}

// Reset remet la trame à zéro sans libérer de mémoire.
func (f *Frame) Reset() { *f = Frame{} }

// SrcPort renvoie le port source TCP/UDP (0 sinon).
func (f *Frame) SrcPort() uint16 {
	switch {
	case f.HasTCP:
		return f.TCP.SrcPort
	case f.HasUDP:
		return f.UDP.SrcPort
	}
	return 0
}

// DstPort renvoie le port destination TCP/UDP (0 sinon).
func (f *Frame) DstPort() uint16 {
	switch {
	case f.HasTCP:
		return f.TCP.DstPort
	case f.HasUDP:
		return f.UDP.DstPort
	}
	return 0
}

// Decode décode data selon le type de lien. Les couches décodées avant une
// erreur restent disponibles (par ex. Ethernet + IPv4 si le TCP est tronqué).
func (f *Frame) Decode(link int, data []byte) error {
	f.Reset()
	switch link {
	case LinkEthernet:
		return f.decodeEthernet(data)
	case LinkRaw, LinkIPv4, LinkIPv6:
		return f.decodeIP(data)
	case LinkNull:
		if len(data) < 4 {
			return ErrTruncated
		}
		return f.decodeIP(data[4:])
	case LinkLinuxSLL:
		if len(data) < 16 {
			return ErrTruncated
		}
		return f.decodeEtherType(uint16(data[14])<<8|uint16(data[15]), data[16:])
	}
	return ErrUnsupported
}

func (f *Frame) decodeEthernet(data []byte) error {
	if err := f.Eth.Decode(data); err != nil {
		return err
	}
	f.HasEth = true
	f.VLAN = f.Eth.VLAN
	return f.decodeEtherType(f.Eth.EtherType, f.Eth.Payload)
}

func (f *Frame) decodeEtherType(et uint16, payload []byte) error {
	switch et {
	case EtherTypeARP:
		if err := f.ARP.Decode(payload); err != nil {
			return err
		}
		f.HasARP = true
		return nil
	case EtherTypeIPv4, EtherTypeIPv6:
		return f.decodeIP(payload)
	}
	return nil // autre EtherType : couche 2 seulement
}

func (f *Frame) decodeIP(data []byte) error {
	if len(data) < 1 {
		return ErrTruncated
	}
	var payload []byte
	switch data[0] >> 4 {
	case 4:
		if err := f.IPv4.Decode(data); err != nil {
			return err
		}
		f.IPVersion = 4
		f.Src = netip.AddrFrom4(f.IPv4.Src)
		f.Dst = netip.AddrFrom4(f.IPv4.Dst)
		f.Proto = f.IPv4.Protocol
		f.TTL = f.IPv4.TTL
		f.Fragment = f.IPv4.FragOffset != 0 || f.IPv4.MoreFragments()
		payload = f.IPv4.Payload
	case 6:
		if err := f.IPv6.Decode(data); err != nil {
			return err
		}
		f.IPVersion = 6
		f.Src = netip.AddrFrom16(f.IPv6.Src)
		f.Dst = netip.AddrFrom16(f.IPv6.Dst)
		f.Proto = f.IPv6.Protocol
		f.TTL = f.IPv6.HopLimit
		f.Fragment = f.IPv6.HasFragment
		payload = f.IPv6.Payload
	default:
		return ErrMalformed
	}
	if f.Fragment {
		return nil
	}
	return f.DecodeL4(f.Proto, payload)
}

// DecodeL4 décode la couche 4 (après réassemblage d'un datagramme
// fragmenté, par exemple).
func (f *Frame) DecodeL4(proto uint8, payload []byte) error {
	f.Proto = proto
	f.Fragment = false
	f.HasTCP, f.HasUDP, f.HasICMPv6 = false, false, false
	switch proto {
	case ProtoTCP:
		if err := f.TCP.Decode(payload); err != nil {
			return err
		}
		f.HasTCP = true
		f.Payload = f.TCP.Payload
	case ProtoUDP:
		if err := f.UDP.Decode(payload); err != nil {
			return err
		}
		f.HasUDP = true
		f.Payload = f.UDP.Payload
	case ProtoICMPv6:
		if err := f.ICMPv6.Decode(payload); err != nil {
			return err
		}
		f.HasICMPv6 = true
		f.Payload = f.ICMPv6.Body
	default:
		f.Payload = payload
	}
	return nil
}

func be16(b []byte) uint16 { return uint16(b[0])<<8 | uint16(b[1]) }
func be32(b []byte) uint32 {
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
}
