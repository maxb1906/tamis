package source

import "encoding/binary"

// Identifiants du fournisseur ETW Microsoft-Windows-PktMon.
const (
	PktMonProviderGUID = "{4d4f80d9-c8bd-4d73-bb5b-19c90402c5ac}"
	PktMonEventFrame   = 160 // événement « Frame » (fragment de paquet)
	pktMonHeaderLen    = 34
)

// PktMonFrame est l'en-tête d'un événement « Frame » de PktMon.
type PktMonFrame struct {
	GroupID      uint64 // identifiant du paquet (identique à chaque point de passage)
	Number       uint16
	Appearance   uint16
	DirTag       uint16
	PacketType   uint16 // 1 : Ethernet
	ComponentID  uint16
	EdgeID       uint16
	FilterID     uint16
	DropReason   uint32
	OriginalSize uint16
	Payload      []byte // trame (tronquée à la taille journalisée)
}

// ParsePktMonFrame décode les données utilisateur d'un événement Frame :
//
//	PktGroupId u64, PktNumber u16, AppearanceCount u16, DirTagId u16,
//	PacketType u16, ComponentId u16, EdgeId u16, FilterId u16,
//	DropReason u32, DropLocation u32, OriginalPayloadSize u16,
//	LoggedPayloadSize u16, Payload[LoggedPayloadSize]
//
// (petit-boutiste, format du manifeste ; à confirmer sur plusieurs builds
// de Windows, cf. docs/TESTS-WINDOWS.md).
func ParsePktMonFrame(b []byte) (PktMonFrame, bool) {
	var f PktMonFrame
	if len(b) < pktMonHeaderLen {
		return f, false
	}
	le := binary.LittleEndian
	f.GroupID = le.Uint64(b[0:])
	f.Number = le.Uint16(b[8:])
	f.Appearance = le.Uint16(b[10:])
	f.DirTag = le.Uint16(b[12:])
	f.PacketType = le.Uint16(b[14:])
	f.ComponentID = le.Uint16(b[16:])
	f.EdgeID = le.Uint16(b[18:])
	f.FilterID = le.Uint16(b[20:])
	f.DropReason = le.Uint32(b[22:])
	f.OriginalSize = le.Uint16(b[30:])
	logged := int(le.Uint16(b[32:]))
	if pktMonHeaderLen+logged > len(b) {
		return f, false
	}
	f.Payload = b[pktMonHeaderLen : pktMonHeaderLen+logged]
	return f, true
}

// Link renvoie le type de lien de la trame.
func (f *PktMonFrame) Link() LinkType {
	if f.PacketType == 1 {
		return LinkEthernet
	}
	if len(f.Payload) > 0 && (f.Payload[0]>>4 == 4 || f.Payload[0]>>4 == 6) {
		return LinkRaw
	}
	return LinkEthernet
}

// dedup retient les derniers identifiants de paquet vus : PktMon journalise
// un même paquet à chaque point de passage de la pile.
type dedup struct {
	ring [4096]uint64
	set  map[uint64]struct{}
	pos  int
}

func newDedup() *dedup { return &dedup{set: make(map[uint64]struct{}, 4096)} }

// seen renvoie true si id a déjà été vu récemment, et l'enregistre sinon.
func (d *dedup) seen(id uint64) bool {
	if _, ok := d.set[id]; ok {
		return true
	}
	old := d.ring[d.pos]
	if old != 0 {
		delete(d.set, old)
	}
	d.ring[d.pos] = id
	d.pos = (d.pos + 1) % len(d.ring)
	d.set[id] = struct{}{}
	return false
}
