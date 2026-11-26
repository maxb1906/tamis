package decode

// Ethernet est un en-tête Ethernet II, avec au plus deux étiquettes 802.1Q
// (VLAN décodé mais non interprété).
type Ethernet struct {
	Dst, Src  [6]byte
	EtherType uint16
	VLAN      uint16
	Payload   []byte
}

// Decode décode un en-tête Ethernet II.
func (e *Ethernet) Decode(b []byte) error {
	if len(b) < 14 {
		return ErrTruncated
	}
	copy(e.Dst[:], b[0:6])
	copy(e.Src[:], b[6:12])
	e.EtherType = be16(b[12:14])
	e.VLAN = 0
	off := 14
	for i := 0; i < 2 && (e.EtherType == EtherTypeVLAN || e.EtherType == EtherTypeQinQ); i++ {
		if len(b) < off+4 {
			return ErrTruncated
		}
		if e.VLAN == 0 {
			e.VLAN = be16(b[off:]) & 0x0fff
		}
		e.EtherType = be16(b[off+2:])
		off += 4
	}
	if e.EtherType < 0x0600 {
		// trame 802.3 avec longueur (LLC/SNAP) : pas d'IP à décoder
		e.Payload = b[off:]
		e.EtherType = 0
		return nil
	}
	e.Payload = b[off:]
	return nil
}

// IsBroadcast indique une destination ff:ff:ff:ff:ff:ff.
func (e *Ethernet) IsBroadcast() bool {
	return e.Dst == [6]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
}

// IsMulticast indique une destination de groupe (bit I/G).
func (e *Ethernet) IsMulticast() bool { return e.Dst[0]&1 == 1 }

// ARP est un paquet ARP Ethernet/IPv4.
type ARP struct {
	HType, PType uint16
	Op           uint16 // 1 requête, 2 réponse
	SenderMAC    [6]byte
	SenderIP     [4]byte
	TargetMAC    [6]byte
	TargetIP     [4]byte
}

// Opérations ARP.
const (
	ARPRequest = 1
	ARPReply   = 2
)

// Decode décode un paquet ARP (seul le couple Ethernet/IPv4 est accepté).
func (a *ARP) Decode(b []byte) error {
	if len(b) < 8 {
		return ErrTruncated
	}
	a.HType = be16(b[0:2])
	a.PType = be16(b[2:4])
	hlen, plen := b[4], b[5]
	a.Op = be16(b[6:8])
	if a.HType != 1 || a.PType != EtherTypeIPv4 || hlen != 6 || plen != 4 {
		return ErrUnsupported
	}
	if len(b) < 28 {
		return ErrTruncated
	}
	copy(a.SenderMAC[:], b[8:14])
	copy(a.SenderIP[:], b[14:18])
	copy(a.TargetMAC[:], b[18:24])
	copy(a.TargetIP[:], b[24:28])
	return nil
}

// IsGratuitous indique un ARP gratuit (l'émetteur annonce sa propre IP).
func (a *ARP) IsGratuitous() bool {
	return a.SenderIP == a.TargetIP && a.SenderIP != [4]byte{}
}

// IPv4 est un en-tête IPv4.
type IPv4 struct {
	IHL        uint8
	TOS        uint8
	Length     uint16
	ID         uint16
	Flags      uint8
	FragOffset uint16 // en unités de 8 octets
	TTL        uint8
	Protocol   uint8
	Checksum   uint16
	Src, Dst   [4]byte
	Options    []byte
	Payload    []byte
	Truncated  bool // la charge utile est plus courte qu'annoncé (snaplen)
}

// MoreFragments indique le drapeau MF.
func (ip *IPv4) MoreFragments() bool { return ip.Flags&0x1 != 0 }

// Decode décode un en-tête IPv4.
func (ip *IPv4) Decode(b []byte) error {
	if len(b) < 20 {
		return ErrTruncated
	}
	if b[0]>>4 != 4 {
		return ErrMalformed
	}
	ip.IHL = b[0] & 0x0f
	hl := int(ip.IHL) * 4
	if hl < 20 {
		return ErrMalformed
	}
	if len(b) < hl {
		return ErrTruncated
	}
	ip.TOS = b[1]
	ip.Length = be16(b[2:4])
	ip.ID = be16(b[4:6])
	ff := be16(b[6:8])
	ip.Flags = uint8(ff >> 13)
	ip.FragOffset = ff & 0x1fff
	ip.TTL = b[8]
	ip.Protocol = b[9]
	ip.Checksum = be16(b[10:12])
	copy(ip.Src[:], b[12:16])
	copy(ip.Dst[:], b[16:20])
	ip.Options = b[20:hl]
	end := int(ip.Length)
	ip.Truncated = false
	switch {
	case end == 0:
		// TSO : longueur nulle, on prend tout le tampon
		end = len(b)
	case end < hl:
		return ErrMalformed
	case end > len(b):
		end = len(b)
		ip.Truncated = true
	}
	ip.Payload = b[hl:end]
	return nil
}

// IPv6 est un en-tête IPv6 dont la chaîne d'en-têtes d'extension a été
// parcourue jusqu'au protocole de couche 4.
type IPv6 struct {
	TrafficClass  uint8
	FlowLabel     uint32
	PayloadLength uint16
	NextHeader    uint8 // premier « next header » de l'en-tête fixe
	HopLimit      uint8
	Src, Dst      [16]byte

	Protocol      uint8  // protocole final après les extensions
	ExtHeaders    uint8  // nombre d'en-têtes d'extension traversés
	HasFragment   bool   // un en-tête Fragment est présent
	FragOffset    uint16 // en unités de 8 octets
	MoreFragments bool
	FragID        uint32
	FragNext      uint8  // « next header » de l'en-tête Fragment
	FragData      []byte // partie fragmentable portée par ce fragment
	Payload       []byte
	Truncated     bool
}

// Numéros des en-têtes d'extension IPv6.
const (
	ip6HopByHop = 0
	ip6Routing  = 43
	ip6Fragment = 44
	ip6ESP      = 50
	ip6AH       = 51
	ip6NoNext   = 59
	ip6DestOpts = 60
	ip6Mobility = 135
	ip6HIP      = 139
	ip6Shim6    = 140
)

// MaxIPv6ExtHeaders borne le parcours de la chaîne d'extensions.
const MaxIPv6ExtHeaders = 16

// Decode décode un en-tête IPv6 et parcourt ses extensions.
func (ip *IPv6) Decode(b []byte) error {
	if len(b) < 40 {
		return ErrTruncated
	}
	if b[0]>>4 != 6 {
		return ErrMalformed
	}
	ip.TrafficClass = (b[0]&0x0f)<<4 | b[1]>>4
	ip.FlowLabel = uint32(b[1]&0x0f)<<16 | uint32(b[2])<<8 | uint32(b[3])
	ip.PayloadLength = be16(b[4:6])
	ip.NextHeader = b[6]
	ip.HopLimit = b[7]
	copy(ip.Src[:], b[8:24])
	copy(ip.Dst[:], b[24:40])
	ip.HasFragment, ip.FragOffset, ip.MoreFragments, ip.FragID = false, 0, false, 0
	ip.FragNext, ip.FragData = 0, nil
	ip.ExtHeaders = 0
	ip.Truncated = false

	end := 40 + int(ip.PayloadLength)
	if ip.PayloadLength == 0 { // jumbogramme ou TSO
		end = len(b)
	}
	if end > len(b) {
		end = len(b)
		ip.Truncated = true
	}
	p := b[40:end]
	nh := ip.NextHeader
	for {
		switch nh {
		case ip6HopByHop, ip6Routing, ip6DestOpts, ip6Mobility, ip6HIP, ip6Shim6, ip6AH:
			next, rest, err := skipExt(nh, p)
			if err != nil {
				return err
			}
			nh, p = next, rest
		case ip6Fragment:
			if len(p) < 8 {
				return ErrTruncated
			}
			ip.HasFragment = true
			fo := be16(p[2:4])
			ip.FragOffset = fo >> 3
			ip.MoreFragments = fo&1 == 1
			ip.FragID = be32(p[4:8])
			ip.FragNext = p[0]
			ip.FragData = p[8:]
			// la suite (partie fragmentable) n'est lisible qu'une fois le
			// datagramme réassemblé
			ip.ExtHeaders++
			ip.Protocol = p[0]
			ip.Payload = p[8:]
			return nil
		default:
			ip.Protocol = nh
			ip.Payload = p
			return nil
		}
		ip.ExtHeaders++
		if ip.ExtHeaders > MaxIPv6ExtHeaders {
			return ErrMalformed
		}
	}
}

func skipExt(nh uint8, p []byte) (uint8, []byte, error) {
	if len(p) < 8 {
		return 0, nil, ErrTruncated
	}
	l := (int(p[1]) + 1) * 8
	if nh == ip6AH {
		l = (int(p[1]) + 2) * 4
	}
	if l > len(p) {
		return 0, nil, ErrTruncated
	}
	return p[0], p[l:], nil
}

// IPv6Upper parcourt les en-têtes d'extension restants d'un datagramme
// IPv6 réassemblé (à partir de next, le « next header » de l'en-tête
// Fragment) et renvoie le protocole de couche 4 et sa charge utile.
func IPv6Upper(next uint8, b []byte) (uint8, []byte, error) {
	for i := 0; i <= MaxIPv6ExtHeaders; i++ {
		switch next {
		case ip6HopByHop, ip6Routing, ip6DestOpts, ip6Mobility, ip6HIP, ip6Shim6, ip6AH:
			var err error
			next, b, err = skipExt(next, b)
			if err != nil {
				return 0, nil, err
			}
		case ip6Fragment:
			return 0, nil, ErrMalformed // fragment dans un fragment
		default:
			return next, b, nil
		}
	}
	return 0, nil, ErrMalformed
}

// TCP est un en-tête TCP.
type TCP struct {
	SrcPort, DstPort uint16
	Seq, Ack         uint32
	DataOffset       uint8
	Flags            uint16
	Window           uint16
	Payload          []byte
}

// Drapeaux TCP.
const (
	TCPFin = 0x01
	TCPSyn = 0x02
	TCPRst = 0x04
	TCPPsh = 0x08
	TCPAck = 0x10
)

// Decode décode un en-tête TCP.
func (t *TCP) Decode(b []byte) error {
	if len(b) < 20 {
		return ErrTruncated
	}
	t.SrcPort = be16(b[0:2])
	t.DstPort = be16(b[2:4])
	t.Seq = be32(b[4:8])
	t.Ack = be32(b[8:12])
	t.DataOffset = b[12] >> 4
	t.Flags = uint16(b[12]&0x01)<<8 | uint16(b[13])
	t.Window = be16(b[14:16])
	hl := int(t.DataOffset) * 4
	if hl < 20 {
		return ErrMalformed
	}
	if hl > len(b) {
		return ErrTruncated
	}
	t.Payload = b[hl:]
	return nil
}

// UDP est un en-tête UDP.
type UDP struct {
	SrcPort, DstPort uint16
	Length           uint16
	Payload          []byte
}

// Decode décode un en-tête UDP.
func (u *UDP) Decode(b []byte) error {
	if len(b) < 8 {
		return ErrTruncated
	}
	u.SrcPort = be16(b[0:2])
	u.DstPort = be16(b[2:4])
	u.Length = be16(b[4:6])
	end := int(u.Length)
	switch {
	case end == 0 || end > len(b):
		end = len(b)
	case end < 8:
		return ErrMalformed
	}
	u.Payload = b[8:end]
	return nil
}

// ICMPv6 est un en-tête ICMPv6 ; Body commence après le checksum.
type ICMPv6 struct {
	Type, Code uint8
	Checksum   uint16
	Body       []byte
}

// Decode décode un en-tête ICMPv6.
func (c *ICMPv6) Decode(b []byte) error {
	if len(b) < 4 {
		return ErrTruncated
	}
	c.Type, c.Code = b[0], b[1]
	c.Checksum = be16(b[2:4])
	c.Body = b[4:]
	return nil
}
