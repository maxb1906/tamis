package decode

// Types ICMPv6 du protocole NDP (RFC 4861).
const (
	ICMPv6RouterSolicitation   = 133
	ICMPv6RouterAdvertisement  = 134
	ICMPv6NeighborSolicitation = 135
	ICMPv6NeighborAdvertisment = 136
	ICMPv6Redirect             = 137
)

// MaxNDPPrefixes borne le nombre de préfixes retenus dans un RA.
const MaxNDPPrefixes = 8

// NDPPrefix est une option « Prefix Information ».
type NDPPrefix struct {
	Length            uint8
	OnLink            bool
	Autonomous        bool
	ValidLifetime     uint32
	PreferredLifetime uint32
	Prefix            [16]byte
}

// NDP est un message NDP décodé (RS, RA, NS, NA ou Redirect).
type NDP struct {
	Type uint8

	// Router Advertisement
	CurHopLimit    uint8
	Managed        bool // drapeau M : adresses par DHCPv6
	Other          bool // drapeau O : autres paramètres par DHCPv6
	Preference     int8 // préférence du routeur : -1, 0, 1
	RouterLifetime uint16
	ReachableTime  uint32
	RetransTimer   uint32
	Prefixes       [MaxNDPPrefixes]NDPPrefix
	NPrefixes      int
	MTU            uint32
	HasRDNSS       bool
	RDNSS          [16]byte // premier serveur DNS annoncé

	// NS / NA / Redirect
	Target    [16]byte
	Router    bool // NA : drapeau R
	Solicited bool // NA : drapeau S
	Override  bool // NA : drapeau O

	// Options d'adresse de couche liaison
	HasSourceLL bool
	SourceLL    [6]byte
	HasTargetLL bool
	TargetLL    [6]byte
}

// Decode décode le corps d'un message ICMPv6 NDP.
func (n *NDP) Decode(c *ICMPv6) error {
	*n = NDP{Type: c.Type}
	b := c.Body
	var opts []byte
	switch c.Type {
	case ICMPv6RouterSolicitation:
		if len(b) < 4 {
			return ErrTruncated
		}
		opts = b[4:]
	case ICMPv6RouterAdvertisement:
		if len(b) < 12 {
			return ErrTruncated
		}
		n.CurHopLimit = b[0]
		n.Managed = b[1]&0x80 != 0
		n.Other = b[1]&0x40 != 0
		switch (b[1] >> 3) & 0x3 {
		case 1:
			n.Preference = 1
		case 3:
			n.Preference = -1
		}
		n.RouterLifetime = be16(b[2:4])
		n.ReachableTime = be32(b[4:8])
		n.RetransTimer = be32(b[8:12])
		opts = b[12:]
	case ICMPv6NeighborSolicitation:
		if len(b) < 20 {
			return ErrTruncated
		}
		copy(n.Target[:], b[4:20])
		opts = b[20:]
	case ICMPv6NeighborAdvertisment:
		if len(b) < 20 {
			return ErrTruncated
		}
		n.Router = b[0]&0x80 != 0
		n.Solicited = b[0]&0x40 != 0
		n.Override = b[0]&0x20 != 0
		copy(n.Target[:], b[4:20])
		opts = b[20:]
	case ICMPv6Redirect:
		if len(b) < 36 {
			return ErrTruncated
		}
		copy(n.Target[:], b[4:20])
		opts = b[36:]
	default:
		return ErrUnsupported
	}
	for len(opts) >= 2 {
		typ := opts[0]
		l := int(opts[1]) * 8
		if l == 0 {
			return ErrMalformed // une option de longueur nulle boucle à l'infini
		}
		if l > len(opts) {
			return ErrTruncated
		}
		o := opts[:l]
		switch typ {
		case 1:
			if l >= 8 {
				n.HasSourceLL = true
				copy(n.SourceLL[:], o[2:8])
			}
		case 2:
			if l >= 8 {
				n.HasTargetLL = true
				copy(n.TargetLL[:], o[2:8])
			}
		case 3:
			if l >= 32 && n.NPrefixes < MaxNDPPrefixes {
				p := &n.Prefixes[n.NPrefixes]
				p.Length = o[2]
				p.OnLink = o[3]&0x80 != 0
				p.Autonomous = o[3]&0x40 != 0
				p.ValidLifetime = be32(o[4:8])
				p.PreferredLifetime = be32(o[8:12])
				copy(p.Prefix[:], o[16:32])
				n.NPrefixes++
			}
		case 5:
			if l >= 8 {
				n.MTU = be32(o[4:8])
			}
		case 25: // RDNSS (RFC 8106)
			if l >= 24 && !n.HasRDNSS {
				n.HasRDNSS = true
				copy(n.RDNSS[:], o[8:24])
			}
		}
		opts = opts[l:]
	}
	return nil
}
