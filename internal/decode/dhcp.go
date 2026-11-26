package decode

// Types de message DHCPv6 (RFC 8415).
const (
	DHCPv6Solicit     = 1
	DHCPv6Advertise   = 2
	DHCPv6Request     = 3
	DHCPv6Confirm     = 4
	DHCPv6Renew       = 5
	DHCPv6Rebind      = 6
	DHCPv6Reply       = 7
	DHCPv6Release     = 8
	DHCPv6Decline     = 9
	DHCPv6Reconfigure = 10
	DHCPv6InfoRequest = 11
	DHCPv6RelayForw   = 12
	DHCPv6RelayRepl   = 13
)

// MaxDHCPv6DNS borne le nombre de serveurs DNS retenus.
const MaxDHCPv6DNS = 4

// DHCPv6 est un message DHCPv6 client/serveur (hors relais).
type DHCPv6 struct {
	MsgType       uint8
	TransactionID uint32
	ClientID      []byte
	ServerID      []byte
	DNSServers    [MaxDHCPv6DNS][16]byte
	NDNS          int
	DomainList    []byte // encodage DNS brut
	HasIANA       bool   // demande ou attribution d'adresse (IA_NA)
	IAAddr        [16]byte
	HasIAAddr     bool
}

// IsServerMessage indique un message émis par un serveur.
func (d *DHCPv6) IsServerMessage() bool {
	return d.MsgType == DHCPv6Advertise || d.MsgType == DHCPv6Reply || d.MsgType == DHCPv6Reconfigure
}

// Decode décode un message DHCPv6.
func (d *DHCPv6) Decode(b []byte) error {
	*d = DHCPv6{}
	if len(b) < 4 {
		return ErrTruncated
	}
	d.MsgType = b[0]
	if d.MsgType == DHCPv6RelayForw || d.MsgType == DHCPv6RelayRepl {
		return ErrUnsupported
	}
	d.TransactionID = uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
	return d.options(b[4:], 0)
}

func (d *DHCPv6) options(o []byte, depth int) error {
	for len(o) >= 4 {
		code := be16(o)
		l := int(be16(o[2:]))
		if 4+l > len(o) {
			return ErrTruncated
		}
		v := o[4 : 4+l]
		o = o[4+l:]
		switch code {
		case 1:
			d.ClientID = v
		case 2:
			d.ServerID = v
		case 3: // IA_NA : IAID(4) T1(4) T2(4) options
			d.HasIANA = true
			if l > 12 && depth == 0 {
				_ = d.options(v[12:], depth+1)
			}
		case 5: // IAADDR
			if l >= 16 {
				d.HasIAAddr = true
				copy(d.IAAddr[:], v[:16])
			}
		case 23:
			for i := 0; i+16 <= len(v) && d.NDNS < MaxDHCPv6DNS; i += 16 {
				copy(d.DNSServers[d.NDNS][:], v[i:i+16])
				d.NDNS++
			}
		case 24:
			d.DomainList = v
		}
	}
	return nil
}

// Types de message DHCPv4 (option 53).
const (
	DHCPDiscover = 1
	DHCPOffer    = 2
	DHCPRequest  = 3
	DHCPDecline  = 4
	DHCPAck      = 5
	DHCPNak      = 6
	DHCPRelease  = 7
	DHCPInform   = 8
)

// DHCP est un message DHCPv4 (RFC 2131).
type DHCP struct {
	Op       uint8
	XID      uint32
	ClientIP [4]byte // ciaddr
	YourIP   [4]byte // yiaddr
	ClientHW [6]byte
	MsgType  uint8
	ServerID [4]byte
	HasSrvID bool
	Hostname []byte
	Router   [4]byte
	DNS      [4]byte
}

// Decode décode un message DHCPv4 / BOOTP.
func (d *DHCP) Decode(b []byte) error {
	*d = DHCP{}
	if len(b) < 240 {
		return ErrTruncated
	}
	d.Op = b[0]
	if b[1] == 1 && b[2] == 6 {
		copy(d.ClientHW[:], b[28:34])
	}
	d.XID = be32(b[4:8])
	copy(d.ClientIP[:], b[12:16])
	copy(d.YourIP[:], b[16:20])
	if be32(b[236:240]) != 0x63825363 {
		return ErrMalformed
	}
	o := b[240:]
	for len(o) > 0 {
		code := o[0]
		if code == 0 {
			o = o[1:]
			continue
		}
		if code == 255 {
			break
		}
		if len(o) < 2 {
			return ErrTruncated
		}
		l := int(o[1])
		if 2+l > len(o) {
			return ErrTruncated
		}
		v := o[2 : 2+l]
		o = o[2+l:]
		switch code {
		case 53:
			if l >= 1 {
				d.MsgType = v[0]
			}
		case 54:
			if l >= 4 {
				copy(d.ServerID[:], v)
				d.HasSrvID = true
			}
		case 12:
			d.Hostname = v
		case 3:
			if l >= 4 {
				copy(d.Router[:], v)
			}
		case 6:
			if l >= 4 {
				copy(d.DNS[:], v)
			}
		}
	}
	return nil
}

// SSDP est l'essentiel d'un message SSDP (HTTP sur UDP 1900).
type SSDP struct {
	Method []byte // "M-SEARCH", "NOTIFY" ou "HTTP/1.1" (réponse)
	Target []byte // en-tête ST (recherche) ou NT (annonce)
	Server []byte // en-tête SERVER ou USER-AGENT
}

// Decode lit la ligne de requête et quelques en-têtes, sans allocation.
func (s *SSDP) Decode(b []byte) error {
	*s = SSDP{}
	line, rest := nextLine(b)
	if len(line) == 0 {
		return ErrMalformed
	}
	sp := indexByte(line, ' ')
	if sp <= 0 {
		return ErrMalformed
	}
	s.Method = line[:sp]
	for i := 0; i < 32 && len(rest) > 0; i++ {
		line, rest = nextLine(rest)
		if len(line) == 0 {
			break
		}
		c := indexByte(line, ':')
		if c <= 0 {
			continue
		}
		k, v := line[:c], trimSpace(line[c+1:])
		switch {
		case equalFold(k, "ST"), equalFold(k, "NT"):
			s.Target = v
		case equalFold(k, "SERVER"), equalFold(k, "USER-AGENT"):
			s.Server = v
		}
	}
	return nil
}

func nextLine(b []byte) (line, rest []byte) {
	i := indexByte(b, '\n')
	if i < 0 {
		return trimCR(b), nil
	}
	return trimCR(b[:i]), b[i+1:]
}

func trimCR(b []byte) []byte {
	if len(b) > 0 && b[len(b)-1] == '\r' {
		return b[:len(b)-1]
	}
	return b
}

func indexByte(b []byte, c byte) int {
	for i, x := range b {
		if x == c {
			return i
		}
	}
	return -1
}

func trimSpace(b []byte) []byte {
	for len(b) > 0 && (b[0] == ' ' || b[0] == '\t') {
		b = b[1:]
	}
	for len(b) > 0 && (b[len(b)-1] == ' ' || b[len(b)-1] == '\t') {
		b = b[:len(b)-1]
	}
	return b
}

func equalFold(b []byte, s string) bool {
	if len(b) != len(s) {
		return false
	}
	for i := range b {
		x, y := b[i], s[i]
		if 'a' <= x && x <= 'z' {
			x -= 'a' - 'A'
		}
		if 'a' <= y && y <= 'z' {
			y -= 'a' - 'A'
		}
		if x != y {
			return false
		}
	}
	return true
}
