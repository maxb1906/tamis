package decode

// Limites du décodeur DNS : au-delà, les enregistrements sont ignorés
// (Partial vaut true) mais le message reste exploitable.
const (
	MaxDNSQuestions = 8
	MaxDNSRecords   = 32
	dnsNameBuf      = 4096
	maxDNSName      = 255
	maxDNSPointers  = 32
)

// Types d'enregistrements DNS utiles.
const (
	DNSTypeA     = 1
	DNSTypeNS    = 2
	DNSTypeCNAME = 5
	DNSTypeSOA   = 6
	DNSTypePTR   = 12
	DNSTypeMX    = 15
	DNSTypeTXT   = 16
	DNSTypeAAAA  = 28
	DNSTypeSRV   = 33
	DNSTypeOPT   = 41
	DNSTypeHTTPS = 65
	DNSTypeANY   = 255
	// NetBIOS (RFC 1002) réutilise le format DNS
	NBNSTypeNB     = 0x20
	NBNSTypeNBSTAT = 0x21
)

// Codes de réponse DNS.
const (
	DNSRCodeNoError  = 0
	DNSRCodeServFail = 2
	DNSRCodeNXDomain = 3
	DNSRCodeRefused  = 5
)

// Sections d'un message DNS.
const (
	DNSAnswer     = 1
	DNSAuthority  = 2
	DNSAdditional = 3
)

// DNSName désigne un nom décompressé, stocké dans le tampon interne du
// message. On le lit avec DNS.Name.
type DNSName struct{ off, n uint16 }

// Len renvoie la longueur du nom en octets.
func (n DNSName) Len() int { return int(n.n) }

// DNSQuestion est une entrée de la section Question.
type DNSQuestion struct {
	Name        DNSName
	Type, Class uint16
}

// DNSRecord est un enregistrement de ressource.
type DNSRecord struct {
	Section     uint8
	Name        DNSName
	Type, Class uint16
	TTL         uint32
	Data        []byte  // RDATA brute (vue sur le message)
	Target      DNSName // CNAME, PTR, NS, SRV, MX : nom cible décompressé
}

// DNS est un message DNS (ou mDNS, LLMNR, NBT-NS : même format).
type DNS struct {
	ID         uint16
	Flags      uint16
	QR         bool
	Opcode     uint8
	AA, TC     bool
	RD, RA     bool
	RCode      uint8
	QDCount    uint16
	ANCount    uint16
	NSCount    uint16
	ARCount    uint16
	Questions  [MaxDNSQuestions]DNSQuestion
	NQuestions int
	Records    [MaxDNSRecords]DNSRecord
	NRecords   int
	Partial    bool

	names [dnsNameBuf]byte
	nlen  int
}

// Name renvoie le nom n en notation pointée (vue sur le tampon interne).
func (d *DNS) Name(n DNSName) []byte {
	end := int(n.off) + int(n.n)
	if end > d.nlen {
		return nil
	}
	return d.names[n.off:end]
}

// NAnswers compte les enregistrements de la section Answer décodés.
func (d *DNS) NAnswers() int {
	c := 0
	for i := 0; i < d.NRecords; i++ {
		if d.Records[i].Section == DNSAnswer {
			c++
		}
	}
	return c
}

// Decode décode un message DNS au format RFC 1035.
func (d *DNS) Decode(b []byte) error {
	d.NQuestions, d.NRecords, d.nlen, d.Partial = 0, 0, 0, false
	if len(b) < 12 {
		return ErrTruncated
	}
	d.ID = be16(b[0:2])
	d.Flags = be16(b[2:4])
	d.QR = d.Flags&0x8000 != 0
	d.Opcode = uint8(d.Flags>>11) & 0xf
	d.AA = d.Flags&0x0400 != 0
	d.TC = d.Flags&0x0200 != 0
	d.RD = d.Flags&0x0100 != 0
	d.RA = d.Flags&0x0080 != 0
	d.RCode = uint8(d.Flags & 0xf)
	d.QDCount = be16(b[4:6])
	d.ANCount = be16(b[6:8])
	d.NSCount = be16(b[8:10])
	d.ARCount = be16(b[10:12])

	off := 12
	for i := 0; i < int(d.QDCount); i++ {
		name, next, err := d.readName(b, off)
		if err != nil {
			return err
		}
		if next+4 > len(b) {
			return ErrTruncated
		}
		if d.NQuestions < MaxDNSQuestions {
			q := &d.Questions[d.NQuestions]
			q.Name = name
			q.Type = be16(b[next:])
			q.Class = be16(b[next+2:])
			d.NQuestions++
		} else {
			d.Partial = true
		}
		off = next + 4
	}
	sections := [3]struct {
		n   uint16
		sec uint8
	}{{d.ANCount, DNSAnswer}, {d.NSCount, DNSAuthority}, {d.ARCount, DNSAdditional}}
	for _, s := range sections {
		for i := 0; i < int(s.n); i++ {
			if d.NRecords >= MaxDNSRecords {
				d.Partial = true
				return nil
			}
			name, next, err := d.readName(b, off)
			if err != nil {
				return err
			}
			if next+10 > len(b) {
				return ErrTruncated
			}
			r := &d.Records[d.NRecords]
			r.Section = s.sec
			r.Name = name
			r.Type = be16(b[next:])
			r.Class = be16(b[next+2:])
			r.TTL = be32(b[next+4:])
			rdlen := int(be16(b[next+8:]))
			start := next + 10
			if start+rdlen > len(b) {
				return ErrTruncated
			}
			r.Data = b[start : start+rdlen]
			r.Target = DNSName{}
			switch r.Type {
			case DNSTypeCNAME, DNSTypePTR, DNSTypeNS:
				if t, _, err := d.readName(b, start); err == nil {
					r.Target = t
				}
			case DNSTypeMX:
				if rdlen >= 3 {
					if t, _, err := d.readName(b, start+2); err == nil {
						r.Target = t
					}
				}
			case DNSTypeSRV:
				if rdlen >= 7 {
					if t, _, err := d.readName(b, start+6); err == nil {
						r.Target = t
					}
				}
			}
			d.NRecords++
			off = start + rdlen
		}
	}
	return nil
}

// readName lit un nom (éventuellement compressé) à l'offset off de msg.
// Il renvoie l'offset qui suit le nom dans le flux. Les pointeurs doivent
// pointer strictement en arrière et leur nombre est borné : pas de boucle.
func (d *DNS) readName(msg []byte, off int) (DNSName, int, error) {
	start := d.nlen
	out := start
	next := -1
	pos := off
	jumps := 0
	minPtr := off // un pointeur doit viser avant le début du label courant
	for {
		if pos >= len(msg) {
			return DNSName{}, 0, ErrTruncated
		}
		l := int(msg[pos])
		switch l & 0xc0 {
		case 0x00:
			if l == 0 {
				if next < 0 {
					next = pos + 1
				}
				n := out - start
				if n > 0 {
					n-- // point final retiré
				}
				d.nlen = start + n
				return DNSName{off: uint16(start), n: uint16(n)}, next, nil
			}
			if pos+1+l > len(msg) {
				return DNSName{}, 0, ErrTruncated
			}
			if out-start+l+1 > maxDNSName {
				return DNSName{}, 0, ErrMalformed
			}
			if out+l+1 > len(d.names) {
				return DNSName{}, 0, ErrMalformed // tampon du message plein
			}
			copy(d.names[out:], msg[pos+1:pos+1+l])
			out += l
			d.names[out] = '.'
			out++
			pos += 1 + l
		case 0xc0:
			if pos+2 > len(msg) {
				return DNSName{}, 0, ErrTruncated
			}
			ptr := int(msg[pos]&0x3f)<<8 | int(msg[pos+1])
			if next < 0 {
				next = pos + 2
			}
			jumps++
			if jumps > maxDNSPointers || ptr >= minPtr {
				return DNSName{}, 0, ErrMalformed
			}
			minPtr = ptr
			pos = ptr
		default:
			return DNSName{}, 0, ErrMalformed // labels étendus (0x40, 0x80) refusés
		}
	}
}

// DecodeTCP décode un message DNS sur TCP (préfixe de longueur de 2 octets).
// Il renvoie ErrTruncated si le message n'est pas encore complet.
func (d *DNS) DecodeTCP(b []byte) error {
	if len(b) < 2 {
		return ErrTruncated
	}
	l := int(be16(b))
	if len(b) < 2+l {
		return ErrTruncated
	}
	return d.Decode(b[2 : 2+l])
}

// NetBIOSName décode un nom NetBIOS en « first-level encoding » (32
// caractères 'A'..'P') vers dst (au moins 16 octets). Il renvoie le nom sans
// les espaces de bourrage et le suffixe (type de service, 16e octet).
func NetBIOSName(encoded []byte, dst []byte) ([]byte, uint8, bool) {
	// le premier label seulement (un scope éventuel suit après un point)
	for i, c := range encoded {
		if c == '.' {
			encoded = encoded[:i]
			break
		}
	}
	if len(encoded) != 32 || len(dst) < 16 {
		return nil, 0, false
	}
	for i := 0; i < 16; i++ {
		hi, lo := encoded[2*i]-'A', encoded[2*i+1]-'A'
		if hi > 15 || lo > 15 {
			return nil, 0, false
		}
		dst[i] = hi<<4 | lo
	}
	suffix := dst[15]
	n := 15
	for n > 0 && (dst[n-1] == ' ' || dst[n-1] == 0) {
		n--
	}
	return dst[:n], suffix, true
}

// NBNSAddress renvoie la première adresse IPv4 d'un RDATA NB (RFC 1002).
func NBNSAddress(rdata []byte) ([4]byte, bool) {
	var ip [4]byte
	if len(rdata) < 6 {
		return ip, false
	}
	copy(ip[:], rdata[2:6])
	return ip, true
}
