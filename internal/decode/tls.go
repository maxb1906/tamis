package decode

// Versions de TLS / SSL.
const (
	VersionSSL2  = 0x0200
	VersionSSL3  = 0x0300
	VersionTLS10 = 0x0301
	VersionTLS11 = 0x0302
	VersionTLS12 = 0x0303
	VersionTLS13 = 0x0304
)

// Types de message de handshake.
const (
	TLSClientHello = 1
	TLSServerHello = 2
)

// Extensions TLS utiles.
const (
	extServerName          = 0
	extSupportedGroups     = 10
	extECPointFormats      = 11
	extSignatureAlgorithms = 13
	extALPN                = 16
	extSupportedVersions   = 43
	extEncryptedClientHell = 0xfe0d
)

// MaxTLSExtensions borne le nombre d'extensions retenues (ordre conservé).
const MaxTLSExtensions = 64

// MaxTLSHandshake borne la taille d'un handshake réassemblé (cf. flow).
const MaxTLSHandshake = 16 << 10

// TLSHello est un ClientHello ou un ServerHello décodé. Les champs []byte
// sont des vues sur le handshake d'origine.
type TLSHello struct {
	Type          uint8  // TLSClientHello ou TLSServerHello
	RecordVersion uint16 // version de l'en-tête de record
	LegacyVersion uint16 // champ legacy_version (0x0303 même en TLS 1.3)
	SSLv2         bool   // ClientHello au format SSL 2.0

	SessionIDLen uint8
	CipherSuites []byte // client : liste brute (paires d'octets)
	CipherSuite  uint16 // serveur : suite choisie
	Compression  uint8  // serveur : méthode de compression choisie

	ExtTypes [MaxTLSExtensions]uint16
	NExt     int

	SNI               []byte
	ALPN              []byte // client : liste brute (longueur + valeur…) ; serveur : protocole choisi
	SupportedVersions []byte // client : liste brute (paires d'octets)
	SelectedVersion   uint16 // serveur : version choisie (extension supported_versions)
	SignatureAlgs     []byte // liste brute (paires)
	SupportedGroups   []byte // liste brute (paires)
	ECPointFormats    []byte
	HasECH            bool
}

// IsGREASE indique une valeur GREASE (RFC 8701), à ignorer dans les empreintes.
func IsGREASE(v uint16) bool {
	return v&0x0f0f == 0x0a0a && v>>8 == v&0xff
}

// MaxVersion renvoie la plus haute version proposée par un ClientHello
// (supported_versions si présent, sinon legacy_version).
func (h *TLSHello) MaxVersion() uint16 {
	if h.SSLv2 {
		if h.LegacyVersion != 0 {
			return h.LegacyVersion
		}
		return VersionSSL2
	}
	best := uint16(0)
	for i := 0; i+1 < len(h.SupportedVersions); i += 2 {
		v := be16(h.SupportedVersions[i:])
		if !IsGREASE(v) && v > best && v <= VersionTLS13 {
			best = v
		}
	}
	if best == 0 {
		return h.LegacyVersion
	}
	return best
}

// NegotiatedVersion renvoie la version choisie par un ServerHello.
func (h *TLSHello) NegotiatedVersion() uint16 {
	if h.SelectedVersion != 0 {
		return h.SelectedVersion
	}
	return h.LegacyVersion
}

// Version renvoie MaxVersion pour un ClientHello et NegotiatedVersion
// pour un ServerHello.
func (h *TLSHello) Version() uint16 {
	if h.Type == TLSServerHello {
		return h.NegotiatedVersion()
	}
	return h.MaxVersion()
}

// FirstALPN renvoie le premier protocole ALPN (client) ou le protocole
// choisi (serveur).
func (h *TLSHello) FirstALPN() []byte {
	if len(h.ALPN) < 1 {
		return nil
	}
	l := int(h.ALPN[0])
	if 1+l > len(h.ALPN) {
		return nil
	}
	return h.ALPN[1 : 1+l]
}

// NumCiphers renvoie le nombre de suites proposées par le client.
func (h *TLSHello) NumCiphers() int { return len(h.CipherSuites) / 2 }

// Cipher renvoie la i-ième suite proposée.
func (h *TLSHello) Cipher(i int) uint16 { return be16(h.CipherSuites[2*i:]) }

// TLSRecordStatus est le résultat de l'extraction d'un handshake.
type TLSRecordStatus int

const (
	TLSNotTLS TLSRecordStatus = iota // le flux ne ressemble pas à du TLS
	TLSNeedMore
	TLSComplete
)

// ExtractHandshake cherche, au début d'un flux TCP, un premier message de
// handshake (ClientHello ou ServerHello) éventuellement réparti sur plusieurs
// records. Les fragments sont recopiés dans scratch (taille ≥ MaxTLSHandshake
// conseillée). Il renvoie le message complet (en-tête de 4 octets compris),
// la version du premier record et l'état.
func ExtractHandshake(stream, scratch []byte) ([]byte, uint16, TLSRecordStatus) {
	if len(stream) < 1 {
		return nil, 0, TLSNeedMore
	}
	// ClientHello SSL 2.0 : en-tête de record sur 2 octets, bit haut à 1
	if stream[0]&0x80 != 0 {
		if len(stream) < 3 {
			return nil, 0, TLSNeedMore
		}
		if stream[2] != 0x01 {
			return nil, 0, TLSNotTLS
		}
		l := int(be16(stream)&0x7fff) + 2
		if l > MaxTLSHandshake {
			return nil, 0, TLSNotTLS
		}
		if len(stream) < l {
			return nil, 0, TLSNeedMore
		}
		return stream[:l], VersionSSL2, TLSComplete
	}
	if stream[0] != 0x16 {
		return nil, 0, TLSNotTLS
	}
	if len(stream) >= 3 && stream[1] != 0x03 && stream[1] != 0x02 {
		return nil, 0, TLSNotTLS
	}
	n := 0
	var recVer uint16
	off := 0
	for {
		if len(stream)-off < 5 {
			return nil, recVer, TLSNeedMore
		}
		if stream[off] != 0x16 {
			return nil, recVer, TLSNotTLS
		}
		if off == 0 {
			recVer = be16(stream[1:3])
		}
		rl := int(be16(stream[off+3:]))
		if rl == 0 || rl > 1<<14+2048 {
			return nil, recVer, TLSNotTLS
		}
		if len(stream)-off-5 < rl {
			// record incomplet : on copie ce qu'on a pour tester la complétude
			avail := stream[off+5:]
			if n+len(avail) > len(scratch) {
				return nil, recVer, TLSNotTLS
			}
			copy(scratch[n:], avail)
			if hsComplete(scratch[:n+len(avail)]) {
				hl := 4 + int(be32(scratch[:4])&0xffffff)
				return scratch[:hl], recVer, TLSComplete
			}
			return nil, recVer, TLSNeedMore
		}
		if n+rl > len(scratch) {
			return nil, recVer, TLSNotTLS
		}
		copy(scratch[n:], stream[off+5:off+5+rl])
		n += rl
		off += 5 + rl
		if n >= 4 {
			hl := 4 + int(be32(scratch[:4])&0xffffff)
			if hl > len(scratch) {
				return nil, recVer, TLSNotTLS
			}
			if n >= hl {
				return scratch[:hl], recVer, TLSComplete
			}
		}
	}
}

func hsComplete(b []byte) bool {
	if len(b) < 4 {
		return false
	}
	return len(b) >= 4+int(be32(b[:4])&0xffffff)
}

// Decode décode un message de handshake ClientHello ou ServerHello
// (en-tête de 4 octets inclus) ou un ClientHello SSL 2.0.
func (h *TLSHello) Decode(hs []byte, recordVersion uint16) error {
	*h = TLSHello{RecordVersion: recordVersion}
	if recordVersion == VersionSSL2 {
		return h.decodeSSLv2(hs)
	}
	if len(hs) < 4 {
		return ErrTruncated
	}
	h.Type = hs[0]
	l := int(be32(hs[:4]) & 0xffffff)
	if 4+l > len(hs) {
		return ErrTruncated
	}
	b := hs[4 : 4+l]
	if len(b) < 2+32+1 {
		return ErrTruncated
	}
	h.LegacyVersion = be16(b)
	off := 2 + 32 // version + random
	sid := int(b[off])
	if sid > 32 || off+1+sid > len(b) {
		return ErrMalformed
	}
	h.SessionIDLen = uint8(sid)
	off += 1 + sid
	switch h.Type {
	case TLSClientHello:
		if off+2 > len(b) {
			return ErrTruncated
		}
		cl := int(be16(b[off:]))
		off += 2
		if cl%2 != 0 || off+cl > len(b) {
			return ErrMalformed
		}
		h.CipherSuites = b[off : off+cl]
		off += cl
		if off+1 > len(b) {
			return ErrTruncated
		}
		comp := int(b[off])
		off++
		if off+comp > len(b) {
			return ErrTruncated
		}
		off += comp
	case TLSServerHello:
		if off+3 > len(b) {
			return ErrTruncated
		}
		h.CipherSuite = be16(b[off:])
		h.Compression = b[off+2]
		off += 3
	default:
		return ErrUnsupported
	}
	if off == len(b) {
		return nil // pas d'extensions (SSL 3, TLS 1.0 ancien)
	}
	if off+2 > len(b) {
		return ErrTruncated
	}
	el := int(be16(b[off:]))
	off += 2
	if off+el > len(b) {
		return ErrTruncated
	}
	return h.decodeExtensions(b[off : off+el])
}

func (h *TLSHello) decodeExtensions(e []byte) error {
	for len(e) >= 4 {
		typ := be16(e)
		l := int(be16(e[2:]))
		if 4+l > len(e) {
			return ErrTruncated
		}
		v := e[4 : 4+l]
		e = e[4+l:]
		if h.NExt < MaxTLSExtensions {
			h.ExtTypes[h.NExt] = typ
			h.NExt++
		}
		switch typ {
		case extServerName:
			// server_name_list : longueur(2) type(1) longueur(2) nom
			if len(v) >= 5 && v[2] == 0 {
				nl := int(be16(v[3:]))
				if 5+nl <= len(v) {
					h.SNI = v[5 : 5+nl]
				}
			}
		case extALPN:
			if len(v) >= 2 {
				al := int(be16(v))
				if 2+al <= len(v) {
					h.ALPN = v[2 : 2+al]
				}
			}
		case extSupportedVersions:
			if h.Type == TLSServerHello {
				if len(v) >= 2 {
					h.SelectedVersion = be16(v)
				}
			} else if len(v) >= 1 {
				vl := int(v[0])
				if 1+vl <= len(v) {
					h.SupportedVersions = v[1 : 1+vl]
				}
			}
		case extSignatureAlgorithms:
			if len(v) >= 2 {
				sl := int(be16(v))
				if 2+sl <= len(v) {
					h.SignatureAlgs = v[2 : 2+sl]
				}
			}
		case extSupportedGroups:
			if len(v) >= 2 {
				gl := int(be16(v))
				if 2+gl <= len(v) {
					h.SupportedGroups = v[2 : 2+gl]
				}
			}
		case extECPointFormats:
			if len(v) >= 1 {
				pl := int(v[0])
				if 1+pl <= len(v) {
					h.ECPointFormats = v[1 : 1+pl]
				}
			}
		case extEncryptedClientHell:
			h.HasECH = true
		}
	}
	if len(e) != 0 {
		return ErrMalformed
	}
	return nil
}

// decodeSSLv2 décode un ClientHello au format SSL 2.0 (RFC 6101, annexe E).
// Les suites SSL 2.0 font 3 octets : seules celles de la forme 00 xx yy
// (suites TLS rétro-compatibles) sont conservées sous forme de paires.
func (h *TLSHello) decodeSSLv2(b []byte) error {
	if len(b) < 11 {
		return ErrTruncated
	}
	h.SSLv2 = true
	h.Type = TLSClientHello
	h.LegacyVersion = be16(b[3:5])
	csl := int(be16(b[5:7]))
	sidl := int(be16(b[7:9]))
	chl := int(be16(b[9:11]))
	if csl%3 != 0 || 11+csl+sidl+chl > len(b) || sidl > 32 {
		return ErrMalformed
	}
	h.SessionIDLen = uint8(sidl)
	// on ne peut pas créer de vue de paires sans copie : on garde la liste
	// brute des triplets dans CipherSuites seulement si elle est vide de
	// suites SSL 2.0 propres. Par simplicité, NumCiphers vaut 0 en SSL 2.0.
	return nil
}

// VersionName renvoie le nom lisible d'une version.
func VersionName(v uint16) string {
	switch v {
	case VersionSSL2:
		return "SSL 2.0"
	case VersionSSL3:
		return "SSL 3.0"
	case VersionTLS10:
		return "TLS 1.0"
	case VersionTLS11:
		return "TLS 1.1"
	case VersionTLS12:
		return "TLS 1.2"
	case VersionTLS13:
		return "TLS 1.3"
	}
	if v>>8 == 0x7f { // brouillons TLS 1.3
		return "TLS 1.3 (draft)"
	}
	return "inconnue"
}

// IsObsolete indique une version à proscrire (SSL 2/3, TLS 1.0, TLS 1.1).
func IsObsolete(v uint16) bool {
	return v != 0 && v < VersionTLS12 && v>>8 != 0x7f
}
