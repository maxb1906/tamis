package pktgen

import (
	"encoding/binary"
	"net/netip"
)

// Hello décrit un ClientHello ou ServerHello à fabriquer à la main.
type Hello struct {
	RecordVersion     uint16 // 0 : 0x0301 (client) ou Version (serveur)
	Version           uint16 // legacy_version
	Ciphers           []uint16
	Cipher            uint16 // serveur
	SNI               string
	ALPN              []string
	SupportedVersions []uint16 // client : liste ; serveur : un seul élément
	SigAlgs           []uint16
	Groups            []uint16
	PointFormats      []byte
	ExtraExts         []uint16 // extensions vides supplémentaires, dans l'ordre
	ExtOrder          []uint16 // ordre imposé des extensions (sinon ordre naturel)
}

func ext(typ uint16, data []byte) []byte {
	b := binary.BigEndian.AppendUint16(nil, typ)
	b = binary.BigEndian.AppendUint16(b, uint16(len(data)))
	return append(b, data...)
}

func u16list(prefix2 bool, vals []uint16) []byte {
	var b []byte
	if prefix2 {
		b = binary.BigEndian.AppendUint16(b, uint16(2*len(vals)))
	} else {
		b = append(b, byte(2*len(vals)))
	}
	for _, v := range vals {
		b = binary.BigEndian.AppendUint16(b, v)
	}
	return b
}

func (h Hello) extensions(server bool) []byte {
	exts := map[uint16][]byte{}
	var order []uint16
	add := func(t uint16, d []byte) {
		if _, ok := exts[t]; !ok {
			order = append(order, t)
		}
		exts[t] = d
	}
	if h.SNI != "" && !server {
		n := []byte(h.SNI)
		d := binary.BigEndian.AppendUint16(nil, uint16(len(n)+3))
		d = append(d, 0)
		d = binary.BigEndian.AppendUint16(d, uint16(len(n)))
		add(0, append(d, n...))
	}
	if len(h.Groups) > 0 {
		add(10, u16list(true, h.Groups))
	}
	if len(h.PointFormats) > 0 {
		add(11, append([]byte{byte(len(h.PointFormats))}, h.PointFormats...))
	}
	if len(h.SigAlgs) > 0 {
		add(13, u16list(true, h.SigAlgs))
	}
	if len(h.ALPN) > 0 {
		var l []byte
		for _, p := range h.ALPN {
			l = append(l, byte(len(p)))
			l = append(l, p...)
		}
		add(16, append(binary.BigEndian.AppendUint16(nil, uint16(len(l))), l...))
	}
	if len(h.SupportedVersions) > 0 {
		if server {
			add(43, binary.BigEndian.AppendUint16(nil, h.SupportedVersions[0]))
		} else {
			add(43, u16list(false, h.SupportedVersions))
		}
	}
	for _, t := range h.ExtraExts {
		add(t, nil)
	}
	if len(h.ExtOrder) > 0 {
		order = h.ExtOrder
	}
	var b []byte
	for _, t := range order {
		if d, ok := exts[t]; ok {
			b = append(b, ext(t, d)...)
		} else {
			b = append(b, ext(t, nil)...)
		}
	}
	return b
}

func record(recVer uint16, hsType byte, body []byte) []byte {
	hs := []byte{hsType, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	hs = append(hs, body...)
	r := []byte{0x16, byte(recVer >> 8), byte(recVer)}
	r = binary.BigEndian.AppendUint16(r, uint16(len(hs)))
	return append(r, hs...)
}

// ClientHello encode un record TLS contenant un ClientHello.
func (h Hello) ClientHello() []byte {
	b := binary.BigEndian.AppendUint16(nil, h.Version)
	b = append(b, make([]byte, 32)...) // random
	b = append(b, 0)                   // session id vide
	b = append(b, u16list(true, h.Ciphers)...)
	b = append(b, 1, 0) // compression : null
	if e := h.extensions(false); len(e) > 0 {
		b = binary.BigEndian.AppendUint16(b, uint16(len(e)))
		b = append(b, e...)
	}
	rv := h.RecordVersion
	if rv == 0 {
		rv = 0x0301
	}
	return record(rv, 1, b)
}

// ServerHello encode un record TLS contenant un ServerHello.
func (h Hello) ServerHello() []byte {
	b := binary.BigEndian.AppendUint16(nil, h.Version)
	b = append(b, make([]byte, 32)...)
	b = append(b, 0)
	b = binary.BigEndian.AppendUint16(b, h.Cipher)
	b = append(b, 0)
	if e := h.extensions(true); len(e) > 0 {
		b = binary.BigEndian.AppendUint16(b, uint16(len(e)))
		b = append(b, e...)
	}
	rv := h.RecordVersion
	if rv == 0 {
		rv = h.Version
	}
	return record(rv, 2, b)
}

// ChromeLikeHello reproduit l'exemple de la spécification JA4
// (t13d1516h2_8daaf6152771_e5627efa2ab1).
func ChromeLikeHello(sni string) Hello {
	return Hello{
		Version: 0x0303,
		Ciphers: []uint16{0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9,
			0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035},
		SNI:               sni,
		ALPN:              []string{"h2", "http/1.1"},
		SupportedVersions: []uint16{0x0304, 0x0303},
		SigAlgs:           []uint16{0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601},
		Groups:            []uint16{0x001d, 0x0017, 0x0018},
		PointFormats:      []byte{0},
		ExtraExts:         []uint16{0x0005, 0x0012, 0x0015, 0x001b, 0x0017, 0x0023, 0x002d, 0x0033, 0x4469, 0xff01},
	}
}

// Segments découpe data en morceaux de taille au plus n (réassemblage).
func Segments(data []byte, n int) [][]byte {
	var out [][]byte
	for len(data) > n {
		out = append(out, data[:n])
		data = data[n:]
	}
	return append(out, data)
}

// ---------------------------------------------------------------- NDP / DHCPv6

// RA construit le corps ICMPv6 d'un Router Advertisement.
func RA(lifetime uint16, managed, other bool, src MAC, prefix netip.Prefix, rdnss netip.Addr) []byte {
	b := make([]byte, 12)
	b[0] = 64
	if managed {
		b[1] |= 0x80
	}
	if other {
		b[1] |= 0x40
	}
	binary.BigEndian.PutUint16(b[2:4], lifetime)
	b = append(b, 1, 1)
	b = append(b, src[:]...)
	if prefix.IsValid() {
		o := make([]byte, 32)
		o[0], o[1] = 3, 4
		o[2] = byte(prefix.Bits())
		o[3] = 0xc0
		binary.BigEndian.PutUint32(o[4:8], 86400)
		binary.BigEndian.PutUint32(o[8:12], 14400)
		a := prefix.Addr().As16()
		copy(o[16:32], a[:])
		b = append(b, o...)
	}
	if rdnss.IsValid() {
		o := make([]byte, 24)
		o[0], o[1] = 25, 3
		binary.BigEndian.PutUint32(o[4:8], 600)
		a := rdnss.As16()
		copy(o[8:24], a[:])
		b = append(b, o...)
	}
	return b
}

// DHCPv6 construit un message DHCPv6 (identifiants DUID bruts).
func DHCPv6(msgType byte, xid uint32, clientID, serverID []byte, dns []netip.Addr, iaAddr netip.Addr) []byte {
	b := []byte{msgType, byte(xid >> 16), byte(xid >> 8), byte(xid)}
	opt := func(code uint16, v []byte) {
		b = binary.BigEndian.AppendUint16(b, code)
		b = binary.BigEndian.AppendUint16(b, uint16(len(v)))
		b = append(b, v...)
	}
	if clientID != nil {
		opt(1, clientID)
	}
	if serverID != nil {
		opt(2, serverID)
	}
	if iaAddr.IsValid() {
		a := iaAddr.As16()
		inner := binary.BigEndian.AppendUint16(nil, 5)
		inner = binary.BigEndian.AppendUint16(inner, 24)
		inner = append(inner, a[:]...)
		inner = binary.BigEndian.AppendUint32(inner, 300)
		inner = binary.BigEndian.AppendUint32(inner, 300)
		ia := append([]byte{0, 0, 0, 1, 0, 0, 0, 100, 0, 0, 0, 200}, inner...)
		opt(3, ia)
	} else if msgType == 1 {
		opt(3, []byte{0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0})
	}
	if len(dns) > 0 {
		var v []byte
		for _, d := range dns {
			a := d.As16()
			v = append(v, a[:]...)
		}
		opt(23, v)
	}
	return b
}

// DUID renvoie un DUID-LL (type 3) construit sur une MAC.
func DUID(m MAC) []byte { return append([]byte{0, 3, 0, 1}, m[:]...) }

// SSDPSearch renvoie une requête M-SEARCH.
func SSDPSearch(st string) []byte {
	return []byte("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: " + st + "\r\n\r\n")
}

// DHCPDiscover renvoie un DHCPDISCOVER minimal.
func DHCPDiscover(xid uint32, mac MAC, hostname string) []byte {
	b := make([]byte, 240)
	b[0], b[1], b[2] = 1, 1, 6
	binary.BigEndian.PutUint32(b[4:8], xid)
	copy(b[28:34], mac[:])
	binary.BigEndian.PutUint32(b[236:240], 0x63825363)
	b = append(b, 53, 1, 1)
	if hostname != "" {
		b = append(b, 12, byte(len(hostname)))
		b = append(b, hostname...)
	}
	return append(b, 255)
}
