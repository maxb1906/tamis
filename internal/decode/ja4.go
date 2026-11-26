package decode

import (
	"crypto/md5"
	"crypto/sha256"
	"slices"
	"strconv"
)

// JA4Len est la longueur d'une empreinte JA4 (« t13d1516h2_xxxxxxxxxxxx_yyyyyyyyyyyy »).
const JA4Len = 36

const maxFPItems = 256 // éléments triés au plus (au-delà : ignorés)

const hexdigits = "0123456789abcdef"

// JA4 calcule l'empreinte JA4 d'un ClientHello (spécification FoxIO) dans
// dst et renvoie la tranche remplie. quic indique un ClientHello porté par
// QUIC (préfixe « q » au lieu de « t »). Aucune allocation si cap(dst) ≥ 36.
func (h *TLSHello) JA4(dst []byte, quic bool) []byte {
	dst = dst[:0]
	if quic {
		dst = append(dst, 'q')
	} else {
		dst = append(dst, 't')
	}
	dst = append(dst, ja4Version(h.MaxVersion())...)
	hasSNI := false
	for i := 0; i < h.NExt; i++ {
		if h.ExtTypes[i] == extServerName {
			hasSNI = true
		}
	}
	if hasSNI {
		dst = append(dst, 'd')
	} else {
		dst = append(dst, 'i')
	}

	var ciphers [maxFPItems]uint16
	nc := 0
	for i := 0; i < h.NumCiphers() && nc < maxFPItems; i++ {
		if c := h.Cipher(i); !IsGREASE(c) {
			ciphers[nc] = c
			nc++
		}
	}
	var exts [MaxTLSExtensions]uint16
	ne, neAll := 0, 0
	for i := 0; i < h.NExt; i++ {
		e := h.ExtTypes[i]
		if IsGREASE(e) {
			continue
		}
		neAll++
		if e == extServerName || e == extALPN {
			continue
		}
		exts[ne] = e
		ne++
	}
	dst = append2digits(dst, nc)
	dst = append2digits(dst, neAll)
	dst = appendALPNChars(dst, h.FirstALPN())
	dst = append(dst, '_')

	slices.Sort(ciphers[:nc])
	var buf [4096]byte
	n := 0
	for i := 0; i < nc; i++ {
		if i > 0 {
			buf[n] = ','
			n++
		}
		n = putHex16(buf[:], n, ciphers[i])
	}
	dst = appendHash12(dst, buf[:n], nc == 0)
	dst = append(dst, '_')

	slices.Sort(exts[:ne])
	n = 0
	for i := 0; i < ne; i++ {
		if i > 0 {
			buf[n] = ','
			n++
		}
		n = putHex16(buf[:], n, exts[i])
	}
	if len(h.SignatureAlgs) >= 2 {
		buf[n] = '_'
		n++
		first := true
		for i := 0; i+1 < len(h.SignatureAlgs) && n+5 < len(buf); i += 2 {
			s := be16(h.SignatureAlgs[i:])
			if IsGREASE(s) {
				continue
			}
			if !first {
				buf[n] = ','
				n++
			}
			first = false
			n = putHex16(buf[:], n, s)
		}
	}
	dst = appendHash12(dst, buf[:n], ne == 0)
	return dst
}

func ja4Version(v uint16) string {
	switch v {
	case VersionTLS13:
		return "13"
	case VersionTLS12:
		return "12"
	case VersionTLS11:
		return "11"
	case VersionTLS10:
		return "10"
	case VersionSSL3:
		return "s3"
	case VersionSSL2:
		return "s2"
	}
	return "00"
}

func append2digits(dst []byte, n int) []byte {
	if n > 99 {
		n = 99
	}
	return append(dst, byte('0'+n/10), byte('0'+n%10))
}

func isAlnum(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

func appendALPNChars(dst []byte, alpn []byte) []byte {
	if len(alpn) == 0 {
		return append(dst, '0', '0')
	}
	first, last := alpn[0], alpn[len(alpn)-1]
	if isAlnum(first) && isAlnum(last) {
		return append(dst, first, last)
	}
	// caractère non alphanumérique : premier quartet du premier octet et
	// dernier quartet du dernier octet, en hexadécimal
	return append(dst, hexdigits[first>>4], hexdigits[last&0xf])
}

func putHex16(buf []byte, n int, v uint16) int {
	if n+4 > len(buf) {
		return n
	}
	buf[n] = hexdigits[v>>12]
	buf[n+1] = hexdigits[(v>>8)&0xf]
	buf[n+2] = hexdigits[(v>>4)&0xf]
	buf[n+3] = hexdigits[v&0xf]
	return n + 4
}

func appendHash12(dst, in []byte, empty bool) []byte {
	if empty {
		return append(dst, "000000000000"...)
	}
	sum := sha256.Sum256(in)
	for i := 0; i < 6; i++ {
		dst = append(dst, hexdigits[sum[i]>>4], hexdigits[sum[i]&0xf])
	}
	return dst
}

// JA3 calcule l'empreinte JA3 (MD5 hexadécimal) d'un ClientHello dans dst.
func (h *TLSHello) JA3(dst []byte) []byte {
	var buf [4096]byte
	b := buf[:0]
	b = strconv.AppendUint(b, uint64(h.LegacyVersion), 10)
	b = append(b, ',')
	first := true
	for i := 0; i < h.NumCiphers(); i++ {
		c := h.Cipher(i)
		if IsGREASE(c) || len(b) > len(buf)-8 {
			continue
		}
		if !first {
			b = append(b, '-')
		}
		first = false
		b = strconv.AppendUint(b, uint64(c), 10)
	}
	b = append(b, ',')
	first = true
	for i := 0; i < h.NExt; i++ {
		e := h.ExtTypes[i]
		if IsGREASE(e) || len(b) > len(buf)-8 {
			continue
		}
		if !first {
			b = append(b, '-')
		}
		first = false
		b = strconv.AppendUint(b, uint64(e), 10)
	}
	b = append(b, ',')
	first = true
	for i := 0; i+1 < len(h.SupportedGroups); i += 2 {
		g := be16(h.SupportedGroups[i:])
		if IsGREASE(g) || len(b) > len(buf)-8 {
			continue
		}
		if !first {
			b = append(b, '-')
		}
		first = false
		b = strconv.AppendUint(b, uint64(g), 10)
	}
	b = append(b, ',')
	for i, p := range h.ECPointFormats {
		if len(b) > len(buf)-8 {
			break
		}
		if i > 0 {
			b = append(b, '-')
		}
		b = strconv.AppendUint(b, uint64(p), 10)
	}
	sum := md5.Sum(b)
	dst = dst[:0]
	for _, x := range sum {
		dst = append(dst, hexdigits[x>>4], hexdigits[x&0xf])
	}
	return dst
}
