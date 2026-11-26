// Package anon remplace les adresses IP et MAC tierces par un condensé
// stable sur la session (option --anonymize). Les adresses du poste restent
// lisibles : le rapport doit rester exploitable par son auteur.
package anon

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"net"
	"net/netip"
	"strings"
	"sync"
)

// Anonymizer applique un HMAC-SHA256 à clé aléatoire (propre à la session).
type Anonymizer struct {
	key   []byte
	keep  func(netip.Addr) bool
	keepM func(string) bool
	mu    sync.Mutex
	cache map[string]string
}

// New crée un anonymiseur. keep indique les adresses à laisser en clair
// (adresses du poste), keepMAC les MAC à laisser en clair.
func New(keep func(netip.Addr) bool, keepMAC func(mac string) bool) *Anonymizer {
	k := make([]byte, 32)
	_, _ = rand.Read(k)
	return NewWithKey(k, keep, keepMAC)
}

// NewWithKey crée un anonymiseur à clé fixe (tests).
func NewWithKey(key []byte, keep func(netip.Addr) bool, keepMAC func(string) bool) *Anonymizer {
	if keep == nil {
		keep = func(netip.Addr) bool { return false }
	}
	if keepMAC == nil {
		keepMAC = func(string) bool { return false }
	}
	return &Anonymizer{key: key, keep: keep, keepM: keepMAC, cache: map[string]string{}}
}

func (a *Anonymizer) hash(prefix, v string) string {
	m := hmac.New(sha256.New, a.key)
	m.Write([]byte(v))
	return prefix + hex.EncodeToString(m.Sum(nil)[:4])
}

// isDelim sépare les jetons dans un texte libre.
func isDelim(r rune) bool {
	switch r {
	case ' ', ',', ';', '(', ')', '|', '\t', '\n', '"', '\'', '=', '→', '/':
		return true
	}
	return false
}

// String remplace chaque adresse IP, IP:port ou MAC tierce présente dans s.
func (a *Anonymizer) String(s string) string {
	if a == nil || s == "" {
		return s
	}
	var b strings.Builder
	start := -1
	flush := func(end int) {
		if start >= 0 {
			b.WriteString(a.token(s[start:end]))
			start = -1
		}
	}
	for i, r := range s {
		if isDelim(r) {
			flush(i)
			b.WriteRune(r)
			continue
		}
		if start < 0 {
			start = i
		}
	}
	flush(len(s))
	return b.String()
}

func (a *Anonymizer) token(t string) string {
	if len(t) < 7 {
		return t
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if v, ok := a.cache[t]; ok {
		return v
	}
	out := t
	if ip, err := netip.ParseAddr(t); err == nil {
		if !a.keep(ip.Unmap()) && !ip.IsMulticast() && !ip.IsUnspecified() && !ip.IsLoopback() {
			out = a.hash("ip-", ip.Unmap().String())
		}
	} else if ap, err := netip.ParseAddrPort(t); err == nil {
		if ip := ap.Addr().Unmap(); !a.keep(ip) && !ip.IsMulticast() && !ip.IsUnspecified() {
			out = a.hash("ip-", ip.String()) + ":" + itoa(ap.Port())
		}
	} else if hw, err := net.ParseMAC(t); err == nil && len(hw) == 6 {
		m := hw.String()
		if !a.keepM(m) && hw[0]&1 == 0 {
			out = a.hash("mac-", m)
		}
	}
	if len(a.cache) < 65536 {
		a.cache[t] = out
	}
	return out
}

func itoa(p uint16) string {
	var b [5]byte
	i := len(b)
	for {
		i--
		b[i] = byte('0' + p%10)
		p /= 10
		if p == 0 {
			break
		}
	}
	return string(b[i:])
}

// Strings anonymise une liste.
func (a *Anonymizer) Strings(in []string) []string {
	if a == nil || len(in) == 0 {
		return in
	}
	out := make([]string, len(in))
	for i, s := range in {
		out[i] = a.String(s)
	}
	return out
}
