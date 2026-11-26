package detect

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/maxb1906/tamis/internal/decode"
	"github.com/maxb1906/tamis/internal/event"
)

// TLSObsolete signale les handshakes en SSL 3, TLS 1.0 ou 1.1 (côté client
// et côté serveur) et les suites faibles (RC4, 3DES, NULL, EXPORT…).
type TLSObsolete struct {
	cfg Config
}

// NewTLSObsolete crée le détecteur.
func NewTLSObsolete(cfg Config) *TLSObsolete { return &TLSObsolete{cfg: cfg} }

func (d *TLSObsolete) Name() string            { return "tls" }
func (d *TLSObsolete) Layer2() bool            { return false }
func (d *TLSObsolete) Tick(time.Time, Emitter) {}

func (d *TLSObsolete) Observe(o *Obs, out Emitter) {
	h := o.TLS
	if h == nil || o.Flow == nil {
		return
	}
	fl := o.Flow
	sni := fl.SNI
	if sni == "" {
		sni = "—"
	}
	client := fl.Client.Addr().String()
	server := fl.Server.String()
	switch h.Type {
	case decode.TLSClientHello:
		v := h.MaxVersion()
		if decode.IsObsolete(v) {
			a := newAlert(o, o.Time, d.Name(), "tls_client_obsolete", event.High,
				client+"|"+fl.SNI+"|"+server+"|"+strconv.Itoa(int(v)))
			a.Params["version"] = decode.VersionName(v)
			a.Params["sni"] = sni
			a.Params["server"] = server
			ev(a, "version_offered", decode.VersionName(v))
			ev(a, "legacy_version", fmt.Sprintf("0x%04x", h.LegacyVersion))
			ev(a, "sni", sni)
			ev(a, "server", server)
			if fl.JA4 != "" {
				ev(a, "ja4", fl.JA4)
			}
			out.Alert(a)
		}
		var weak []string
		strong := 0
		for i := 0; i < h.NumCiphers(); i++ {
			c := h.Cipher(i)
			if decode.IsGREASE(c) {
				continue
			}
			if w := decode.CipherWeakness(c); w != 0 {
				if len(weak) < 12 {
					weak = append(weak, cipherLabel(c))
				}
			} else {
				strong++
			}
		}
		if len(weak) > 0 {
			// proposer des suites faibles parmi des fortes est fréquent chez
			// les vieux clients SChannel : sévérité faible. N'offrir que des
			// suites faibles est grave.
			sev := event.Low
			code := "tls_client_weak_ciphers"
			if strong == 0 {
				sev = event.High
				code = "tls_client_only_weak"
			}
			a := newAlert(o, o.Time, d.Name(), code, sev, client+"|"+fl.JA4+"|"+fl.SNI)
			a.Params["sni"] = sni
			a.Params["count"] = strconv.Itoa(len(weak))
			ev(a, "weak_ciphers", strings.Join(weak, ", "))
			ev(a, "sni", sni)
			ev(a, "server", server)
			out.Alert(a)
		}
	case decode.TLSServerHello:
		v := h.NegotiatedVersion()
		if decode.IsObsolete(v) {
			a := newAlert(o, o.Time, d.Name(), "tls_server_obsolete", event.High, server+"|"+strconv.Itoa(int(v)))
			a.Params["version"] = decode.VersionName(v)
			a.Params["server"] = server
			a.Params["sni"] = sni
			ev(a, "version_negotiated", decode.VersionName(v))
			ev(a, "server", server)
			ev(a, "sni", sni)
			ev(a, "cipher", cipherLabel(h.CipherSuite))
			out.Alert(a)
		}
		if w := decode.CipherWeakness(h.CipherSuite); w != 0 {
			a := newAlert(o, o.Time, d.Name(), "tls_server_weak_cipher", event.High, server+"|"+strconv.Itoa(int(h.CipherSuite)))
			a.Params["cipher"] = cipherLabel(h.CipherSuite)
			a.Params["server"] = server
			ev(a, "cipher", cipherLabel(h.CipherSuite))
			ev(a, "weakness", strings.Join(decode.WeaknessNames(w), ", "))
			ev(a, "server", server)
			ev(a, "sni", sni)
			out.Alert(a)
		}
	}
}

func cipherLabel(c uint16) string {
	if n := decode.CipherName(c); n != "" {
		return n
	}
	return fmt.Sprintf("0x%04x", c)
}
