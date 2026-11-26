// Package i18n fournit les traductions FR/EN de l'interface, des alertes et
// des rapports.
//
// Les chaînes destinées à l'utilisateur sont désignées par une clé (ex.
// "alert.arp_gateway_changed.title") et traduites à partir des catalogues
// embarqués locales/<langue>.json. Les variables s'écrivent {nom}.
// Les mêmes catalogues sont servis au frontend (GUI) : une seule source.
package i18n

import (
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"path"
	"sort"
	"strings"
	"sync"

	"github.com/maxb1906/tamis/internal/event"
)

//go:embed locales/*.json
var locales embed.FS

// Fallback est la langue utilisée quand une clé manque.
const Fallback = "fr"

// Bundle regroupe les catalogues de toutes les langues.
type Bundle struct {
	catalogs map[string]map[string]string
}

// Load lit tous les fichiers <langue>.json du dossier dir de fsys.
func Load(fsys fs.FS, dir string) (*Bundle, error) {
	files, err := fs.Glob(fsys, path.Join(dir, "*.json"))
	if err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("i18n : aucun fichier de traduction dans %q", dir)
	}
	b := &Bundle{catalogs: make(map[string]map[string]string, len(files))}
	for _, f := range files {
		data, err := fs.ReadFile(fsys, f)
		if err != nil {
			return nil, err
		}
		var cat map[string]string
		if err := json.Unmarshal(data, &cat); err != nil {
			return nil, fmt.Errorf("i18n : %s : %w", f, err)
		}
		b.catalogs[strings.TrimSuffix(path.Base(f), ".json")] = cat
	}
	return b, nil
}

var (
	defaultOnce   sync.Once
	defaultBundle *Bundle
	defaultErr    error
)

// Default renvoie le Bundle des traductions embarquées.
func Default() (*Bundle, error) {
	defaultOnce.Do(func() {
		defaultBundle, defaultErr = Load(locales, "locales")
	})
	return defaultBundle, defaultErr
}

// MustDefault est Default sans erreur (les catalogues embarqués sont testés).
func MustDefault() *Bundle {
	b, err := Default()
	if err != nil {
		panic(err)
	}
	return b
}

// Languages renvoie les langues disponibles, triées.
func (b *Bundle) Languages() []string {
	langs := make([]string, 0, len(b.catalogs))
	for l := range b.catalogs {
		langs = append(langs, l)
	}
	sort.Strings(langs)
	return langs
}

// Has indique si la langue est disponible.
func (b *Bundle) Has(lang string) bool {
	_, ok := b.catalogs[lang]
	return ok
}

// Keys renvoie les clés de lang, triées.
func (b *Bundle) Keys(lang string) []string {
	keys := make([]string, 0, len(b.catalogs[lang]))
	for k := range b.catalogs[lang] {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// Catalog renvoie une copie du catalogue de lang complété par la langue de
// repli (pour le frontend).
func (b *Bundle) Catalog(lang string) map[string]string {
	out := make(map[string]string, len(b.catalogs[Fallback]))
	for k, v := range b.catalogs[Fallback] {
		out[k] = v
	}
	for k, v := range b.catalogs[lang] {
		out[k] = v
	}
	return out
}

// Translator renvoie un traducteur pour lang (langue de repli si absente).
func (b *Bundle) Translator(lang string) *Translator {
	if !b.Has(lang) {
		lang = Fallback
	}
	return &Translator{bundle: b, lang: lang}
}

// Translator traduit des clés dans une langue donnée.
type Translator struct {
	bundle *Bundle
	lang   string
}

// Lang renvoie la langue effective.
func (t *Translator) Lang() string { return t.lang }

// Has indique si la clé existe (dans la langue ou la langue de repli).
func (t *Translator) Has(key string) bool {
	if _, ok := t.bundle.catalogs[t.lang][key]; ok {
		return true
	}
	_, ok := t.bundle.catalogs[Fallback][key]
	return ok
}

// T traduit key et remplace les variables {nom} par les paires données.
// Une clé absente est renvoyée telle quelle pour rester visible.
func (t *Translator) T(key string, pairs ...string) string {
	msg, ok := t.bundle.catalogs[t.lang][key]
	if !ok {
		if msg, ok = t.bundle.catalogs[Fallback][key]; !ok {
			msg = key
		}
	}
	if len(pairs) < 2 {
		return msg
	}
	repl := make([]string, 0, len(pairs))
	for i := 0; i+1 < len(pairs); i += 2 {
		repl = append(repl, "{"+pairs[i]+"}", pairs[i+1])
	}
	return strings.NewReplacer(repl...).Replace(msg)
}

// TMap traduit key avec les variables d'une map.
func (t *Translator) TMap(key string, params map[string]string) string {
	pairs := make([]string, 0, 2*len(params))
	for k, v := range params {
		pairs = append(pairs, k, v)
	}
	return t.T(key, pairs...)
}

// Localize remplit les textes traduits d'une alerte (titre, explication en
// une phrase, piste de remédiation).
func (t *Translator) Localize(a *event.Alert) {
	base := "alert." + a.Code
	a.Title = t.TMap(base+".title", a.Params)
	a.Explain = t.TMap(base+".explain", a.Params)
	a.Fix = t.TMap(base+".fix", a.Params)
	if a.Aplomb != "" {
		a.Fix += " " + t.T("alert.aplomb_ref", "id", a.Aplomb)
	}
	for i := range a.Evidence {
		a.Evidence[i].Value = t.Value(a.Evidence[i].Value)
	}
}

// Field traduit le nom d'un champ de preuve.
func (t *Translator) Field(name string) string {
	if k := "field." + name; t.Has(k) {
		return t.T(k)
	}
	return name
}

// Severity traduit une sévérité.
func (t *Translator) Severity(s event.Severity) string { return t.T("severity." + s.String()) }

// Value traduit une valeur de preuve symbolique (« @yes » → « oui ») ; les
// autres valeurs sont des données et sont renvoyées telles quelles.
func (t *Translator) Value(v string) string {
	if len(v) > 1 && v[0] == '@' {
		return t.T("value." + v[1:])
	}
	return v
}

// Localized renvoie une copie traduite de a (l'original, partagé entre
// sinks, n'est pas modifié).
func (t *Translator) Localized(a *event.Alert) event.Alert {
	c := *a
	c.Evidence = append([]event.Field(nil), a.Evidence...)
	t.Localize(&c)
	return c
}
