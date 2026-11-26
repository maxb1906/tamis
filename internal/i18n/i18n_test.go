package i18n

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/maxb1906/tamis/internal/event"
)

// Les deux langues ont exactement les mêmes clés, sans texte vide.
func TestCatalogsComplete(t *testing.T) {
	b := MustDefault()
	for _, l := range []string{"fr", "en"} {
		if !b.Has(l) {
			t.Fatalf("langue %s absente", l)
		}
	}
	fr, en := b.catalogs["fr"], b.catalogs["en"]
	for k, v := range fr {
		if strings.TrimSpace(v) == "" {
			t.Errorf("fr : %s vide", k)
		}
		if strings.TrimSpace(en[k]) == "" {
			t.Errorf("en : %s manquant", k)
		}
	}
	for k := range en {
		if _, ok := fr[k]; !ok {
			t.Errorf("fr : %s manquant", k)
		}
	}
}

// Chaque code d'alerte, champ de preuve et clé citée dans le code existe.
func TestUsedKeysExist(t *testing.T) {
	b := MustDefault()
	tr := b.Translator("fr")
	root := filepath.Join("..", "..")
	reCode := regexp.MustCompile(`(?:newAlert\([^,]+, [^,]+, [^,]+, |code(?:, sev)? :?= )"([a-z0-9_]+)"`)
	reField := regexp.MustCompile(`\bev\((?:a|al), "([a-z0-9_]+)"`)
	reValue := regexp.MustCompile(`"@([a-z0-9_]+)"`)
	reKey := regexp.MustCompile(`(?:\bT\(|\bt\s|\bt\(|\$t\()["']([a-z0-9_]+\.[a-z0-9_.]+)["']`)
	used := map[string]string{}
	_ = filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return nil
		}
		if info.IsDir() && (info.Name() == ".git" || info.Name() == "node_modules" || info.Name() == "dist" || info.Name() == "wailsjs") {
			return filepath.SkipDir
		}
		ext := filepath.Ext(p)
		if ext != ".go" && ext != ".tmpl" && ext != ".svelte" && ext != ".js" || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		data, _ := os.ReadFile(p)
		s := string(data)
		for _, m := range reCode.FindAllStringSubmatch(s, -1) {
			for _, suf := range []string{".title", ".explain", ".fix"} {
				used["alert."+m[1]+suf] = p
			}
		}
		for _, m := range reField.FindAllStringSubmatch(s, -1) {
			used["field."+m[1]] = p
		}
		for _, m := range reValue.FindAllStringSubmatch(s, -1) {
			used["value."+m[1]] = p
		}
		for _, m := range reKey.FindAllStringSubmatch(s, -1) {
			if !strings.HasSuffix(m[1], ".") {
				used[m[1]] = p
			}
		}
		return nil
	})
	for _, s := range []event.Severity{event.Info, event.Low, event.Medium, event.High, event.Critical} {
		used["severity."+s.String()] = "dyn"
	}
	if len(used) < 100 {
		t.Fatalf("seulement %d clés trouvées : expression régulière cassée ?", len(used))
	}
	for k, where := range used {
		if !tr.Has(k) {
			t.Errorf("clé %q utilisée (%s) mais absente", k, where)
		}
	}
}

func TestLocalize(t *testing.T) {
	tr := MustDefault().Translator("en")
	a := &event.Alert{Code: "arp_gateway_changed", Params: map[string]string{"ip": "192.168.1.1", "old": "a", "new": "b"},
		Evidence: []event.Field{{Name: "reference", Value: "@arp_ref_system"}}, Aplomb: "SYS-004"}
	c := tr.Localized(a)
	if !strings.Contains(c.Title, "192.168.1.1") || c.Evidence[0].Value != "system ARP table" || !strings.Contains(c.Fix, "SYS-004") {
		t.Fatalf("%+v", c)
	}
	if a.Evidence[0].Value != "@arp_ref_system" {
		t.Fatal("l'original ne doit pas être modifié")
	}
}
