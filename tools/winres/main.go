// Commande winres : génère les ressources Windows de l'exe (icône, manifeste,
// informations de version) dans des fichiers rsrc_windows_<arch>.syso, que
// « go build » lie automatiquement. Convention de la suite (Arpent, Aplomb,
// Jalon…) : l'exe se construit avec « go build » ou GoReleaser, sans le CLI
// Wails ; l'icône et le manifeste restent ceux de build/windows.
//
//	go run ./tools/winres -version 1.2.0
package main

import (
	"bytes"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/tc-hib/winres"
	"github.com/tc-hib/winres/version"
)

func main() {
	ver := flag.String("version", "dev", "version de l'exe (ex. 1.2.0 ou v1.2.0-3-gabc)")
	out := flag.String("out", ".", "dossier des fichiers .syso (paquet main)")
	icon := flag.String("icon", filepath.Join("build", "windows", "icon.ico"), "icône .ico")
	manifest := flag.String("manifest", filepath.Join("build", "windows", "wails.exe.manifest"), "manifeste de l'application")
	name := flag.String("name", "", "nom du produit (ex. Cadastre)")
	exe := flag.String("exe", "", "nom de l'exe sans extension (ex. cadastre)")
	desc := flag.String("desc", "", "description du fichier")
	flag.Parse()
	if *name == "" || *exe == "" {
		fmt.Fprintln(os.Stderr, "winres : -name et -exe sont obligatoires")
		os.Exit(2)
	}
	if err := run(*ver, *out, *icon, *manifest, *name, *exe, *desc); err != nil {
		fmt.Fprintln(os.Stderr, "winres :", err)
		os.Exit(1)
	}
}

func run(ver, out, iconPath, manifestPath, name, exe, desc string) error {
	rs := winres.ResourceSet{}
	f, err := os.Open(iconPath)
	if err != nil {
		return err
	}
	ico, err := winres.LoadICO(f)
	f.Close()
	if err != nil {
		return err
	}
	if err := rs.SetIcon(winres.Name("APPICON"), ico); err != nil {
		return err
	}
	num := numeric(ver)
	m := winres.AppManifest{
		Identity:            winres.AssemblyIdentity{Name: name},
		Description:         name,
		Compatibility:       winres.Win10AndAbove,
		ExecutionLevel:      winres.AsInvoker,
		DPIAwareness:        winres.DPIPerMonitorV2,
		UseCommonControlsV6: true,
		LongPathAware:       true,
	}
	if raw, err := os.ReadFile(manifestPath); err == nil {
		// Les manifestes Wails sont des modèles : on remplace les variables.
		r := strings.NewReplacer("{{.Name}}", exe, "{{.Info.ProductVersion}}.0", num, "{{.Info.ProductVersion}}", num)
		if parsed, err := winres.AppManifestFromXML([]byte(r.Replace(string(raw)))); err == nil {
			m = parsed
		} else {
			return fmt.Errorf("%s : %w", manifestPath, err)
		}
	}
	rs.SetManifest(m)
	vi := version.Info{}
	vi.SetFileVersion(num)
	vi.SetProductVersion(num)
	if desc == "" {
		desc = name
	}
	for k, v := range map[string]string{
		version.ProductName:      name,
		version.FileDescription:  desc,
		version.CompanyName:      "maxb1906",
		version.LegalCopyright:   "GPL-3.0-or-later",
		version.OriginalFilename: exe + ".exe",
		version.InternalName:     exe,
		version.ProductVersion:   ver,
		version.FileVersion:      ver,
	} {
		if err := vi.Set(0, k, v); err != nil {
			return err
		}
	}
	rs.SetVersionInfo(vi)
	for arch, a := range map[string]winres.Arch{"amd64": winres.ArchAMD64, "arm64": winres.ArchARM64} {
		var buf bytes.Buffer
		if err := rs.WriteObject(&buf, a); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(out, "rsrc_windows_"+arch+".syso"), buf.Bytes(), 0o644); err != nil {
			return err
		}
	}
	return nil
}

var reVersion = regexp.MustCompile(`^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?`)

// numeric extrait « 1.2.0.0 » d'une version de type v1.2.0-3-gabc (0.0.0.0 si absente).
func numeric(v string) string {
	m := reVersion.FindStringSubmatch(v)
	parts := [3]int{}
	for i := 0; m != nil && i < 3; i++ {
		parts[i], _ = strconv.Atoi(m[i+1])
	}
	return fmt.Sprintf("%d.%d.%d.0", parts[0], parts[1], parts[2])
}
