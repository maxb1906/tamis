// Tamis — sniffer léger et analyseur de protocoles locaux.
//
// Sans argument, le binaire ouvre la GUI Wails ; avec des arguments, il
// fonctionne en ligne de commande (même binaire, cf. cadrage §7).
package main

import (
	"context"
	"embed"
	"os"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	"github.com/wailsapp/wails/v2/pkg/options/windows"
	"github.com/wailsapp/wails/v2/pkg/runtime"
	xwin "golang.org/x/sys/windows"

	"github.com/maxb1906/socle/v2/suite"
	"github.com/maxb1906/tamis/internal/cli"
	"github.com/maxb1906/tamis/internal/gui"
)

//go:embed all:frontend/dist
var assets embed.FS

func main() {
	// Mode suite (console Géomètre) : jamais d'interface ni de rattachement
	// à une console ; les événements vont dans les poignées héritées.
	if suite.IsSuiteCommand(os.Args[1:]) {
		os.Exit(suite.Main(os.Args[2:], cli.SuiteTool{}, os.Stdout, os.Stderr))
	}
	if cli.IsCommand(os.Args[1:]) {
		attachConsole()
		os.Exit(cli.Main(os.Args[1:], os.Stdout, os.Stderr))
	}
	app := gui.New(cli.Version)
	h := &wailsHost{}
	app.SetHost(h)
	err := wails.Run(&options.App{
		Title:            "Tamis",
		Width:            1280,
		Height:           820,
		MinWidth:         900,
		MinHeight:        600,
		AssetServer:      &assetserver.Options{Assets: assets},
		BackgroundColour: &options.RGBA{R: 22, G: 24, B: 27, A: 1},
		OnStartup:        func(ctx context.Context) { h.ctx = ctx },
		OnShutdown:       func(context.Context) { app.Shutdown() },
		Bind:             []interface{}{app},
		Windows:          &windows.Options{Theme: windows.SystemDefault},
	})
	if err != nil {
		attachConsole()
		println("Tamis :", err.Error())
		os.Exit(3) // erreur d'exécution (contrat v2)
	}
}

type wailsHost struct{ ctx context.Context }

func (h *wailsHost) Emit(name string, data any) {
	if h.ctx != nil {
		runtime.EventsEmit(h.ctx, name, data)
	}
}

func (h *wailsHost) OpenFileDialog(title string) (string, error) {
	return runtime.OpenFileDialog(h.ctx, runtime.OpenDialogOptions{Title: title,
		Filters: []runtime.FileFilter{{DisplayName: "pcap / pcapng", Pattern: "*.pcap;*.pcapng;*.cap"}}})
}

func (h *wailsHost) SaveFileDialog(title, name, pattern string) (string, error) {
	return runtime.SaveFileDialog(h.ctx, runtime.SaveDialogOptions{Title: title, DefaultFilename: name,
		Filters: []runtime.FileFilter{{DisplayName: pattern, Pattern: pattern}}})
}

// attachConsole rattache le processus (compilé en sous-système GUI) à la
// console qui l'a lancé, pour que la CLI puisse écrire.
func attachConsole() {
	const attachParentProcess = ^uint32(0)
	proc := xwin.NewLazySystemDLL("kernel32.dll").NewProc("AttachConsole")
	if r, _, _ := proc.Call(uintptr(attachParentProcess)); r == 0 {
		return
	}
	for _, s := range []struct {
		name string
		f    **os.File
		std  uint32
	}{{"CONOUT$", &os.Stdout, xwin.STD_OUTPUT_HANDLE}, {"CONOUT$", &os.Stderr, xwin.STD_ERROR_HANDLE}} {
		// ne pas écraser une redirection (tamis … > fichier)
		if h, err := xwin.GetStdHandle(s.std); err == nil && h != 0 && h != xwin.InvalidHandle {
			if t, _ := xwin.GetFileType(h); t == xwin.FILE_TYPE_DISK || t == xwin.FILE_TYPE_PIPE {
				*s.f = os.NewFile(uintptr(h), s.name)
				continue
			}
		}
		if f, err := os.OpenFile(s.name, os.O_WRONLY, 0); err == nil {
			*s.f = f
		}
	}
}
