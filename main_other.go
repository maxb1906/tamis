//go:build !windows

// Tamis — sniffer léger et analyseur de protocoles locaux.
// Hors Windows, seul le mode ligne de commande est disponible.
package main

import (
	"os"

	"github.com/maxb1906/socle/v2/suite"
	"github.com/maxb1906/tamis/internal/cli"
)

func main() {
	// Mode suite (console Géomètre) : jamais d'interface ni de rattachement
	// à une console ; les événements vont dans les poignées héritées.
	if suite.IsSuiteCommand(os.Args[1:]) {
		os.Exit(suite.Main(os.Args[2:], cli.SuiteTool{}, os.Stdout, os.Stderr))
	}
	os.Exit(cli.Main(os.Args[1:], os.Stdout, os.Stderr))
}
