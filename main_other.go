//go:build !windows

// Tamis — sniffer léger et analyseur de protocoles locaux.
// Hors Windows, seul le mode ligne de commande est disponible.
package main

import (
	"os"

	"github.com/maxb1906/tamis/internal/cli"
)

func main() {
	os.Exit(cli.Main(os.Args[1:], os.Stdout, os.Stderr))
}
