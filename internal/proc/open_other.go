//go:build !windows

package proc

// Options règle la corrélation processus.
type Options struct {
	UseETW bool // ETW Kernel-Network (Windows uniquement)
}

// Open renvoie le résolveur du système. Hors Windows, il ne trouve rien.
func Open(Options) (Resolver, error) { return Nop{}, nil }
