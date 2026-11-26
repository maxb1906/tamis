//go:build !windows

package source

import (
	"net"
	"strings"
)

// Open ouvre une source live. Hors Windows, aucun backend n'est disponible :
// le pipeline se teste en rejouant des fichiers (tamis read).
func Open(Options) (Source, error) { return nil, ErrUnsupported }

// Backends décrit la disponibilité des backends live.
func Backends() []Backend {
	out := make([]Backend, 0, len(BackendOrder))
	for _, n := range BackendOrder {
		out = append(out, Backend{Name: n, Layer2: n != "rawsock", Reason: "backend.reason.not_windows"})
	}
	return out
}

// Interfaces liste les interfaces réseau.
func Interfaces() ([]Interface, error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var out []Interface
	for _, ifc := range ifs {
		it := Interface{Index: ifc.Index, Name: ifc.Name, Description: ifc.Name, MAC: ifc.HardwareAddr.String(),
			Up: ifc.Flags&net.FlagUp != 0, Loopback: ifc.Flags&net.FlagLoopback != 0}
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			it.Addresses = append(it.Addresses, strings.SplitN(a.String(), "/", 2)[0])
		}
		out = append(out, it)
	}
	return out, nil
}
