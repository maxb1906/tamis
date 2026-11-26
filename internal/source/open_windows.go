package source

import (
	"errors"
	"fmt"
	"strings"

	"golang.org/x/sys/windows"

	"github.com/maxb1906/tamis/internal/winnet"
)

func isAdmin() bool { return windows.GetCurrentProcessToken().IsElevated() }

// Backends décrit la disponibilité des backends, dans l'ordre de sélection
// automatique (Npcap → PktMon → raw socket).
func Backends() []Backend {
	admin := isAdmin()
	var out []Backend
	b := Backend{Name: "npcap", Layer2: true}
	if _, err := loadNpcap(); err != nil {
		b.Reason = err.Error()
		if !strings.HasPrefix(b.Reason, "backend.reason.") {
			b.Detail, b.Reason = b.Reason, "backend.reason.npcap_missing"
		}
	} else {
		b.Available, b.Detail = true, npcapVersion()
	}
	out = append(out, b)
	b = Backend{Name: "pktmon", Layer2: true}
	if ok, reason := pktmonAvailable(); ok && admin {
		b.Available = true
	} else if !ok {
		b.Reason = reason
	} else {
		b.Reason = "backend.reason.admin"
	}
	out = append(out, b)
	b = Backend{Name: "rawsock", Layer2: false, Available: admin}
	if !admin {
		b.Reason = "backend.reason.admin"
	}
	return append(out, b)
}

// Interfaces liste les adaptateurs réseau.
func Interfaces() ([]Interface, error) {
	ads, err := winnet.Adapters()
	if err != nil {
		return nil, err
	}
	out := make([]Interface, 0, len(ads))
	for _, a := range ads {
		it := Interface{Index: a.Index, Name: a.Name, Description: a.Description, GUID: a.GUID,
			Up: a.Up, Loopback: a.Loopback, RxBytes: a.RxBytes, TxBytes: a.TxBytes, SpeedBitsSec: a.Speed}
		if a.HasMAC {
			it.MAC = fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", a.MAC[0], a.MAC[1], a.MAC[2], a.MAC[3], a.MAC[4], a.MAC[5])
		}
		for _, ip := range a.Addrs {
			it.Addresses = append(it.Addresses, ip.String())
		}
		out = append(out, it)
	}
	return out, nil
}

// Open ouvre une source live selon opt.Backend (« auto » : Npcap s'il est
// installé, sinon PktMon, sinon raw socket).
func Open(opt Options) (Source, error) {
	ads, err := winnet.Adapters()
	if err != nil {
		return nil, err
	}
	ad, ok := winnet.Find(ads, opt.Interface)
	if !ok {
		return nil, fmt.Errorf("interface introuvable : %q (tamis interfaces)", opt.Interface)
	}
	label := ad.Name
	order := BackendOrder
	if opt.Backend != "" && opt.Backend != "auto" {
		order = []string{opt.Backend}
	}
	var errs []error
	for _, name := range order {
		var s Source
		var err error
		switch name {
		case "npcap":
			s, err = openNpcap(`\Device\NPF_`+ad.GUID, label, opt.Promisc, opt.Snaplen, opt.Filter)
		case "pktmon":
			s, err = openPktMon(label, opt.Promisc)
		case "rawsock":
			s, err = openRawSock(ad.Addrs, label, opt.Promisc)
		default:
			err = fmt.Errorf("backend inconnu : %q (npcap, pktmon, rawsock)", name)
		}
		if err == nil {
			return s, nil
		}
		errs = append(errs, fmt.Errorf("%s : %w", name, err))
	}
	return nil, errors.Join(errs...)
}
