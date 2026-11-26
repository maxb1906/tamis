package source

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Backend Npcap : wpcap.dll chargé dynamiquement (sans cgo). L'installeur
// Npcap ne peut pas être redistribué sans licence OEM : s'il est absent,
// Tamis le signale et renvoie vers https://npcap.com.

type npcapAPI struct {
	findalldevs, freealldevs, create, setSnaplen, setPromisc, setTimeout,
	setImmediate, setBufferSize, activate, nextEx, datalink, compile,
	setfilter, freecode, stats, close, geterr, libVersion *windows.Proc
}

var (
	npcapOnce sync.Once
	npcap     *npcapAPI
	npcapErr  error
)

func loadNpcap() (*npcapAPI, error) {
	npcapOnce.Do(func() {
		sys, err := windows.GetSystemDirectory()
		if err != nil {
			npcapErr = err
			return
		}
		dir := filepath.Join(sys, "Npcap")
		if _, err := os.Stat(filepath.Join(dir, "wpcap.dll")); err != nil {
			npcapErr = errors.New("backend.reason.npcap_missing")
			return
		}
		// Packet.dll est résolu depuis le dossier Npcap
		_ = windows.SetDllDirectory(dir)
		dll, err := windows.LoadDLL(filepath.Join(dir, "wpcap.dll"))
		_ = windows.SetDllDirectory("")
		if err != nil {
			npcapErr = err
			return
		}
		a := &npcapAPI{}
		for name, p := range map[string]**windows.Proc{
			"pcap_findalldevs": &a.findalldevs, "pcap_freealldevs": &a.freealldevs, "pcap_create": &a.create,
			"pcap_set_snaplen": &a.setSnaplen, "pcap_set_promisc": &a.setPromisc, "pcap_set_timeout": &a.setTimeout,
			"pcap_set_immediate_mode": &a.setImmediate, "pcap_set_buffer_size": &a.setBufferSize,
			"pcap_activate": &a.activate, "pcap_next_ex": &a.nextEx, "pcap_datalink": &a.datalink,
			"pcap_compile": &a.compile, "pcap_setfilter": &a.setfilter, "pcap_freecode": &a.freecode,
			"pcap_stats": &a.stats, "pcap_close": &a.close, "pcap_geterr": &a.geterr, "pcap_lib_version": &a.libVersion,
		} {
			if *p, err = dll.FindProc(name); err != nil {
				npcapErr = err
				return
			}
		}
		npcap = a
	})
	return npcap, npcapErr
}

// pcapIf suit pcap_if_t.
type pcapIf struct {
	Next        *pcapIf
	Name        *byte
	Description *byte
	Addresses   unsafe.Pointer
	Flags       uint32
}

// pcapPktHdr suit struct pcap_pkthdr sous Windows (timeval en long 32 bits).
type pcapPktHdr struct {
	Sec    int32
	Usec   int32
	Caplen uint32
	Len    uint32
}

type bpfProgram struct {
	Len   uint32
	Insns unsafe.Pointer
}

type pcapStat struct{ Recv, Drop, IfDrop uint32 }

func npcapVersion() string {
	a, err := loadNpcap()
	if err != nil {
		return ""
	}
	r, _, _ := a.libVersion.Call()
	return windows.BytePtrToString(ptrToByte(r))
}

// npcapDevices renvoie les noms de périphériques Npcap (\Device\NPF_{GUID}).
func npcapDevices() ([]string, error) {
	a, err := loadNpcap()
	if err != nil {
		return nil, err
	}
	var devs *pcapIf
	errbuf := make([]byte, 256)
	r, _, _ := a.findalldevs.Call(uintptr(unsafe.Pointer(&devs)), uintptr(unsafe.Pointer(&errbuf[0])))
	if int32(r) != 0 {
		return nil, fmt.Errorf("pcap_findalldevs : %s", cstr(errbuf))
	}
	defer a.freealldevs.Call(uintptr(unsafe.Pointer(devs)))
	var out []string
	for d := devs; d != nil; d = d.Next {
		out = append(out, windows.BytePtrToString(d.Name))
	}
	return out, nil
}

func cstr(b []byte) string {
	if i := strings.IndexByte(string(b), 0); i >= 0 {
		return string(b[:i])
	}
	return string(b)
}

// NpcapSource capture via Npcap.
type NpcapSource struct {
	api    *npcapAPI
	mu     sync.Mutex // sérialise pcap_next_ex et pcap_close
	h      uintptr
	link   LinkType
	info   Info
	closed atomic.Bool
	recv   atomic.Uint64
}

func openNpcap(device, label string, promisc bool, snaplen int, filter string) (*NpcapSource, error) {
	a, err := loadNpcap()
	if err != nil {
		return nil, err
	}
	errbuf := make([]byte, 256)
	dev, _ := windows.BytePtrFromString(device)
	h, _, _ := a.create.Call(uintptr(unsafe.Pointer(dev)), uintptr(unsafe.Pointer(&errbuf[0])))
	if h == 0 {
		return nil, fmt.Errorf("pcap_create : %s", cstr(errbuf))
	}
	if snaplen <= 0 || snaplen > MaxSnap {
		snaplen = MaxSnap
	}
	pr := uintptr(0)
	if promisc {
		pr = 1
	}
	a.setSnaplen.Call(h, uintptr(snaplen))
	a.setPromisc.Call(h, pr)
	a.setTimeout.Call(h, 250)
	a.setImmediate.Call(h, 1)
	a.setBufferSize.Call(h, 16<<20)
	if r, _, _ := a.activate.Call(h); int32(r) < 0 {
		msg := geterr(a, h)
		a.close.Call(h)
		return nil, fmt.Errorf("pcap_activate (%d) : %s", int32(r), msg)
	}
	s := &NpcapSource{api: a, h: h, info: Info{Backend: "npcap", Interface: label, Layer2: true, Promisc: promisc, Live: true}}
	dl, _, _ := a.datalink.Call(h)
	s.link = LinkType(dl)
	if filter != "" {
		var prog bpfProgram
		f, _ := windows.BytePtrFromString(filter)
		if r, _, _ := a.compile.Call(h, uintptr(unsafe.Pointer(&prog)), uintptr(unsafe.Pointer(f)), 1, 0xffffffff); int32(r) != 0 {
			msg := geterr(a, h)
			a.close.Call(h)
			return nil, fmt.Errorf("filtre BPF invalide : %s", msg)
		}
		r, _, _ := a.setfilter.Call(h, uintptr(unsafe.Pointer(&prog)))
		a.freecode.Call(uintptr(unsafe.Pointer(&prog)))
		if int32(r) != 0 {
			msg := geterr(a, h)
			a.close.Call(h)
			return nil, fmt.Errorf("pcap_setfilter : %s", msg)
		}
	}
	return s, nil
}

func geterr(a *npcapAPI, h uintptr) string {
	r, _, _ := a.geterr.Call(h)
	return windows.BytePtrToString(ptrToByte(r))
}

// Info implémente Source.
func (s *NpcapSource) Info() Info { return s.info }

// ReadPacket implémente Source.
func (s *NpcapSource) ReadPacket(p *Packet) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed.Load() {
		return ErrClosed
	}
	var hdr *pcapPktHdr
	var data *byte
	r, _, _ := s.api.nextEx.Call(s.h, uintptr(unsafe.Pointer(&hdr)), uintptr(unsafe.Pointer(&data)))
	switch int32(r) {
	case 1:
		n := int(hdr.Caplen)
		if n > MaxSnap {
			n = MaxSnap
		}
		p.Fill(time.Unix(int64(hdr.Sec), int64(hdr.Usec)*1000), s.link, int(hdr.Len), unsafe.Slice(data, n))
		s.recv.Add(1)
		return nil
	case 0:
		return ErrTimeout
	case -2:
		return ErrClosed
	default:
		return fmt.Errorf("pcap_next_ex : %s", geterr(s.api, s.h))
	}
}

// Stats implémente Source.
func (s *NpcapSource) Stats() Stats {
	st := Stats{Received: s.recv.Load()}
	if s.mu.TryLock() {
		defer s.mu.Unlock()
		if !s.closed.Load() {
			var ps pcapStat
			if r, _, _ := s.api.stats.Call(s.h, uintptr(unsafe.Pointer(&ps))); int32(r) == 0 {
				st.Dropped = uint64(ps.Drop) + uint64(ps.IfDrop)
			}
		}
	}
	return st
}

// Close implémente Source (attend au plus un délai de lecture, 250 ms).
func (s *NpcapSource) Close() error {
	if s.closed.Swap(true) {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.api.close.Call(s.h)
	return nil
}

// ptrToByte convertit un char* renvoyé par une fonction C (mémoire hors du
// tas Go) sans passer par unsafe.Pointer(uintptr), que go vet refuse.
func ptrToByte(r uintptr) *byte { return *(**byte)(unsafe.Pointer(&r)) }
