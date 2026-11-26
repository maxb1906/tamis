package source

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/windows"

	"github.com/maxb1906/tamis/internal/etw"
)

// Backend PktMon via ETW : capture de couche 2 sans pilote tiers
// (Windows 10 2004+ / Server 2022). pktmon.exe démarre le pilote de capture
// sur les cartes réseau ; Tamis ouvre sa propre session ETW temps réel sur le
// fournisseur Microsoft-Windows-PktMon et y lit les trames brutes.
//
// Une seule session PktMon peut tourner à la fois sur la machine : une
// session déjà ouverte (« PktMon ») est détectée et signalée.

const (
	pktmonSessionName = "PktMon" // session créée par pktmon.exe
	tamisPktmonETW    = "Tamis-PktMon"
)

func pktmonExe() string {
	sys, err := windows.GetSystemDirectory()
	if err != nil {
		return ""
	}
	p := filepath.Join(sys, "PktMon.exe")
	if _, err := os.Stat(p); err != nil {
		return ""
	}
	return p
}

// pktmonAvailable vérifie la présence de pktmon et la version de Windows.
func pktmonAvailable() (bool, string) {
	v := windows.RtlGetVersion()
	if v.MajorVersion < 10 || v.MajorVersion == 10 && v.BuildNumber < 19041 {
		return false, "backend.reason.pktmon_missing"
	}
	if pktmonExe() == "" {
		return false, "backend.reason.pktmon_missing"
	}
	if etw.Exists(pktmonSessionName) {
		return false, "backend.reason.pktmon_busy"
	}
	return true, ""
}

func runPktmon(args ...string) error {
	cmd := exec.Command(pktmonExe(), args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000} // CREATE_NO_WINDOW
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("pktmon %v : %w : %s", args, err, out)
	}
	return nil
}

type pmPkt struct {
	t    time.Time
	link LinkType
	data []byte
	orig int
}

// PktMonSource capture via PktMon.
type PktMonSource struct {
	sess   *etw.Session
	ch     chan *pmPkt
	pool   sync.Pool
	dd     *dedup
	ddMu   sync.Mutex
	info   Info
	closed atomic.Bool
	recv   atomic.Uint64
	drop   atomic.Uint64
}

func openPktMon(label string, promisc bool) (*PktMonSource, error) {
	if ok, reason := pktmonAvailable(); !ok {
		return nil, errors.New(reason)
	}
	s := &PktMonSource{ch: make(chan *pmPkt, 4096), dd: newDedup(),
		info: Info{Backend: "pktmon", Interface: label, Layer2: true, Promisc: promisc, Live: true}}
	s.pool.New = func() any { return new(pmPkt) }
	guid := etw.ParseGUID(PktMonProviderGUID)
	sess, err := etw.Start(tamisPktmonETW, []etw.Provider{{GUID: guid, Level: etw.LevelVerbose, MatchAny: ^uint64(0)}}, s.onEvent)
	if err != nil {
		return nil, err
	}
	s.sess = sess
	// pilote de capture : cartes réseau seulement, paquets entiers, journal
	// mémoire minimal (Tamis lit les événements dans sa propre session)
	_ = runPktmon("filter", "remove")
	if err := runPktmon("start", "--capture", "--comp", "nics", "--pkt-size", "0", "--log-mode", "memory", "--file-size", "4"); err != nil {
		sess.Close()
		return nil, err
	}
	return s, nil
}

func (s *PktMonSource) onEvent(r *etw.EventRecord) {
	if r.EventHeader.EventDescriptor.ID != PktMonEventFrame {
		return
	}
	f, ok := ParsePktMonFrame(r.Data())
	if !ok || f.DropReason != 0 {
		return
	}
	s.ddMu.Lock()
	dup := s.dd.seen(f.GroupID)
	s.ddMu.Unlock()
	if dup {
		return
	}
	p := s.pool.Get().(*pmPkt)
	p.data = append(p.data[:0], f.Payload...)
	p.link = f.Link()
	p.orig = int(f.OriginalSize)
	// FILETIME (100 ns depuis 1601) → Unix
	p.t = time.Unix(0, (r.EventHeader.TimeStamp-116444736000000000)*100)
	select {
	case s.ch <- p:
	default:
		s.drop.Add(1)
		s.pool.Put(p)
	}
}

// Info implémente Source.
func (s *PktMonSource) Info() Info { return s.info }

// ReadPacket implémente Source.
func (s *PktMonSource) ReadPacket(p *Packet) error {
	if s.closed.Load() {
		return ErrClosed
	}
	var pp *pmPkt
	select {
	case pp = <-s.ch:
	default:
		t := time.NewTimer(250 * time.Millisecond)
		select {
		case pp = <-s.ch:
			t.Stop()
		case <-t.C:
			if err := s.sess.Err(); err != nil {
				return err
			}
			return ErrTimeout
		}
	}
	p.Fill(pp.t, pp.link, pp.orig, pp.data)
	s.pool.Put(pp)
	s.recv.Add(1)
	return nil
}

// Stats implémente Source.
func (s *PktMonSource) Stats() Stats {
	return Stats{Received: s.recv.Load(), Dropped: s.drop.Load() + s.sess.Lost()}
}

// Close arrête le pilote PktMon et la session ETW.
func (s *PktMonSource) Close() error {
	if s.closed.Swap(true) {
		return nil
	}
	err := runPktmon("stop")
	if e := s.sess.Close(); err == nil {
		err = e
	}
	return err
}
