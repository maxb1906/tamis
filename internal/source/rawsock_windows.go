package source

import (
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Backend raw socket (SIO_RCVALL) : aucun pilote, droits administrateur.
// Il ne voit que la couche IP : pas d'ARP ni de NDP (le détecteur ARP est
// désactivé et l'interface le dit).

const (
	sioRcvAll     = 0x98000001
	rcvAllOn      = 1 // toutes les trames IP reçues par la carte (promiscuous)
	rcvAllIPLevel = 3 // seulement le trafic IP destiné au poste
)

type rawPkt struct {
	t    time.Time
	link LinkType
	data []byte
}

// RawSource capture via des sockets brutes IPv4 (et IPv6 si possible).
type RawSource struct {
	socks  []windows.Handle
	ch     chan *rawPkt
	pool   sync.Pool
	info   Info
	closed atomic.Bool
	wg     sync.WaitGroup
	recv   atomic.Uint64
	drop   atomic.Uint64
}

var wsaOnce sync.Once

func openRawSock(addrs []netip.Addr, label string, promisc bool) (*RawSource, error) {
	var wsaErr error
	wsaOnce.Do(func() {
		var d windows.WSAData
		wsaErr = windows.WSAStartup(uint32(0x202), &d)
	})
	if wsaErr != nil {
		return nil, wsaErr
	}
	s := &RawSource{ch: make(chan *rawPkt, 4096), info: Info{Backend: "rawsock", Interface: label, Promisc: promisc, Live: true}}
	s.pool.New = func() any { return &rawPkt{data: make([]byte, 0, 2048)} }
	mode := uint32(rcvAllIPLevel)
	if promisc {
		mode = rcvAllOn
	}
	var v4, v6 bool
	var firstErr error
	for _, a := range addrs {
		if a.Is4() && v4 || a.Is6() && (v6 || a.IsLinkLocalUnicast() && hasGlobal6(addrs)) {
			continue
		}
		h, err := rawSocket(a, mode)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		link := LinkIPv4
		if a.Is6() {
			link, v6 = LinkIPv6, true
		} else {
			v4 = true
		}
		s.socks = append(s.socks, h)
		s.wg.Add(1)
		go s.loop(h, link)
	}
	if len(s.socks) == 0 {
		if firstErr == nil {
			firstErr = errors.New("aucune adresse IP sur cette interface")
		}
		return nil, firstErr
	}
	return s, nil
}

func hasGlobal6(addrs []netip.Addr) bool {
	for _, a := range addrs {
		if a.Is6() && !a.IsLinkLocalUnicast() {
			return true
		}
	}
	return false
}

func rawSocket(a netip.Addr, mode uint32) (windows.Handle, error) {
	fam := windows.AF_INET
	if a.Is6() {
		fam = windows.AF_INET6
	}
	h, err := windows.Socket(fam, windows.SOCK_RAW, windows.IPPROTO_IP)
	if err != nil {
		return 0, fmt.Errorf("socket brute : %w", err)
	}
	var sa windows.Sockaddr
	if a.Is4() {
		sa = &windows.SockaddrInet4{Addr: a.As4()}
	} else {
		sa = &windows.SockaddrInet6{Addr: a.As16()}
	}
	if err := windows.Bind(h, sa); err != nil {
		windows.Closesocket(h)
		return 0, fmt.Errorf("bind %s : %w", a, err)
	}
	tv := int32(250)
	_ = windows.Setsockopt(h, windows.SOL_SOCKET, windows.SO_RCVTIMEO, (*byte)(unsafe.Pointer(&tv)), 4)
	buf := int32(8 << 20)
	_ = windows.Setsockopt(h, windows.SOL_SOCKET, windows.SO_RCVBUF, (*byte)(unsafe.Pointer(&buf)), 4)
	var ret uint32
	if err := windows.WSAIoctl(h, sioRcvAll, (*byte)(unsafe.Pointer(&mode)), 4, nil, 0, &ret, nil, 0); err != nil {
		windows.Closesocket(h)
		return 0, fmt.Errorf("SIO_RCVALL : %w", err)
	}
	return h, nil
}

func (s *RawSource) loop(h windows.Handle, link LinkType) {
	defer s.wg.Done()
	buf := make([]byte, MaxSnap)
	for !s.closed.Load() {
		var n uint32
		var flags uint32
		wb := windows.WSABuf{Len: uint32(len(buf)), Buf: &buf[0]}
		err := windows.WSARecv(h, &wb, 1, &n, &flags, nil, nil)
		if err != nil || n == 0 {
			if s.closed.Load() {
				return
			}
			continue
		}
		p := s.pool.Get().(*rawPkt)
		p.t, p.link, p.data = time.Now(), link, append(p.data[:0], buf[:n]...)
		select {
		case s.ch <- p:
		default:
			s.drop.Add(1)
			s.pool.Put(p)
		}
	}
}

// Info implémente Source.
func (s *RawSource) Info() Info { return s.info }

// ReadPacket implémente Source.
func (s *RawSource) ReadPacket(p *Packet) error {
	if s.closed.Load() {
		return ErrClosed
	}
	var rp *rawPkt
	select {
	case rp = <-s.ch:
	default:
		t := time.NewTimer(250 * time.Millisecond)
		select {
		case rp = <-s.ch:
			t.Stop()
		case <-t.C:
			return ErrTimeout
		}
	}
	p.Fill(rp.t, rp.link, len(rp.data), rp.data)
	s.pool.Put(rp)
	s.recv.Add(1)
	return nil
}

// Stats implémente Source.
func (s *RawSource) Stats() Stats { return Stats{Received: s.recv.Load(), Dropped: s.drop.Load()} }

// Close implémente Source.
func (s *RawSource) Close() error {
	if s.closed.Swap(true) {
		return nil
	}
	for _, h := range s.socks {
		windows.Closesocket(h)
	}
	s.wg.Wait()
	return nil
}
