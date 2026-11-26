package proc

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/maxb1906/tamis/internal/etw"
	"github.com/maxb1906/tamis/internal/netinfo"
)

// Options règle la corrélation processus.
type Options struct {
	UseETW bool // ETW Kernel-Network + DNS-Client en complément des tables
}

var (
	iphlpapi                = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetExtendedTcpTable = iphlpapi.NewProc("GetExtendedTcpTable")
	procGetExtendedUdpTable = iphlpapi.NewProc("GetExtendedUdpTable")
	procCryptMsgClose       = windows.NewLazySystemDLL("crypt32.dll").NewProc("CryptMsgClose")
)

const (
	tcpTableOwnerPIDAll = 5
	udpTableOwnerPID    = 1
	pollInterval        = 250 * time.Millisecond
	retention           = 2 * time.Minute
)

// WinResolver interroge iphlpapi à intervalle court et, en option, écoute
// ETW Kernel-Network (connexions trop brèves) et DNS-Client (quel processus
// a demandé quel nom).
type WinResolver struct {
	cache   *Cache
	stop    chan struct{}
	wg      sync.WaitGroup
	kn      *etw.Session
	isLocal func(netip.Addr) bool

	mu       sync.Mutex
	infos    map[uint32]infoEntry
	services map[uint32][]string
	svcAt    time.Time
	names    map[string]uint32 // nom DNS → dernier PID demandeur (DNS-Client)
}

type infoEntry struct {
	info Info
	at   time.Time
}

// Open démarre la corrélation.
func Open(o Options) (Resolver, error) {
	r := &WinResolver{cache: NewCache(retention), stop: make(chan struct{}), infos: map[uint32]infoEntry{},
		names: map[string]uint32{}}
	if snap, err := netinfo.Gather(); err == nil {
		r.isLocal = snap.IsLocalAddr
	}
	r.poll()
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		t := time.NewTicker(pollInterval)
		defer t.Stop()
		n := 0
		for {
			select {
			case <-r.stop:
				return
			case <-t.C:
				r.poll()
				if n++; n%40 == 0 {
					r.cache.Prune()
				}
			}
		}
	}()
	if o.UseETW {
		kn := etw.ParseGUID(KernelNetworkGUID)
		dns := etw.ParseGUID(DNSClientGUID)
		s, err := etw.Start("Tamis-KernelNet", []etw.Provider{
			{GUID: kn, Level: etw.LevelInfo, MatchAny: KernelNetworkIPv4 | KernelNetworkIPv6},
			{GUID: dns, Level: etw.LevelInfo, MatchAny: ^uint64(0)},
		}, r.onEvent)
		if err == nil {
			r.kn = s
		}
		// sans ETW, l'interrogation périodique suffit pour l'essentiel
	}
	return r, nil
}

func (r *WinResolver) onEvent(e *etw.EventRecord) {
	h := &e.EventHeader
	switch h.ProviderID.String() {
	case "{7DD42A49-5329-4832-8DFD-43D979153A88}":
		if ev, ok := ParseKernelNet(h.EventDescriptor.ID, e.Data()); ok && ev.PID != 0 {
			r.cache.Feed(ev, r.isLocal)
		}
	case "{1C95126E-7EEA-49A9-A3FE-A378B03DDB4D}":
		if h.EventDescriptor.ID == DNSClientQueryEvent {
			if name := strings.ToLower(UTF16String(e.Data())); name != "" {
				r.mu.Lock()
				if len(r.names) > 8192 {
					r.names = map[string]uint32{}
				}
				r.names[strings.TrimSuffix(name, ".")] = h.ProcessID
				r.mu.Unlock()
			}
		}
	}
}

// NameOwner renvoie le PID qui a demandé un nom DNS (ETW DNS-Client).
func (r *WinResolver) NameOwner(name string) uint32 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.names[strings.ToLower(strings.TrimSuffix(name, "."))]
}

func extendedTable(proc *windows.LazyProc, family, class uint32) []byte {
	size := uint32(64 << 10)
	for i := 0; i < 5; i++ {
		buf := make([]byte, size)
		ret, _, _ := proc.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, uintptr(family), uintptr(class), 0)
		switch ret {
		case 0:
			return buf[:size]
		case uintptr(windows.ERROR_INSUFFICIENT_BUFFER):
			size += 16 << 10
		default:
			return nil
		}
	}
	return nil
}

func port(v uint32) uint16 { return uint16(v>>8&0xff) | uint16(v&0xff)<<8 }

// poll lit les tables TCP/UDP IPv4 et IPv6 avec leur PID propriétaire.
func (r *WinResolver) poll() {
	le := binary.LittleEndian
	// MIB_TCPROW_OWNER_PID : state, local, lport, remote, rport, pid (6 × u32)
	if b := extendedTable(procGetExtendedTcpTable, windows.AF_INET, tcpTableOwnerPIDAll); len(b) >= 4 {
		n := int(le.Uint32(b))
		for i := 0; i < n && 4+(i+1)*24 <= len(b); i++ {
			row := b[4+i*24:]
			l := netip.AddrPortFrom(netip.AddrFrom4([4]byte(row[4:8])), port(le.Uint32(row[8:])))
			rm := netip.AddrPortFrom(netip.AddrFrom4([4]byte(row[12:16])), port(le.Uint32(row[16:])))
			r.cache.Add(6, l, rm, le.Uint32(row[20:]))
		}
	}
	// MIB_TCP6ROW_OWNER_PID : laddr[16], lscope, lport, raddr[16], rscope, rport, state, pid (56 o)
	if b := extendedTable(procGetExtendedTcpTable, windows.AF_INET6, tcpTableOwnerPIDAll); len(b) >= 4 {
		n := int(le.Uint32(b))
		for i := 0; i < n && 4+(i+1)*56 <= len(b); i++ {
			row := b[4+i*56:]
			l := netip.AddrPortFrom(netip.AddrFrom16([16]byte(row[0:16])), port(le.Uint32(row[20:])))
			rm := netip.AddrPortFrom(netip.AddrFrom16([16]byte(row[24:40])), port(le.Uint32(row[44:])))
			r.cache.Add(6, l, rm, le.Uint32(row[52:]))
		}
	}
	// MIB_UDPROW_OWNER_PID : local, lport, pid (12 o)
	if b := extendedTable(procGetExtendedUdpTable, windows.AF_INET, udpTableOwnerPID); len(b) >= 4 {
		n := int(le.Uint32(b))
		for i := 0; i < n && 4+(i+1)*12 <= len(b); i++ {
			row := b[4+i*12:]
			l := netip.AddrPortFrom(netip.AddrFrom4([4]byte(row[0:4])), port(le.Uint32(row[4:])))
			r.cache.Add(17, l, netip.AddrPort{}, le.Uint32(row[8:]))
		}
	}
	// MIB_UDP6ROW_OWNER_PID : laddr[16], lscope, lport, pid (28 o)
	if b := extendedTable(procGetExtendedUdpTable, windows.AF_INET6, udpTableOwnerPID); len(b) >= 4 {
		n := int(le.Uint32(b))
		for i := 0; i < n && 4+(i+1)*28 <= len(b); i++ {
			row := b[4+i*28:]
			l := netip.AddrPortFrom(netip.AddrFrom16([16]byte(row[0:16])), port(le.Uint32(row[20:])))
			r.cache.Add(17, l, netip.AddrPort{}, le.Uint32(row[24:]))
		}
	}
}

// Lookup implémente Resolver.
func (r *WinResolver) Lookup(t Tuple) uint32 {
	if pid := r.cache.Lookup(t); pid != 0 {
		return pid
	}
	return 0
}

// Info implémente Resolver : chemin de l'exécutable, éditeur (signature
// Authenticode intégrée) et services hébergés (svchost).
func (r *WinResolver) Info(pid uint32) Info {
	r.mu.Lock()
	if e, ok := r.infos[pid]; ok && time.Since(e.at) < time.Minute {
		r.mu.Unlock()
		return e.info
	}
	r.mu.Unlock()
	info := Info{PID: pid}
	switch pid {
	case 4:
		info.Name = "System"
	default:
		if h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid); err == nil {
			buf := make([]uint16, windows.MAX_LONG_PATH)
			n := uint32(len(buf))
			if windows.QueryFullProcessImageName(h, 0, &buf[0], &n) == nil {
				info.Path = windows.UTF16ToString(buf[:n])
				info.Name = filepath.Base(info.Path)
			}
			windows.CloseHandle(h)
		}
		if info.Path != "" {
			info.Publisher = publisher(info.Path)
		}
	}
	if svcs := r.servicesOf(pid); len(svcs) > 0 {
		info.Service = strings.Join(svcs, ", ")
	}
	r.mu.Lock()
	if len(r.infos) > 4096 {
		r.infos = map[uint32]infoEntry{}
	}
	r.infos[pid] = infoEntry{info, time.Now()}
	r.mu.Unlock()
	return info
}

func (r *WinResolver) servicesOf(pid uint32) []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.services == nil || time.Since(r.svcAt) > 30*time.Second {
		r.services = enumServices()
		r.svcAt = time.Now()
	}
	return r.services[pid]
}

func enumServices() map[uint32][]string {
	out := map[uint32][]string{}
	m, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_ENUMERATE_SERVICE)
	if err != nil {
		return out
	}
	defer windows.CloseServiceHandle(m)
	var need, count, resume uint32
	var buf []byte
	size := uint32(64 << 10)
	for i := 0; i < 4; i++ {
		buf = make([]byte, size)
		err = windows.EnumServicesStatusEx(m, windows.SC_ENUM_PROCESS_INFO, windows.SERVICE_WIN32, windows.SERVICE_ACTIVE,
			&buf[0], size, &need, &count, &resume, nil)
		if err == nil {
			break
		}
		if err != windows.ERROR_MORE_DATA {
			return out
		}
		size = need + 4096
		resume = 0
	}
	if err != nil || count == 0 {
		return out
	}
	list := unsafe.Slice((*windows.ENUM_SERVICE_STATUS_PROCESS)(unsafe.Pointer(&buf[0])), count)
	for _, s := range list {
		pid := s.ServiceStatusProcess.ProcessId
		if pid != 0 {
			out[pid] = append(out[pid], windows.UTF16PtrToString(s.ServiceName))
		}
	}
	for pid := range out {
		sort.Strings(out[pid])
		if len(out[pid]) > 6 {
			out[pid] = append(out[pid][:6], "…")
		}
	}
	return out
}

// publisher renvoie le nom du signataire d'une signature Authenticode
// intégrée (les binaires signés par catalogue, comme ceux de Windows,
// n'en ont pas : le champ reste vide). Le certificat retenu est celui qui
// n'émet aucun autre certificat du magasin, c'est-à-dire la feuille.
func publisher(path string) string {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return ""
	}
	var enc, ctype, ftype uint32
	var store windows.Handle
	var msg windows.Handle
	err = windows.CryptQueryObject(windows.CERT_QUERY_OBJECT_FILE, unsafe.Pointer(p),
		windows.CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED, windows.CERT_QUERY_FORMAT_FLAG_BINARY, 0,
		&enc, &ctype, &ftype, &store, &msg, nil)
	if err != nil {
		return ""
	}
	defer windows.CertCloseStore(store, 0)
	defer procCryptMsgClose.Call(uintptr(msg))
	type cert struct {
		ctx             *windows.CertContext
		subject, issuer []byte
	}
	var certs []cert
	var prev *windows.CertContext
	for {
		c, err := windows.CertEnumCertificatesInStore(store, prev)
		if err != nil || c == nil {
			break
		}
		ci := c.CertInfo
		certs = append(certs, cert{windows.CertDuplicateCertificateContext(c),
			blob(ci.Subject.Data, ci.Subject.Size), blob(ci.Issuer.Data, ci.Issuer.Size)})
		prev = c
	}
	defer func() {
		for _, c := range certs {
			windows.CertFreeCertificateContext(c.ctx)
		}
	}()
	for _, c := range certs {
		leaf := true
		for _, o := range certs {
			if o.ctx != c.ctx && bytes.Equal(o.issuer, c.subject) {
				leaf = false
				break
			}
		}
		if leaf {
			buf := make([]uint16, 256)
			n := windows.CertGetNameString(c.ctx, windows.CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nil, &buf[0], uint32(len(buf)))
			if n > 1 {
				return windows.UTF16ToString(buf[:n])
			}
		}
	}
	return ""
}

func blob(p *byte, n uint32) []byte {
	if p == nil || n == 0 {
		return nil
	}
	return append([]byte(nil), unsafe.Slice(p, n)...)
}

// Close arrête l'interrogation et la session ETW.
func (r *WinResolver) Close() error {
	select {
	case <-r.stop:
		return nil
	default:
	}
	close(r.stop)
	r.wg.Wait()
	if r.kn != nil {
		return r.kn.Close()
	}
	return nil
}
