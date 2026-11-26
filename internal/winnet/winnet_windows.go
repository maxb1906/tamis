package winnet

import (
	"net/netip"
	"strconv"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Adapter est un adaptateur réseau Windows.
type Adapter struct {
	Index       int
	Luid        uint64
	GUID        string // « {…} »
	Name        string // nom convivial (« Ethernet »)
	Description string
	MAC         [6]byte
	HasMAC      bool
	Up          bool
	Loopback    bool
	Addrs       []netip.Addr
	Gateways    []netip.Addr
	DNS         []netip.Addr
	Speed       uint64
	RxBytes     uint64
	TxBytes     uint64
}

func sockAddr(sa windows.SocketAddress) (netip.Addr, bool) {
	ip := sa.IP()
	if ip == nil {
		return netip.Addr{}, false
	}
	a, ok := netip.AddrFromSlice(ip)
	return a.Unmap(), ok
}

// Adapters liste les adaptateurs avec leurs adresses et passerelles.
func Adapters() ([]Adapter, error) {
	size := uint32(32 << 10)
	var buf []byte
	for i := 0; i < 4; i++ {
		buf = make([]byte, size)
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC,
			windows.GAA_FLAG_INCLUDE_GATEWAYS|windows.GAA_FLAG_SKIP_ANYCAST|windows.GAA_FLAG_SKIP_MULTICAST,
			0, (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])), &size)
		if err == nil {
			break
		}
		if err != windows.ERROR_BUFFER_OVERFLOW {
			return nil, err
		}
		if i == 3 {
			return nil, err
		}
	}
	var out []Adapter
	for aa := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])); aa != nil; aa = aa.Next {
		a := Adapter{
			Index:       int(aa.IfIndex),
			Luid:        aa.Luid,
			GUID:        windows.BytePtrToString(aa.AdapterName),
			Name:        windows.UTF16PtrToString(aa.FriendlyName),
			Description: windows.UTF16PtrToString(aa.Description),
			Up:          aa.OperStatus == windows.IfOperStatusUp,
			Loopback:    aa.IfType == windows.IF_TYPE_SOFTWARE_LOOPBACK,
			Speed:       aa.TransmitLinkSpeed,
		}
		if a.Index == 0 {
			a.Index = int(aa.Ipv6IfIndex)
		}
		if aa.PhysicalAddressLength == 6 {
			copy(a.MAC[:], aa.PhysicalAddress[:6])
			a.HasMAC = true
		}
		for u := aa.FirstUnicastAddress; u != nil; u = u.Next {
			if ip, ok := sockAddr(u.Address); ok {
				a.Addrs = append(a.Addrs, ip.WithZone(""))
			}
		}
		for g := aa.FirstGatewayAddress; g != nil; g = g.Next {
			if ip, ok := sockAddr(g.Address); ok && !ip.IsUnspecified() {
				a.Gateways = append(a.Gateways, ip.WithZone(""))
			}
		}
		for d := aa.FirstDnsServerAddress; d != nil; d = d.Next {
			if ip, ok := sockAddr(d.Address); ok {
				a.DNS = append(a.DNS, ip.WithZone(""))
			}
		}
		row := windows.MibIfRow2{InterfaceLuid: aa.Luid}
		if windows.GetIfEntry2Ex(windows.MibIfEntryNormal, &row) == nil {
			a.RxBytes, a.TxBytes = row.InOctets, row.OutOctets
		}
		out = append(out, a)
	}
	return out, nil
}

// Find cherche un adaptateur par nom convivial, GUID, index, IP ou nom de
// périphérique Npcap (\Device\NPF_{GUID}). Une chaîne vide désigne
// l'adaptateur actif qui porte la route par défaut.
func Find(list []Adapter, s string) (Adapter, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		for _, a := range list {
			if a.Up && !a.Loopback && len(a.Gateways) > 0 {
				return a, true
			}
		}
		for _, a := range list {
			if a.Up && !a.Loopback && len(a.Addrs) > 0 {
				return a, true
			}
		}
		return Adapter{}, false
	}
	if i := strings.Index(s, "{"); i >= 0 {
		s2 := strings.ToLower(s[i:])
		for _, a := range list {
			if strings.ToLower(a.GUID) == s2 {
				return a, true
			}
		}
	}
	ip, ipErr := netip.ParseAddr(s)
	for _, a := range list {
		if strings.EqualFold(a.Name, s) || strings.EqualFold(a.Description, s) || itoa(a.Index) == s {
			return a, true
		}
		if ipErr == nil {
			for _, x := range a.Addrs {
				if x == ip {
					return a, true
				}
			}
		}
	}
	return Adapter{}, false
}

func itoa(i int) string { return strconv.Itoa(i) }

var (
	iphlpapi           = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetIpNetTable2 = iphlpapi.NewProc("GetIpNetTable2")
)

// mibIpNetRow2 suit MIB_IPNET_ROW2 (88 octets).
type mibIpNetRow2 struct {
	Address               windows.RawSockaddrInet
	InterfaceIndex        uint32
	InterfaceLuid         uint64
	PhysicalAddress       [32]byte
	PhysicalAddressLength uint32
	State                 uint32
	Flags                 uint8
	_                     [3]byte
	ReachabilityTime      uint32
}

var (
	_ [88 - unsafe.Sizeof(mibIpNetRow2{})]byte
	_ [unsafe.Sizeof(mibIpNetRow2{}) - 88]byte
)

// États NL_NEIGHBOR_STATE retenus (entrées valides).
const (
	nlnsStale     = 3
	nlnsDelay     = 4
	nlnsProbe     = 5
	nlnsReachable = 6
	nlnsPermanent = 7
)

func rawToAddr(r *windows.RawSockaddrInet) (netip.Addr, bool) {
	switch r.Family {
	case windows.AF_INET:
		p := (*windows.RawSockaddrInet4)(unsafe.Pointer(r))
		return netip.AddrFrom4(p.Addr), true
	case windows.AF_INET6:
		p := (*windows.RawSockaddrInet6)(unsafe.Pointer(r))
		return netip.AddrFrom16(p.Addr), true
	}
	return netip.Addr{}, false
}

// Neighbors lit la table ARP/NDP du système (GetIpNetTable2).
func Neighbors() (map[netip.Addr][6]byte, error) {
	if err := procGetIpNetTable2.Find(); err != nil {
		return nil, err
	}
	var table unsafe.Pointer
	r, _, _ := procGetIpNetTable2.Call(uintptr(windows.AF_UNSPEC), uintptr(unsafe.Pointer(&table)))
	if r != 0 {
		return nil, windows.Errno(r)
	}
	defer windows.FreeMibTable(table)
	n := *(*uint32)(table)
	rows := unsafe.Slice((*mibIpNetRow2)(unsafe.Add(table, 8)), n)
	out := make(map[netip.Addr][6]byte, n)
	for i := range rows {
		row := &rows[i]
		if row.PhysicalAddressLength != 6 || row.State < nlnsStale {
			continue
		}
		ip, ok := rawToAddr(&row.Address)
		if !ok || ip.IsMulticast() {
			continue
		}
		var m [6]byte
		copy(m[:], row.PhysicalAddress[:6])
		if m == [6]byte{} || m == [6]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff} {
			continue
		}
		out[ip] = m
	}
	return out, nil
}

// DefaultGateways lit les routes par défaut (GetIpForwardTable2).
func DefaultGateways() (v4, v6 []netip.Addr, err error) {
	var t *windows.MibIpForwardTable2
	if err := windows.GetIpForwardTable2(windows.AF_UNSPEC, &t); err != nil {
		return nil, nil, err
	}
	defer windows.FreeMibTable(unsafe.Pointer(t))
	for _, r := range t.Rows() {
		if r.DestinationPrefix.PrefixLength != 0 || r.Loopback != 0 {
			continue
		}
		ip, ok := rawToAddr(&r.NextHop)
		if !ok || ip.IsUnspecified() {
			continue
		}
		if ip.Is4() {
			v4 = append(v4, ip)
		} else {
			v6 = append(v6, ip)
		}
	}
	return v4, v6, nil
}
