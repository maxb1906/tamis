package detect

import (
	"net/netip"
	"sort"
	"strconv"
	"time"

	"github.com/maxb1906/tamis/internal/event"
)

// Noise mesure les broadcasts et multicasts bavards par source et par
// protocole (SSDP, mDNS, LLMNR, NetBIOS, DHCP, ARP…), publie le classement
// des émetteurs et signale ceux qui dépassent le seuil configuré.
type Noise struct {
	cfg      Config
	counters map[noiseKey]*noiseCounter
	bucket   time.Time // début du seau de 10 s courant
	lastPub  time.Time
	alerted  map[noiseKey]bool
}

type noiseKey struct {
	src   netip.Addr
	mac   [6]byte
	proto string
}

type noiseCounter struct {
	packets, bytes uint64
	buckets        [6]uint32 // 6 × 10 s = la dernière minute
	detail         string
}

const noiseMaxKeys = 4096

// NewNoise crée le détecteur.
func NewNoise(cfg Config) *Noise {
	return &Noise{cfg: cfg, counters: map[noiseKey]*noiseCounter{}, alerted: map[noiseKey]bool{}}
}

func (d *Noise) Name() string { return "noise" }
func (d *Noise) Layer2() bool { return false }

// classify renvoie le protocole « bruyant » d'une trame, ou "".
func classify(o *Obs) string {
	f := o.Frame
	if f.HasARP {
		return "ARP"
	}
	if f.HasUDP {
		sp, dp := f.UDP.SrcPort, f.UDP.DstPort
		switch {
		case dp == 1900 || sp == 1900:
			return "SSDP"
		case dp == 5353 || sp == 5353:
			return "mDNS"
		case dp == 5355 || sp == 5355:
			return "LLMNR"
		case dp == 137 || dp == 138:
			return "NetBIOS"
		case dp == 67 || dp == 68:
			return "DHCP"
		case dp == 546 || dp == 547:
			return "DHCPv6"
		case dp == 3702:
			return "WS-Discovery"
		case dp == 1124 || dp == 5357:
			return "WSD"
		}
	}
	if f.HasICMPv6 && f.ICMPv6.Type >= 133 && f.ICMPv6.Type <= 137 {
		return "NDP"
	}
	broadcast := f.HasEth && f.Eth.IsBroadcast()
	multicast := f.HasEth && f.Eth.IsMulticast() && !broadcast
	if f.IPVersion != 0 {
		multicast = multicast || f.Dst.IsMulticast()
		if f.IPVersion == 4 {
			d4 := f.Dst.As4()
			broadcast = broadcast || d4[3] == 255 || f.Dst == netip.AddrFrom4([4]byte{255, 255, 255, 255})
		}
	}
	switch {
	case broadcast:
		return "broadcast"
	case multicast:
		return "multicast"
	}
	return ""
}

func (d *Noise) Observe(o *Obs, out Emitter) {
	proto := classify(o)
	if proto == "" {
		return
	}
	f := o.Frame
	k := noiseKey{proto: proto}
	switch {
	case f.HasARP:
		k.src = addrOf(f.ARP.SenderIP)
	case f.IPVersion != 0:
		k.src = f.Src
	}
	if f.HasEth {
		k.mac = f.Eth.Src
	}
	c := d.counters[k]
	if c == nil {
		if len(d.counters) >= noiseMaxKeys {
			return // table pleine : on garde les émetteurs déjà connus
		}
		c = &noiseCounter{}
		d.counters[k] = c
	}
	c.packets++
	c.bytes += uint64(o.Len)
	c.buckets[0]++
	if c.detail == "" {
		switch {
		case o.SSDP != nil && len(o.SSDP.Server) > 0:
			c.detail = SafeName(o.SSDP.Server)
		case o.DHCP != nil && len(o.DHCP.Hostname) > 0:
			c.detail = SafeName(o.DHCP.Hostname)
		case o.DNS != nil && o.DNS.NQuestions > 0:
			c.detail = displayName(o.DNSFamily, o.DNS.Name(o.DNS.Questions[0].Name), make([]byte, 16))
		}
	}
	if d.bucket.IsZero() {
		d.bucket = o.Time
	}
}

func (c *noiseCounter) perMin() uint32 {
	var s uint32
	for _, b := range c.buckets {
		s += b
	}
	return s
}

func (d *Noise) Tick(now time.Time, out Emitter) {
	if d.bucket.IsZero() {
		return
	}
	for now.Sub(d.bucket) >= 10*time.Second {
		d.bucket = d.bucket.Add(10 * time.Second)
		for _, c := range d.counters {
			copy(c.buckets[1:], c.buckets[:5])
			c.buckets[0] = 0
		}
		if now.Sub(d.bucket) > time.Minute { // long silence : on saute
			d.bucket = now
			for _, c := range d.counters {
				c.buckets = [6]uint32{}
			}
		}
	}
	thr := uint32(d.cfg.NoiseThreshold)
	for k, c := range d.counters {
		if pm := c.perMin(); thr > 0 && pm > thr && !d.alerted[k] {
			d.alerted[k] = true
			a := newAlert(nil, now, d.Name(), "noise_chatty", event.Info, k.src.String()+"|"+MACString(k.mac)+"|"+k.proto)
			a.Params["source"] = sourceLabel(k)
			a.Params["protocol"] = k.proto
			a.Params["rate"] = strconv.Itoa(int(pm))
			ev(a, "source", sourceLabel(k))
			if k.mac != [6]byte{} {
				ev(a, "mac", MACString(k.mac))
			}
			ev(a, "protocol", k.proto)
			ev(a, "per_minute", strconv.Itoa(int(pm)))
			ev(a, "threshold", strconv.Itoa(int(thr)))
			out.Alert(a)
		}
	}
	if now.Sub(d.lastPub) >= 2*time.Second {
		d.lastPub = now
		out.Noise(d.Snapshot(50))
	}
}

func sourceLabel(k noiseKey) string {
	if k.src.IsValid() {
		return k.src.String()
	}
	return MACString(k.mac)
}

// Snapshot renvoie les n émetteurs les plus bruyants (dernière minute,
// puis total).
func (d *Noise) Snapshot(n int) []event.Noise {
	out := make([]event.Noise, 0, len(d.counters))
	for k, c := range d.counters {
		e := event.Noise{
			Source: sourceLabel(k), Protocol: k.proto, Packets: c.packets, Bytes: c.bytes,
			PerMin: float64(c.perMin()), Detail: c.detail,
		}
		if k.mac != [6]byte{} {
			e.MAC = MACString(k.mac)
		}
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].PerMin != out[j].PerMin {
			return out[i].PerMin > out[j].PerMin
		}
		if out[i].Packets != out[j].Packets {
			return out[i].Packets > out[j].Packets
		}
		return out[i].Source+out[i].Protocol < out[j].Source+out[j].Protocol
	})
	if n > 0 && len(out) > n {
		out = out[:n]
	}
	return out
}
