package flow

import (
	"net/netip"
	"time"
)

// Bornes de la défragmentation IP : peu de datagrammes en attente, une
// taille maximale de 64 Ko et une expiration courte. Au-delà, les
// fragments sont simplement ignorés (le pipeline ne doit jamais grossir).
const (
	MaxPendingDatagrams = 64
	MaxDatagram         = 65535
	FragTimeout         = 30 * time.Second
	maxFragRanges       = 64
)

// FragKey identifie un datagramme fragmenté (RFC 791 / RFC 8200).
type FragKey struct {
	Version  uint8
	Src, Dst netip.Addr
	ID       uint32
	Proto    uint8 // IPv4 : protocole ; IPv6 : 0 (l'ID suffit)
}

type fragDatagram struct {
	buf    []byte
	ranges [][2]int // intervalles reçus [début, fin), triés et fusionnés
	total  int      // longueur totale (-1 tant que le dernier fragment manque)
	first  time.Time
}

// Defrag réassemble les datagrammes IP fragmentés.
type Defrag struct {
	pending map[FragKey]*fragDatagram
	out     []byte
}

// NewDefrag crée un réassembleur.
func NewDefrag() *Defrag { return &Defrag{pending: map[FragKey]*fragDatagram{}} }

// Add ajoute un fragment (offset en octets). Il renvoie le datagramme
// complet (vue valable jusqu'au prochain appel) quand le dernier morceau
// arrive.
func (d *Defrag) Add(k FragKey, offset int, more bool, data []byte, now time.Time) ([]byte, bool) {
	end := offset + len(data)
	if offset < 0 || end > MaxDatagram || (more && len(data)%8 != 0) {
		return nil, false
	}
	dg := d.pending[k]
	if dg == nil {
		if len(d.pending) >= MaxPendingDatagrams {
			d.Expire(now)
			if len(d.pending) >= MaxPendingDatagrams {
				return nil, false
			}
		}
		dg = &fragDatagram{total: -1, first: now}
		d.pending[k] = dg
	}
	if !more {
		if dg.total >= 0 && dg.total != end {
			delete(d.pending, k) // longueurs incohérentes : abandon
			return nil, false
		}
		dg.total = end
	}
	if end > len(dg.buf) {
		if end > cap(dg.buf) {
			nb := make([]byte, end, min(MaxDatagram, max(end, 2*cap(dg.buf))))
			copy(nb, dg.buf)
			dg.buf = nb
		} else {
			dg.buf = dg.buf[:end]
		}
	}
	copy(dg.buf[offset:end], data)
	if !dg.addRange(offset, end) {
		delete(d.pending, k)
		return nil, false
	}
	if dg.total >= 0 && len(dg.ranges) == 1 && dg.ranges[0] == [2]int{0, dg.total} {
		delete(d.pending, k)
		d.out = append(d.out[:0], dg.buf[:dg.total]...)
		return d.out, true
	}
	return nil, false
}

func (dg *fragDatagram) addRange(s, e int) bool {
	if s == e {
		return true
	}
	r := append(dg.ranges, [2]int{s, e})
	// tri par insertion (peu d'éléments) puis fusion
	for i := len(r) - 1; i > 0 && r[i][0] < r[i-1][0]; i-- {
		r[i], r[i-1] = r[i-1], r[i]
	}
	merged := r[:1]
	for _, x := range r[1:] {
		last := &merged[len(merged)-1]
		if x[0] <= last[1] {
			if x[1] > last[1] {
				last[1] = x[1]
			}
		} else {
			merged = append(merged, x)
		}
	}
	dg.ranges = merged
	return len(merged) <= maxFragRanges
}

// Expire oublie les datagrammes incomplets trop anciens.
func (d *Defrag) Expire(now time.Time) {
	for k, dg := range d.pending {
		if now.Sub(dg.first) > FragTimeout {
			delete(d.pending, k)
		}
	}
}

// Pending renvoie le nombre de datagrammes en attente.
func (d *Defrag) Pending() int { return len(d.pending) }
