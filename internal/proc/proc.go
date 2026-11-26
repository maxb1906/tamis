// Package proc associe les flux réseau aux processus qui les ont ouverts.
//
// Sous Windows, deux sources alimentent un cache commun (cf. cadrage §6) :
// GetExtendedTcpTable/GetExtendedUdpTable interrogés à intervalle court, et
// les événements ETW Microsoft-Windows-Kernel-Network (envoi/réception avec
// PID) qui rattrapent les connexions trop brèves. Le PID est ensuite résolu
// en chemin d'exécutable, éditeur signé et services hébergés.
//
// Ailleurs, Resolver ne trouve rien : les flux sont étiquetés « inconnu ».
package proc

import (
	"net/netip"
	"sync"
	"time"
)

// Tuple identifie une socket vue depuis le poste.
type Tuple struct {
	Proto  uint8 // 6 TCP, 17 UDP
	Local  netip.AddrPort
	Remote netip.AddrPort
}

// Info décrit un processus.
type Info struct {
	PID       uint32 `json:"pid"`
	Name      string `json:"name"`
	Path      string `json:"path,omitempty"`
	Publisher string `json:"publisher,omitempty"`
	Service   string `json:"service,omitempty"` // services hébergés (svchost)
}

// Resolver trouve le PID propriétaire d'une socket.
type Resolver interface {
	// Lookup renvoie le PID de la socket, ou 0 s'il est inconnu.
	Lookup(t Tuple) uint32
	// Info décrit un PID (mis en cache).
	Info(pid uint32) Info
	Close() error
}

// Nop ne trouve jamais rien (fichier rejoué, système non pris en charge).
type Nop struct{}

func (Nop) Lookup(Tuple) uint32  { return 0 }
func (Nop) Info(pid uint32) Info { return Info{PID: pid} }
func (Nop) Close() error         { return nil }

// Cache associe des sockets à des PID, avec une durée de rétention pour
// les connexions déjà fermées. Il est sûr pour un usage concurrent.
type Cache struct {
	mu     sync.RWMutex
	exact  map[Tuple]entry    // proto + local + distant
	bound  map[localKey]entry // proto + local (UDP non connecté, écoute)
	byPort map[portKey]entry  // proto + port local, adresse quelconque
	ttl    time.Duration
	now    func() time.Time
}

type entry struct {
	pid  uint32
	seen time.Time
}

type localKey struct {
	proto uint8
	local netip.AddrPort
}

type portKey struct {
	proto uint8
	port  uint16
}

// NewCache crée un cache dont les entrées vivent ttl après leur dernière
// observation.
func NewCache(ttl time.Duration) *Cache {
	return &Cache{
		exact: map[Tuple]entry{}, bound: map[localKey]entry{}, byPort: map[portKey]entry{},
		ttl: ttl, now: time.Now,
	}
}

// Add enregistre une socket. remote peut être invalide (socket non connectée).
func (c *Cache) Add(proto uint8, local, remote netip.AddrPort, pid uint32) {
	if pid == 0 && proto != 0 {
		// PID 0 : « System Idle Process », jamais propriétaire réel
		return
	}
	now := c.now()
	e := entry{pid: pid, seen: now}
	local = netip.AddrPortFrom(local.Addr().Unmap(), local.Port())
	c.mu.Lock()
	defer c.mu.Unlock()
	if remote.IsValid() && remote.Port() != 0 && !remote.Addr().IsUnspecified() {
		remote = netip.AddrPortFrom(remote.Addr().Unmap(), remote.Port())
		c.exact[Tuple{proto, local, remote}] = e
	}
	if !local.Addr().IsUnspecified() {
		c.bound[localKey{proto, local}] = e
	}
	c.byPort[portKey{proto, local.Port()}] = e
}

// Lookup cherche du plus précis au plus large.
func (c *Cache) Lookup(t Tuple) uint32 {
	t.Local = netip.AddrPortFrom(t.Local.Addr().Unmap(), t.Local.Port())
	t.Remote = netip.AddrPortFrom(t.Remote.Addr().Unmap(), t.Remote.Port())
	c.mu.RLock()
	defer c.mu.RUnlock()
	if e, ok := c.exact[t]; ok {
		return e.pid
	}
	if e, ok := c.bound[localKey{t.Proto, t.Local}]; ok {
		return e.pid
	}
	if e, ok := c.byPort[portKey{t.Proto, t.Local.Port()}]; ok {
		return e.pid
	}
	return 0
}

// Prune retire les entrées plus vieilles que la durée de rétention.
func (c *Cache) Prune() {
	limit := c.now().Add(-c.ttl)
	c.mu.Lock()
	defer c.mu.Unlock()
	for k, e := range c.exact {
		if e.seen.Before(limit) {
			delete(c.exact, k)
		}
	}
	for k, e := range c.bound {
		if e.seen.Before(limit) {
			delete(c.bound, k)
		}
	}
	for k, e := range c.byPort {
		if e.seen.Before(limit) {
			delete(c.byPort, k)
		}
	}
}

// Len renvoie le nombre de sockets exactes connues.
func (c *Cache) Len() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.exact) + len(c.bound)
}
