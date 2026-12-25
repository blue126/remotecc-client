package fake

import (
	"net/netip"
	"slices"
	"sync"

	"github.com/blue126/remotecc-client/internal/port"
)

var _ port.NetConfig = (*NetConfig)(nil)

// NetConfigEntry records one Configure call.
type NetConfigEntry struct {
	Local, Peer netip.Addr
	Route       netip.Prefix
	MTU         int
}

// NetConfigCheck records one Conflict call.
type NetConfigCheck struct {
	Interface   string
	Local, Peer netip.Addr
}

// NetConfig records interface configuration in memory.
type NetConfig struct {
	mu sync.Mutex
	// ConfigureErr and ResetErr, when set, are returned by the methods.
	ConfigureErr, ResetErr error
	// OnConfigure and OnReset, when set, run at the start of the method and
	// may block; a non-nil error makes it fail with that. Set them before
	// use.
	OnConfigure, OnReset func(ifname string) error
	// OnConflict, when set, runs at the start of Conflict and may block. Set
	// it before use.
	OnConflict func(ifname string)
	// Taken has the names that belong to someone else by now: Reset succeeds
	// for them and changes nothing.
	Taken map[string]bool
	// Interfaces holds the current configuration per interface name.
	Interfaces map[string]NetConfigEntry
	// Resets counts Reset calls.
	Resets int

	conflict    bool
	conflictErr error
	checks      []NetConfigCheck
}

// SetConflict sets whether another interface occupies the addresses, and
// the error of Conflict. While it does, Configure fails with
// port.ErrRouteConflict and changes nothing.
func (n *NetConfig) SetConflict(taken bool, err error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.conflict, n.conflictErr = taken, err
}

// Conflict implements port.NetConfig.
func (n *NetConfig) Conflict(ifname string, local, peer netip.Addr) (bool, error) {
	n.mu.Lock()
	n.checks = append(n.checks, NetConfigCheck{ifname, local, peer})
	n.mu.Unlock()
	if n.OnConflict != nil {
		n.OnConflict(ifname)
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.conflictErr != nil {
		return false, n.conflictErr
	}
	return n.conflict, nil
}

// Checks returns every Conflict call.
func (n *NetConfig) Checks() []NetConfigCheck {
	n.mu.Lock()
	defer n.mu.Unlock()
	return slices.Clone(n.checks)
}

// Configure implements port.NetConfig.
func (n *NetConfig) Configure(ifname string, local, peer netip.Addr, route netip.Prefix, mtu int) error {
	if n.OnConfigure != nil {
		if err := n.OnConfigure(ifname); err != nil {
			return err
		}
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.ConfigureErr != nil {
		return n.ConfigureErr
	}
	if n.conflict {
		return port.ErrRouteConflict
	}
	if n.Interfaces == nil {
		n.Interfaces = make(map[string]NetConfigEntry)
	}
	n.Interfaces[ifname] = NetConfigEntry{Local: local, Peer: peer, Route: route, MTU: mtu}
	return nil
}

// Reset implements port.NetConfig.
func (n *NetConfig) Reset(ifname string) error {
	n.mu.Lock()
	n.Resets++
	n.mu.Unlock()
	if n.OnReset != nil {
		if err := n.OnReset(ifname); err != nil {
			return err
		}
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.ResetErr != nil {
		return n.ResetErr
	}
	if !n.Taken[ifname] {
		delete(n.Interfaces, ifname)
	}
	return nil
}
