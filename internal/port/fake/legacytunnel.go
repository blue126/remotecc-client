package fake

import (
	"net/netip"
	"slices"
	"sync"

	"github.com/blue126/remotecc-client/internal/port"
)

var _ port.LegacyTunnel = (*LegacyTunnel)(nil)

// LegacyTunnel serves running tunnels from a map by name, answers
// Occupants from a map by address, and records every call.
type LegacyTunnel struct {
	mu sync.Mutex
	// Tunnels maps a tunnel name to its running tunnel.
	Tunnels map[string]port.LegacyInfo
	// Holders maps an address to the interfaces that hold it, as Occupants
	// counts them for that address.
	Holders map[netip.Addr][]string
	// FindErr, OccupantsErr, StopErr and RestoreErr, when set, are returned
	// by the methods.
	FindErr, OccupantsErr, StopErr, RestoreErr error
	// Found lists the names passed to Find.
	Found []string
	// Asked lists the calls of Occupants.
	Asked []OccupantsCall
	// Stopped and Restored list the tunnels passed to Stop and Restore.
	Stopped, Restored []port.LegacyInfo
	// OnOccupants, when set, runs at the start of each Occupants call.
	OnOccupants func()
}

// OccupantsCall is one call of Occupants.
type OccupantsCall struct {
	Gateway, Device netip.Addr
	Exclude         []string
}

// Find implements port.LegacyTunnel.
func (l *LegacyTunnel) Find(tunnelName string) (port.LegacyInfo, bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.Found = append(l.Found, tunnelName)
	if l.FindErr != nil {
		return port.LegacyInfo{}, false, l.FindErr
	}
	info, ok := l.Tunnels[tunnelName]
	return info, ok, nil
}

// Occupants implements port.LegacyTunnel.
func (l *LegacyTunnel) Occupants(gateway, device netip.Addr, exclude []string) ([]string, error) {
	l.mu.Lock()
	on := l.OnOccupants
	l.mu.Unlock()
	if on != nil {
		on()
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.Asked = append(l.Asked, OccupantsCall{Gateway: gateway, Device: device, Exclude: slices.Clone(exclude)})
	if l.OccupantsErr != nil {
		return nil, l.OccupantsErr
	}
	var out []string
	for _, a := range []netip.Addr{gateway, device} {
		for _, name := range l.Holders[a] {
			if !slices.Contains(exclude, name) && !slices.Contains(out, name) {
				out = append(out, name)
			}
		}
	}
	slices.Sort(out)
	return out, nil
}

// Stop implements port.LegacyTunnel.
func (l *LegacyTunnel) Stop(info port.LegacyInfo) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.Stopped = append(l.Stopped, info)
	return l.StopErr
}

// Restore implements port.LegacyTunnel.
func (l *LegacyTunnel) Restore(info port.LegacyInfo) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.Restored = append(l.Restored, info)
	return l.RestoreErr
}

// Calls returns how many times Stop and Restore were called.
func (l *LegacyTunnel) Calls() (stops, restores int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.Stopped), len(l.Restored)
}

// Queries returns how many times Occupants was called.
func (l *LegacyTunnel) Queries() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.Asked)
}
