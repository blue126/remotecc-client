package fake

import (
	"net/netip"
	"slices"
	"sync"

	"github.com/blue126/remotecc-client/internal/port"
)

var _ port.LegacyTunnel = (*LegacyTunnel)(nil)

// LegacyTunnel serves running tunnels from a map by name, answers
// Occupants from a map by address, and records every call. Stop takes the
// tunnel out of Tunnels and its interface out of Holders, as wg-quick down
// does; Restore puts back what Stop took. RemoveStaleConfigs removes the
// paths of Stale.
type LegacyTunnel struct {
	mu sync.Mutex
	// Tunnels maps a tunnel name to its running tunnel.
	Tunnels map[string]port.LegacyInfo
	// Holders maps an address to the interfaces that hold it, as Occupants
	// counts them for that address.
	Holders map[netip.Addr][]string
	// Tools is what Restorable returns.
	Tools port.LegacyTools
	// FindErr, OccupantsErr, RestorableErr, StopErr and RestoreErr, when
	// set, are returned by the methods; a failed Stop or Restore changes
	// nothing.
	FindErr, OccupantsErr, RestorableErr, StopErr, RestoreErr error
	// Stale are the temporary configurations left behind. RemoveStaleConfigs
	// returns them as removed and empties Stale; with StaleErr set it
	// returns StaleRemoved as removed and StaleErr, and leaves Stale as it
	// is.
	Stale, StaleRemoved []string
	StaleErr            error
	// Found lists the names passed to Find.
	Found []string
	// Asked lists the calls of Occupants.
	Asked []OccupantsCall
	// Checked lists the employee UIDs passed to Restorable.
	Checked []uint32
	// Stopped and Restored list the tunnels passed to Stop and Restore.
	Stopped, Restored []port.LegacyInfo
	// StopCalls and RestoreCalls list the calls of Stop and Restore with
	// their configuration and tools, as they were at the call.
	StopCalls, RestoreCalls []LegacyCall
	// Events lists the calls of every method by name, in order.
	Events []string
	// OnOccupants, when set, runs at the start of each Occupants call, and
	// OnStop and OnRestore at the start of each Stop and Restore call.
	OnOccupants, OnStop, OnRestore func()
	// taken holds what Stop took, by tunnel name.
	taken map[string]takenTunnel
}

// LegacyCall is one call of Stop or Restore.
type LegacyCall struct {
	Info port.LegacyInfo
	// Conf is the configuration passed, and Key the bytes of its private
	// key at the call.
	Conf  port.LegacyConf
	Key   []byte
	Tools port.LegacyTools
}

type takenTunnel struct {
	info port.LegacyInfo
	// held lists the addresses whose holder the interface was.
	held []netip.Addr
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
	l.Events = append(l.Events, "Find")
	if l.FindErr != nil {
		return port.LegacyInfo{}, false, l.FindErr
	}
	info, ok := l.Tunnels[tunnelName]
	if ok {
		info.Name = tunnelName
	}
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
	l.Events = append(l.Events, "Occupants")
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

// Restorable implements port.LegacyTunnel.
func (l *LegacyTunnel) Restorable(employeeUID uint32) (port.LegacyTools, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.Checked = append(l.Checked, employeeUID)
	l.Events = append(l.Events, "Restorable")
	if l.RestorableErr != nil {
		return port.LegacyTools{}, l.RestorableErr
	}
	return l.Tools, nil
}

// hook runs the hook that get returns under the lock, outside it.
func (l *LegacyTunnel) hook(get func() func()) {
	l.mu.Lock()
	h := get()
	l.mu.Unlock()
	if h != nil {
		h()
	}
}

func call(info port.LegacyInfo, conf port.LegacyConf, tools port.LegacyTools) LegacyCall {
	return LegacyCall{Info: info, Conf: conf, Key: conf.PrivateKey.Reveal(), Tools: tools}
}

// Stop implements port.LegacyTunnel.
func (l *LegacyTunnel) Stop(info port.LegacyInfo, conf port.LegacyConf, tools port.LegacyTools) error {
	l.hook(func() func() { return l.OnStop })
	l.mu.Lock()
	defer l.mu.Unlock()
	l.Stopped = append(l.Stopped, info)
	l.StopCalls = append(l.StopCalls, call(info, conf, tools))
	l.Events = append(l.Events, "Stop")
	if l.StopErr != nil {
		return l.StopErr
	}
	running, ok := l.Tunnels[info.Name]
	if !ok {
		return nil
	}
	t := takenTunnel{info: running}
	for a, names := range l.Holders {
		if slices.Contains(names, running.Interface) {
			t.held = append(t.held, a)
			l.Holders[a] = slices.DeleteFunc(slices.Clone(names), func(n string) bool { return n == running.Interface })
		}
	}
	delete(l.Tunnels, info.Name)
	if l.taken == nil {
		l.taken = map[string]takenTunnel{}
	}
	l.taken[info.Name] = t
	return nil
}

// Restore implements port.LegacyTunnel.
func (l *LegacyTunnel) Restore(info port.LegacyInfo, conf port.LegacyConf, tools port.LegacyTools) error {
	l.hook(func() func() { return l.OnRestore })
	l.mu.Lock()
	defer l.mu.Unlock()
	l.Restored = append(l.Restored, info)
	l.RestoreCalls = append(l.RestoreCalls, call(info, conf, tools))
	l.Events = append(l.Events, "Restore")
	if l.RestoreErr != nil {
		return l.RestoreErr
	}
	t, ok := l.taken[info.Name]
	if !ok {
		return nil
	}
	if l.Tunnels == nil {
		l.Tunnels = map[string]port.LegacyInfo{}
	}
	l.Tunnels[info.Name] = t.info
	if l.Holders == nil && len(t.held) > 0 {
		l.Holders = map[netip.Addr][]string{}
	}
	for _, a := range t.held {
		if !slices.Contains(l.Holders[a], t.info.Interface) {
			l.Holders[a] = append(l.Holders[a], t.info.Interface)
		}
	}
	delete(l.taken, info.Name)
	return nil
}

// RemoveStaleConfigs implements port.LegacyTunnel.
func (l *LegacyTunnel) RemoveStaleConfigs() ([]string, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.Events = append(l.Events, "RemoveStaleConfigs")
	if l.StaleErr != nil {
		return slices.Clone(l.StaleRemoved), l.StaleErr
	}
	removed := l.Stale
	l.Stale = nil
	return removed, nil
}

// History returns a copy of Events.
func (l *LegacyTunnel) History() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.Events)
}

// Running reports whether the tunnel named name runs.
func (l *LegacyTunnel) Running(name string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	_, ok := l.Tunnels[name]
	return ok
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
