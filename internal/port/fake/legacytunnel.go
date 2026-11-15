package fake

import (
	"sync"

	"github.com/blue126/remotecc-client/internal/port"
)

var _ port.LegacyTunnel = (*LegacyTunnel)(nil)

// LegacyTunnel serves legacy tunnels from a map and records Stop/Restore.
type LegacyTunnel struct {
	mu sync.Mutex
	// Tunnels maps device ID to its legacy tunnel.
	Tunnels map[string]port.LegacyInfo
	// FindErr, StopErr and RestoreErr, when set, are returned by the methods.
	FindErr, StopErr, RestoreErr error
	// Stopped and Restored list the tunnels passed to Stop and Restore.
	Stopped, Restored []port.LegacyInfo
}

// Find implements port.LegacyTunnel.
func (l *LegacyTunnel) Find(deviceID string) (port.LegacyInfo, bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.FindErr != nil {
		return port.LegacyInfo{}, false, l.FindErr
	}
	info, ok := l.Tunnels[deviceID]
	return info, ok, nil
}

// Stop implements port.LegacyTunnel.
func (l *LegacyTunnel) Stop(info port.LegacyInfo) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.StopErr != nil {
		return l.StopErr
	}
	l.Stopped = append(l.Stopped, info)
	return nil
}

// Restore implements port.LegacyTunnel.
func (l *LegacyTunnel) Restore(info port.LegacyInfo) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.RestoreErr != nil {
		return l.RestoreErr
	}
	l.Restored = append(l.Restored, info)
	return nil
}
