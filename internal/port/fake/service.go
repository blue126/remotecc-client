package fake

import (
	"errors"
	"sync"

	"github.com/blue126/remotecc-client/internal/port"
)

var _ port.Service = (*Service)(nil)

// ErrNotInstalled is returned by Service operations that need an installed
// service.
var ErrNotInstalled = errors.New("fake: service not installed")

// Service is an in-memory service manager. The zero value is a service
// that is not installed.
type Service struct {
	mu sync.Mutex
	// Err, when set, is returned by every method.
	Err       error
	installed bool
	running   bool
	// Restarts counts RestartSelf calls.
	Restarts int
}

// Install implements port.Service.
func (s *Service) Install() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.Err != nil {
		return s.Err
	}
	s.installed = true
	return nil
}

// Uninstall implements port.Service.
func (s *Service) Uninstall() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.Err != nil {
		return s.Err
	}
	s.installed, s.running = false, false
	return nil
}

// Start implements port.Service.
func (s *Service) Start() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.Err != nil {
		return s.Err
	}
	if !s.installed {
		return ErrNotInstalled
	}
	s.running = true
	return nil
}

// Stop implements port.Service.
func (s *Service) Stop() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.Err != nil {
		return s.Err
	}
	if !s.installed {
		return ErrNotInstalled
	}
	s.running = false
	return nil
}

// Status implements port.Service.
func (s *Service) Status() (port.ServiceStatus, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.Err != nil {
		return port.ServiceUnknown, s.Err
	}
	switch {
	case !s.installed:
		return port.ServiceNotInstalled, nil
	case s.running:
		return port.ServiceRunning, nil
	default:
		return port.ServiceStopped, nil
	}
}

// RestartSelf implements port.Service.
func (s *Service) RestartSelf() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.Err != nil {
		return s.Err
	}
	s.Restarts++
	return nil
}
