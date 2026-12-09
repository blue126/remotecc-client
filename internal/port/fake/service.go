package fake

import (
	"errors"
	"slices"
	"sync"

	"github.com/blue126/remotecc-client/internal/port"
)

var _ port.Service = (*Service)(nil)

// Errors of Service. Like launchctl through kardianos/service, installing
// twice, starting a running service and stopping a stopped one fail.
var (
	// ErrNotInstalled is returned by operations that need an installed
	// service.
	ErrNotInstalled = errors.New("fake: service not installed")
	// ErrInstalled is returned by Install for an installed service.
	ErrInstalled = errors.New("fake: service already installed")
	// ErrRunning is returned by Start for a running service.
	ErrRunning = errors.New("fake: service already running")
	// ErrNotRunning is returned by Stop for a stopped service.
	ErrNotRunning = errors.New("fake: service not running")
)

// Service is an in-memory service manager. The zero value is a service
// that is not installed. It records every call, whether it succeeded or
// not.
type Service struct {
	mu sync.Mutex
	// Err, when set, is returned by every method.
	Err error
	// Errs, when it has an entry for a method name such as "Install", makes
	// that method return the error without a change. Err comes first.
	Errs      map[string]error
	installed bool
	running   bool
	// Restarts counts RestartSelf calls.
	Restarts int
	calls    []string
}

// NewInstalledService returns a Service that is installed, and running
// when running is set.
func NewInstalledService(running bool) *Service {
	return &Service{installed: true, running: running}
}

// Calls returns the names of the methods called so far, in order.
func (s *Service) Calls() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.calls)
}

// fail returns the error that method is to return, or nil. The caller
// holds s.mu.
func (s *Service) fail(method string) error {
	if s.Err != nil {
		return s.Err
	}
	return s.Errs[method]
}

// call records a call. The caller holds s.mu.
func (s *Service) call(name string) { s.calls = append(s.calls, name) }

// Install implements port.Service.
func (s *Service) Install() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.call("Install")
	if err := s.fail("Install"); err != nil {
		return err
	}
	if s.installed {
		return ErrInstalled
	}
	s.installed = true
	return nil
}

// Uninstall implements port.Service.
func (s *Service) Uninstall() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.call("Uninstall")
	if err := s.fail("Uninstall"); err != nil {
		return err
	}
	s.installed, s.running = false, false
	return nil
}

// Start implements port.Service.
func (s *Service) Start() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.call("Start")
	if err := s.fail("Start"); err != nil {
		return err
	}
	if !s.installed {
		return ErrNotInstalled
	}
	if s.running {
		return ErrRunning
	}
	s.running = true
	return nil
}

// Stop implements port.Service.
func (s *Service) Stop() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.call("Stop")
	if err := s.fail("Stop"); err != nil {
		return err
	}
	if !s.installed {
		return ErrNotInstalled
	}
	if !s.running {
		return ErrNotRunning
	}
	s.running = false
	return nil
}

// Status implements port.Service.
func (s *Service) Status() (port.ServiceStatus, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.call("Status")
	if err := s.fail("Status"); err != nil {
		return port.ServiceUnknown, err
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
	s.call("RestartSelf")
	if err := s.fail("RestartSelf"); err != nil {
		return err
	}
	s.Restarts++
	return nil
}
