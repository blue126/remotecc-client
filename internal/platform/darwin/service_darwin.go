package darwin

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/kardianos/service"

	"github.com/blue126/remotecc-client/internal/port"
)

// RestartExitCode is the exit code of RestartSelf. launchd restarts the
// daemon on any exit because of KeepAlive; the code only tells a restart
// that was asked for apart from a crash in the logs of launchd. It is
// EX_TEMPFAIL of <sysexits.h> and is not an exit code of the result code
// registry.
const RestartExitCode = 75

// daemonArg is the subcommand the service runs the program with.
const daemonArg = "daemon"

// Options of kardianos/service for launchd.
const (
	optKeepAlive    = "KeepAlive"
	optRunAtLoad    = "RunAtLoad"
	optLogDirectory = "LogDirectory"
)

var (
	// ErrServiceConfig reports a label that is empty or a path that is not
	// absolute; NewService refuses them.
	ErrServiceConfig = errors.New("darwin: the service needs a label and absolute paths")
	// ErrServiceStatus reports that the service manager gave a status that
	// is neither running nor stopped, without an error.
	ErrServiceStatus = errors.New("darwin: the service manager reported an unknown status")
)

// exit is os.Exit. Tests replace it.
var exit = os.Exit

// newService is service.New. Tests replace it.
var newService = service.New

// Service is the port.Service of macOS: a LaunchDaemon, registered and
// controlled through github.com/kardianos/service (AD-11).
//
// The library runs launchctl found through PATH, not through ProcRunner:
// this is the one exception to AD-3, accepted for this adapter only. It
// writes the plist to /Library/LaunchDaemons/<label>.plist, so every method
// but RestartSelf needs root. Status needs it too: for another user,
// launchctl lists that user's own domain, so a running daemon reads as
// stopped while the plist exists, and as not installed otherwise.
type Service struct {
	svc service.Service
}

// NewService returns the Service that registers label to run executable
// with the argument daemon, keeps it alive, starts it when it is loaded at
// boot and has launchd write its standard output and error to logDir. The
// caller takes the three from core/paths. It touches no file.
func NewService(label, executable, logDir string) (*Service, error) {
	if label == "" || !filepath.IsAbs(executable) || !filepath.IsAbs(logDir) {
		return nil, ErrServiceConfig
	}
	svc, err := newService(program{}, serviceConfig(label, executable, logDir))
	if err != nil {
		return nil, fmt.Errorf("darwin: create the service: %w", err)
	}
	return &Service{svc: svc}, nil
}

// serviceConfig is the configuration of the LaunchDaemon.
func serviceConfig(label, executable, logDir string) *service.Config {
	return &service.Config{
		Name:       label,
		Executable: executable,
		Arguments:  []string{daemonArg},
		Option: service.KeyValue{
			optKeepAlive:    true,
			optRunAtLoad:    true,
			optLogDirectory: logDir,
		},
	}
}

// program is the service.Interface that service.New requires. Its methods
// are only called by Run, which the daemon does not use.
type program struct{}

func (program) Start(service.Service) error { return nil }
func (program) Stop(service.Service) error  { return nil }

// Install writes the plist. It fails if the plist exists, as the library
// does.
func (s *Service) Install() error {
	if err := s.svc.Install(); err != nil {
		return fmt.Errorf("darwin: install the service: %w", err)
	}
	return nil
}

// errStillLoaded reports that launchd still runs the job after Uninstall.
var errStillLoaded = errors.New("darwin: the service still runs after uninstall")

// Uninstall stops the service and removes the plist. It returns nil when the
// service is not installed, and the error when its status cannot be read:
// the library ignores a failed unload and would remove the plist of a job
// that stays loaded. It fails if the job still runs afterwards.
func (s *Service) Uninstall() error {
	if _, err := s.svc.Status(); errors.Is(err, service.ErrNotInstalled) {
		return nil
	} else if err != nil {
		return fmt.Errorf("darwin: read the service status: %w", err)
	}
	if err := s.svc.Uninstall(); err != nil {
		return fmt.Errorf("darwin: uninstall the service: %w", err)
	}
	st, err := s.svc.Status()
	switch {
	case errors.Is(err, service.ErrNotInstalled):
		return nil
	case err != nil:
		return fmt.Errorf("darwin: read the service status after uninstall: %w", err)
	case st == service.StatusRunning:
		return errStillLoaded
	}
	return nil
}

// Start loads the plist, which starts the daemon.
func (s *Service) Start() error {
	if err := s.svc.Start(); err != nil {
		return fmt.Errorf("darwin: start the service: %w", err)
	}
	return nil
}

// Stop unloads the plist, which stops the daemon.
func (s *Service) Stop() error {
	if err := s.svc.Stop(); err != nil {
		return fmt.Errorf("darwin: stop the service: %w", err)
	}
	return nil
}

// Status reports running, stopped or not installed. Anything else is
// ServiceUnknown with an error.
func (s *Service) Status() (port.ServiceStatus, error) {
	st, err := s.svc.Status()
	switch {
	case errors.Is(err, service.ErrNotInstalled):
		return port.ServiceNotInstalled, nil
	case err != nil:
		return port.ServiceUnknown, fmt.Errorf("darwin: read the service status: %w", err)
	case st == service.StatusRunning:
		return port.ServiceRunning, nil
	case st == service.StatusStopped:
		return port.ServiceStopped, nil
	}
	return port.ServiceUnknown, ErrServiceStatus
}

// RestartSelf exits the process with RestartExitCode, and launchd starts the
// daemon again because of KeepAlive. The caller must have finished every
// cleanup first, such as resetting the network and releasing the instance
// lock: nothing runs after it, not even deferred calls. It returns only when
// a test replaced exit.
func (s *Service) RestartSelf() error {
	exit(RestartExitCode)
	return nil
}
