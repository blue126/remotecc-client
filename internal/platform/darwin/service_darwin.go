package darwin

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"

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

// launchctlPath is the launchctl that removes a job by its label, run
// through ProcRunner (AD-3).
const launchctlPath = "/bin/launchctl"

// Timing of the removal of a job that outlived its plist.
const (
	// removeWait bounds the wait for launchd to drop the job after
	// launchctl remove; removePoll is the time between two looks.
	removeWait = 10 * time.Second
	removePoll = 250 * time.Millisecond
	// removeTimeout bounds launchctl remove itself.
	removeTimeout = 30 * time.Second
)

// exit is os.Exit. Tests replace it.
var exit = os.Exit

// sleep is time.Sleep. Tests replace it.
var sleep = time.Sleep

// plistExists reports whether the plist of the LaunchDaemon label exists,
// where kardianos/service writes it. Tests replace it.
var plistExists = func(label string) (bool, error) {
	_, err := os.Lstat("/Library/LaunchDaemons/" + label + ".plist")
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, fs.ErrNotExist):
		return false, nil
	}
	return false, err
}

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
//
// Status reads running from launchctl list alone, without the plist: a job
// that outlived its plist reads as running. Uninstall removes such a job by
// its label with launchctl remove, run through ProcRunner.
type Service struct {
	svc   service.Service
	label string
	run   port.ProcRunner
}

// NewService returns the Service that registers label to run executable
// with the argument daemon, keeps it alive, starts it when it is loaded at
// boot and has launchd write its standard output and error to logDir. The
// caller takes the three from core/paths. run runs launchctl remove for
// Uninstall; without it NewService fails with ErrServiceConfig. It touches
// no file.
func NewService(label, executable, logDir string, run port.ProcRunner) (*Service, error) {
	if label == "" || !filepath.IsAbs(executable) || !filepath.IsAbs(logDir) || run == nil {
		return nil, ErrServiceConfig
	}
	svc, err := newService(program{}, serviceConfig(label, executable, logDir))
	if err != nil {
		return nil, fmt.Errorf("darwin: create the service: %w", err)
	}
	return &Service{svc: svc, label: label, run: run}, nil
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

// errStillLoaded reports that launchd still runs the job after Uninstall,
// even after launchctl remove.
var errStillLoaded = errors.New("darwin: the service still runs after uninstall")

// Uninstall stops the service and removes the plist. It returns nil when the
// service is not installed, and the error when its status cannot be read:
// the library ignores a failed unload and would remove the plist of a job
// that stays loaded. A job that still runs afterwards, or that runs without
// its plist (left so by an earlier Uninstall), is removed by its label with
// launchctl remove; then Uninstall waits up to removeWait for launchd to
// drop it, and fails with errStillLoaded when it does not.
func (s *Service) Uninstall() error {
	st, err := s.svc.Status()
	switch {
	case errors.Is(err, service.ErrNotInstalled):
		return nil
	case err != nil:
		return fmt.Errorf("darwin: read the service status: %w", err)
	case st == service.StatusRunning:
		exists, err := plistExists(s.label)
		if err != nil {
			return fmt.Errorf("darwin: look for the plist of the service: %w", err)
		}
		if !exists {
			// The library would unload a plist that is not there and fail
			// to remove it: only the label reaches the job.
			return s.remove()
		}
	}
	if err := s.svc.Uninstall(); err != nil {
		return fmt.Errorf("darwin: uninstall the service: %w", err)
	}
	st, err = s.svc.Status()
	switch {
	case errors.Is(err, service.ErrNotInstalled):
		return nil
	case err != nil:
		return fmt.Errorf("darwin: read the service status after uninstall: %w", err)
	case st == service.StatusRunning:
		return s.remove()
	}
	return nil
}

// remove runs launchctl remove <label> and waits up to removeWait until the
// status is not installed. A launchctl that exits non-zero, as for a job
// that went meanwhile, is judged by the status that follows.
func (s *Service) remove() error {
	ctx, cancel := context.WithTimeout(context.Background(), removeTimeout)
	res, err := s.run.Run(ctx, port.Cmd{Path: launchctlPath, Args: []string{"remove", s.label}, Env: toolEnv})
	cancel()
	if err != nil {
		return fmt.Errorf("darwin: run launchctl remove: %w", err)
	}
	for waited := time.Duration(0); ; waited += removePoll {
		_, err := s.svc.Status()
		switch {
		case errors.Is(err, service.ErrNotInstalled):
			return nil
		case err != nil:
			return fmt.Errorf("darwin: read the service status after launchctl remove: %w", err)
		case waited >= removeWait:
			return fmt.Errorf("%w (launchctl remove exited with %d, still there after %s)", errStillLoaded, res.ExitCode, removeWait)
		}
		sleep(removePoll)
	}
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
