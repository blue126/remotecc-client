package daemon

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"time"

	"github.com/blue126/remotecc-client/internal/core/codes"
	"github.com/blue126/remotecc-client/internal/core/paths"
	"github.com/blue126/remotecc-client/internal/port"
)

// host is what the daemon role takes from the operating system. System
// fills it with the adapters of the system; tests fill it with fakes.
type host struct {
	// euid returns the effective user ID of this process.
	euid func() int
	// ports returns Deps with every port set, the clock included, for the
	// roots and the instance lock file. It touches no file.
	ports func(roots paths.Roots, lock paths.File) Deps
	// openLog opens the log file for appending and for reading, and creates
	// it and its directory if needed. It writes nothing into the file, and
	// does not rotate it before the first write.
	openLog func(f paths.File) (logStore, error)
	// run is Run.
	run func(ctx context.Context, deps Deps) error
	// restart is port.Service.RestartSelf.
	restart func() error
	// parent returns the process ID of the parent, and trial is Trial. Only
	// the trial run of an update uses them.
	parent func() int
	trial  func(ctx context.Context, deps Deps, parent func() int, out io.Writer) int
}

// runOn is System over h. Nothing in it depends on the environment: the
// directories are the constants of paths.DefaultRoots.
//
// When the daemon is to be restarted, that comes last: the log is closed and
// the lock released before.
func runOn(ctx context.Context, version string, h host) error {
	err := runOnce(ctx, version, h)
	if errors.Is(err, ErrRestart) {
		// It returns only when it failed. The service manager starts a daemon
		// that has ended again in any case.
		if err := h.restart(); err != nil {
			return failed("cannot be restarted", codes.InternalError, err)
		}
		return nil
	}
	return err
}

// runOnce runs the daemon once.
func runOnce(ctx context.Context, version string, h host) error {
	if h.euid() != 0 {
		return failed("the daemon needs root", codes.NeedsAdmin, nil)
	}
	roots, ok := paths.DefaultRoots()
	if !ok {
		return unsupported()
	}
	lock, err := paths.LockFile(roots)
	if err != nil {
		return failed("invalid directories", codes.InternalError, err)
	}
	logPath, err := paths.DaemonLog(roots)
	if err != nil {
		return failed("invalid directories", codes.InternalError, err)
	}
	deps := h.ports(roots, lock)
	deps.Version = version
	deps.Roots = roots
	// AD-14 before anything is created in the data root: the log, and the
	// lock that Run takes, would otherwise be written into a directory
	// another account may control. Nothing is logged on this failure.
	if err := paths.CheckInstall(deps.FS, roots); err != nil {
		return failed("the install directory is unsafe: "+err.Error(), codes.InstallPathUnsafe, err)
	}
	// Opening the log writes nothing, so that an instance that finds the
	// lock taken leaves no trace in it.
	w, err := h.openLog(logPath)
	if err != nil {
		return failed("cannot open the log", codes.InternalError, err)
	}
	defer w.Close()
	deps.Log, deps.Logs = slog.New(slog.NewJSONHandler(w, nil)), w
	return h.run(ctx, deps)
}

// trialOn is TrialSystem over h. It opens no log, and touches no file unless
// it runs as root.
func trialOn(version string, out io.Writer, h host) int {
	if h.euid() != 0 {
		return report(out, version, codes.NeedsAdmin)
	}
	roots, ok := paths.DefaultRoots()
	if !ok {
		return report(out, version, codes.UnsupportedEnvironment)
	}
	lock, err := paths.LockFile(roots)
	if err != nil {
		return report(out, version, codes.InternalError)
	}
	deps := h.ports(roots, lock) // nobody takes the lock
	deps.Version, deps.Roots = version, roots
	return h.trial(context.Background(), deps, h.parent, out)
}

// unsupported is what System returns where the daemon has no adapters.
func unsupported() error {
	return failed("unsupported operating system", codes.UnsupportedEnvironment, nil)
}

// systemClock is the port.Clock of package time.
type systemClock struct{}

var _ port.Clock = systemClock{}

func (systemClock) Now() time.Time { return time.Now() }

func (systemClock) NewTimer(d time.Duration) port.Timer { return systemTimer{time.NewTimer(d)} }

type systemTimer struct{ t *time.Timer }

func (t systemTimer) C() <-chan time.Time { return t.t.C }
func (t systemTimer) Stop() bool          { return t.t.Stop() }
