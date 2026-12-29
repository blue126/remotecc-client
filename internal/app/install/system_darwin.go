package install

import (
	"os"
	"os/signal"
	"path"
	"path/filepath"
	"runtime"
	"syscall"
	"time"

	"github.com/blue126/remotecc-client/internal/core/codes"
	"github.com/blue126/remotecc-client/internal/core/paths"
	"github.com/blue126/remotecc-client/internal/core/trust"
	"github.com/blue126/remotecc-client/internal/platform/darwin"
	"github.com/blue126/remotecc-client/internal/port"
)

// servicePATH is the PATH through which kardianos/service finds launchctl
// (the AD-3 exception of the macOS Service): only system directories, so
// that a PATH that sudo kept from the employee cannot put another launchctl
// before root.
const servicePATH = "/usr/bin:/bin:/usr/sbin:/sbin"

// System is the install role on macOS: it runs Run for req with the
// adapters of the system.
func System(version string, req Request) Result {
	deps, res := systemDeps(version)
	if res != nil {
		return *res
	}
	// An interrupted install would leave a first install's service
	// registered without its rollback, and a rerun would no longer count as
	// a first install. Install holds its lock and ends within the tunnel
	// wait, so the keys of the terminal and a closed terminal are ignored
	// while it runs; its children (verify) inherit that, which is harmless.
	signal.Ignore(os.Interrupt, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT)
	defer signal.Reset(os.Interrupt, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT)
	return Run(deps, req)
}

// UninstallSystem is the uninstall role on macOS: it runs Uninstall with the
// adapters of the system.
func UninstallSystem(version string) Result {
	deps, res := systemDeps(version)
	if res != nil {
		return *res
	}
	// Like install, an interrupted uninstall would leave a half-removed
	// installation: the keys of the terminal and a closed terminal are
	// ignored while it runs.
	signal.Ignore(os.Interrupt, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT)
	defer signal.Reset(os.Interrupt, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT)
	return Uninstall(deps)
}

// systemDeps returns the adapters of macOS. Making them touches no file.
func systemDeps(version string) (Deps, *Result) {
	internal := func(d string) (Deps, *Result) {
		return Deps{}, &Result{Code: codes.InternalError, Detail: d}
	}
	roots, ok := paths.DefaultRoots()
	if !ok {
		return internal("no install directory is known for this system")
	}
	if err := os.Setenv("PATH", servicePATH); err != nil {
		return internal("cannot set PATH: " + err.Error())
	}
	exe, err := os.Executable()
	if err == nil {
		// The file itself, not a link to it: that is what is checked and
		// read, and its release manifest is beside it.
		exe, err = filepath.EvalSymlinks(exe)
	}
	if err != nil {
		return internal("cannot find the running program: " + err.Error())
	}
	serviceExe, err := paths.ServiceExecutable(roots)
	if err != nil {
		return internal(err.Error())
	}
	log, err := paths.DaemonLog(roots)
	if err != nil {
		return internal(err.Error())
	}
	run := darwin.NewProcRunner()
	svc, err := darwin.NewService(paths.ServiceLabel, serviceExe, path.Dir(log.Path), run)
	if err != nil {
		return internal(err.Error())
	}
	lock, err := paths.InstallLockFile(roots)
	if err != nil {
		return internal(err.Error())
	}
	return Deps{
		Version:    version,
		OS:         runtime.GOOS,
		Arch:       runtime.GOARCH,
		UpdateKeys: trust.EmbeddedReleaseKeys(),
		Roots:      roots,
		Env:        darwin.NewEnv(),
		PrivFS:     darwin.NewPrivFS(),
		UserFS: func(u port.User) (port.UserFS, error) {
			return darwin.NewUserFS(run, exe, u.UID, u.GID)
		},
		Service:    svc,
		Legacy:     darwin.NewLegacyTunnel(run),
		Lock:       darwin.NewInstanceLock(lock.Path),
		Executable: exe,
		Control:    darwin.NewControlDialer(paths.ControlEndpoint()),
		Procs:      run,
		Clock:      systemClock{},
	}, nil
}

// systemClock is the port.Clock of package time.
type systemClock struct{}

func (systemClock) Now() time.Time { return time.Now() }

func (systemClock) NewTimer(d time.Duration) port.Timer { return systemTimer{time.NewTimer(d)} }

type systemTimer struct{ t *time.Timer }

func (t systemTimer) C() <-chan time.Time { return t.t.C }
func (t systemTimer) Stop() bool          { return t.t.Stop() }
