package daemon

import (
	"context"
	"errors"
	"log/slog"
	"runtime"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/tun"

	"github.com/blue126/remotecc-client/internal/buildinfo"
	"github.com/blue126/remotecc-client/internal/core/codes"
	"github.com/blue126/remotecc-client/internal/core/control"
	"github.com/blue126/remotecc-client/internal/core/paths"
	"github.com/blue126/remotecc-client/internal/core/state"
	"github.com/blue126/remotecc-client/internal/core/trust"
	"github.com/blue126/remotecc-client/internal/core/update"
	"github.com/blue126/remotecc-client/internal/port"
)

// Deps carries what the daemon needs from outside the package.
type Deps struct {
	// Version is the semver of this build.
	Version string
	// Roots are the directories of the installation.
	Roots     paths.Roots
	Lock      port.InstanceLock
	FS        port.PrivFS
	Control   port.ControlListener
	Peers     port.PeerCred
	Clock     port.Clock
	NetConfig port.NetConfig
	Resolver  port.Resolver
	// NetEvents, when set, tells the daemon of wakes and of changes of the
	// network, after which the host of the route is looked up again and a
	// handshake started, and of changes of the routes, after which it looks
	// whether another interface occupies the addresses of the tunnel; nil
	// means no events.
	NetEvents port.NetEvents
	// OpenTUN makes a tunnel interface. It leaves nothing behind when it
	// fails. Nothing but the daemon uses the device it returns.
	OpenTUN func(mtu int) (tun.Device, error)
	// Bind, when set, returns what carries the encrypted packets of the next
	// tunnel; nil means UDP sockets.
	Bind func() conn.Bind
	// Log takes the log; nil discards it. Lines are written under locks of the
	// daemon and possibly of wireguard-go, so its handler must not block, not
	// panic and not call back into the daemon. Nothing is written once Run has
	// returned.
	Log *slog.Logger
	// Logs reads back what Log writes, for the command logs; nil means that
	// the command is refused. The files belong to it alone: FS never opens
	// them.
	Logs LogReader
	// Fetcher downloads updates. Without it, and in a development build,
	// there are none: the daemon does not look for them, check-update and
	// apply-update are refused, and staged/ and the highest version seen stay
	// as they are.
	Fetcher port.Fetcher
	// UpdateKeys verify the manifest of an update.
	UpdateKeys trust.ReleaseKeys
	// Procs starts the trial run of an update; nil means that apply-update is
	// refused.
	Procs port.ProcRunner
}

// ErrCleanup reports that the configuration of an interface may still be
// there.
var ErrCleanup = errors.New("daemon: the configuration of an interface could not be undone")

// ErrRestart reports that the daemon has ended, with nothing left, for another
// version to take its place: current points at that one, and the service
// manager has to start the daemon again.
var ErrRestart = errors.New("daemon: to be restarted")

// runError is an error of Run: a fixed text, and the code for it.
type runError struct {
	text string
	code codes.Code
	// The cause can hold anything. fmt would print some of it as a field of
	// this struct, but it prints a function only as an address.
	cause func() error
}

func (e *runError) Error() string { return "daemon: " + e.text }
func (e *runError) Unwrap() error { return e.cause() }

func failed(text string, code codes.Code, cause error) error {
	return &runError{text: text, code: code, cause: func() error { return cause }}
}

// Code returns the result code for what Run returned.
func Code(err error) codes.Code {
	var e *runError
	switch {
	case err == nil:
		return codes.OK
	case errors.As(err, &e):
		return e.code
	}
	return codes.InternalError
}

// Run is the daemon. It holds the instance lock for the whole call, keeps
// the tunnel and serves the control channel, until ctx is cancelled.
//
// It returns nil then. While it starts, that comes before every error: once
// ctx is cancelled Run returns nil, even when the lock is taken or a step
// fails. Otherwise it returns an error: when the lock is taken (errors.Is port.ErrInstanceHeld,
// before any other port is used), when it cannot start, when accepting
// control connections keeps failing, ErrRestart after a switch to another
// version, and, whatever made it stop, ErrCleanup when something of an
// interface may be left. The texts are fixed; errors.Is
// reaches the cause.
//
// When Run returns, the interface is closed, everything it started has
// ended and the lock is released. How long that takes is up to the ports
// alone.
func Run(ctx context.Context, deps Deps) error { return run(ctx, deps, realUp) }

func run(ctx context.Context, deps Deps, up upFunc) error {
	log := newLogger(deps.Log, deps.Clock)
	release, err := deps.Lock.Acquire()
	if err != nil {
		switch {
		case ctx.Err() != nil:
			return nil
		case errors.Is(err, port.ErrInstanceHeld):
			// The log, too, belongs to the other instance.
			return failed("another instance is running", codes.AlreadyRunning, err)
		}
		return startFailed(log, reasonLock, "cannot take the instance lock", err)
	}
	defer release()
	defer log.close() // before the lock is released
	return locked(ctx, deps, up, log)
}

// startFailed logs why the daemon cannot start, and returns the error for it.
func startFailed(log *logger, reason, text string, cause error) error {
	log.failed(slog.LevelError, msgStartFailed, reason, causeOf(cause))
	return failed(text, codes.InternalError, cause)
}

// locked is Run below the lock.
func locked(asked context.Context, deps Deps, up upFunc, log *logger) error {
	began := deps.Clock.Now()
	// The daemon also ends by itself, to be restarted.
	ctx, end := context.WithCancel(asked)
	defer end()
	cancelled := func() error {
		log.info(msgStopped, reasonRequested)
		return nil
	}
	files, err := paths.StateFiles(deps.Roots)
	if err != nil {
		return startFailed(log, reasonRoots, "invalid directories", err)
	}
	store, err := state.New(deps.FS, deps.Roots)
	if err != nil {
		return startFailed(log, reasonRoots, "invalid directories", err)
	}
	// AD-14: nothing of the installation is read before it is known that
	// no other account can have replaced it.
	if err := paths.CheckInstall(deps.FS, deps.Roots); err != nil {
		if ctx.Err() != nil {
			return cancelled()
		}
		log.failed(slog.LevelError, msgStartFailed, reasonInstallUnsafe, causeOf(err))
		// The returned error names the entry and the rule, never contents.
		return failed("the install directory is unsafe: "+err.Error(), codes.InstallPathUnsafe, err)
	}
	st, err := store.State()
	if ctx.Err() != nil {
		return cancelled()
	}
	if err != nil {
		return startFailed(log, fileReason("state", err), "cannot read the state", err)
	}
	employee := st.Employee.Identity()
	c := newController(ctx, deps, log, up, store, files.WGKey.Path, st.AutoCheck)
	c.stateDir, c.end = st.EmployeeStateDir, end // nothing runs yet
	defer c.stop()
	handlers := map[string]control.Handler{
		control.CmdStatus:       control.Handle(c.status),
		control.CmdUp:           control.Handle(c.up),
		control.CmdDown:         control.Handle(c.down),
		control.CmdRoute:        control.Handle(c.route),
		control.CmdSetAutoCheck: control.Handle(c.setAutoCheck),
	}
	if deps.Fetcher != nil && deps.Version != buildinfo.DevVersion {
		c.updater, err = update.NewUpdater(update.Config{
			Current: deps.Version, OS: runtime.GOOS, Arch: runtime.GOARCH, Roots: deps.Roots,
			Keys: deps.UpdateKeys, Store: store, FS: deps.FS, Fetcher: deps.Fetcher, Clock: deps.Clock,
		})
		if err != nil {
			return startFailed(log, reasonRoots, "invalid directories", err)
		}
		if c.resume(st.Switch) {
			log.info(msgStopped, reasonRestart)
			return ErrRestart
		}
		// Below the lock, and once all tasks have ended.
		defer func() {
			if asked.Err() == nil {
				return
			}
			if err := c.updater.Interrupted(); err != nil {
				log.failed(slog.LevelWarn, msgSwitchRecordFailed, "", causeOf(err))
			}
		}()
		handlers[control.CmdCheckUpdate] = control.Handle(c.checkUpdate)
		if deps.Procs != nil {
			handlers[control.CmdApplyUpdate] = control.Handle(c.applyUpdate)
		}
	}
	if err := update.RemoveTemps(deps.FS, deps.Roots); err != nil {
		log.failed(slog.LevelWarn, msgTempsFailed, "", causeOf(err))
	}
	if deps.Logs != nil {
		handlers[control.CmdLogs] = control.Handle(newLogPager(deps.Logs).logs)
	}
	srv, err := control.NewServer(control.Config{
		Employee: employee,
		Peers:    deps.Peers,
		Clock:    deps.Clock,
		Handlers: handlers,
		Report:   log.control,
	})
	if err != nil {
		return startFailed(log, reasonServer, "cannot set up the control channel", err)
	}

	endpoint := paths.ControlEndpoint()
	err = deps.Control.Cleanup(ctx, endpoint)
	if ctx.Err() != nil {
		return cancelled()
	}
	if err != nil {
		return startFailed(log, reasonEndpoint, "cannot clean up the control endpoint", err)
	}
	ln, err := deps.Control.Listen(ctx, endpoint, employee)
	if err != nil {
		if ctx.Err() != nil {
			return cancelled()
		}
		return startFailed(log, reasonListen, "cannot open the control endpoint", err)
	}

	// The current generation ends with ctx, and not only once Serve has
	// waited for its handlers.
	noticed := make(chan struct{})
	ignore := context.AfterFunc(ctx, func() {
		defer close(noticed)
		c.stop()
	})
	log.info(msgStarted, "")
	// The events end before the controller waits for its tasks.
	events, unfollow := context.WithCancel(ctx)
	defer unfollow()
	c.follow(events)
	c.beginDuty(began)
	c.start()
	c.startUpdates(events)
	err = srv.Serve(ctx, ln) // closes ln, also when ctx was cancelled meanwhile
	reason := reasonRequested
	if err != nil {
		reason = reasonControl
		log.failed(slog.LevelError, msgControl, "", causeOf(err))
		err = failed("the control channel failed", codes.InternalError, err)
	}
	if !ignore() {
		<-noticed
	}
	c.stop()
	unfollow()
	if !c.close() {
		log.info(msgStopped, reasonCleanup)
		return failed("cannot undo the configuration of an interface", codes.InternalError, errors.Join(ErrCleanup, err))
	}
	if err == nil && c.restarts() && asked.Err() == nil {
		log.info(msgStopped, reasonRestart)
		return ErrRestart
	}
	log.info(msgStopped, reason)
	return err
}
