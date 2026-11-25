package daemon

import (
	"context"
	"errors"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/tun"

	"github.com/blue126/remotecc-client/internal/core/codes"
	"github.com/blue126/remotecc-client/internal/core/control"
	"github.com/blue126/remotecc-client/internal/core/paths"
	"github.com/blue126/remotecc-client/internal/core/state"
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
	// OpenTUN makes a tunnel interface. It leaves nothing behind when it
	// fails. Nothing but the daemon uses the device it returns.
	OpenTUN func(mtu int) (tun.Device, error)
	// Bind, when set, returns what carries the encrypted packets of the next
	// tunnel; nil means UDP sockets.
	Bind func() conn.Bind
}

// ErrCleanup reports that the configuration of an interface may still be
// there.
var ErrCleanup = errors.New("daemon: the configuration of an interface could not be undone")

// runError is an error of Run: a fixed text, and the code for it.
type runError struct {
	text  string
	code  codes.Code
	cause error
}

func (e *runError) Error() string { return "daemon: " + e.text }
func (e *runError) Unwrap() error { return e.cause }

func failed(text string, cause error) error {
	return &runError{text: text, code: codes.InternalError, cause: cause}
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
// control connections keeps failing, and, whatever made it stop, ErrCleanup
// when something of an interface may be left. The texts are fixed; errors.Is
// reaches the cause.
//
// When Run returns, the interface is closed, everything it started has
// ended and the lock is released. How long that takes is up to the ports
// alone.
func Run(ctx context.Context, deps Deps) error { return run(ctx, deps, realUp) }

func run(ctx context.Context, deps Deps, up upFunc) error {
	release, err := deps.Lock.Acquire()
	if err != nil {
		switch {
		case ctx.Err() != nil:
			return nil
		case errors.Is(err, port.ErrInstanceHeld):
			return &runError{text: "another instance is running", code: codes.AlreadyRunning, cause: err}
		}
		return failed("cannot take the instance lock", err)
	}
	defer release()
	return locked(ctx, deps, up)
}

// locked is Run below the lock.
func locked(ctx context.Context, deps Deps, up upFunc) error {
	files, err := paths.StateFiles(deps.Roots)
	if err != nil {
		return failed("invalid directories", err)
	}
	store, err := state.New(deps.FS, deps.Roots)
	if err != nil {
		return failed("invalid directories", err)
	}
	st, err := store.State()
	if ctx.Err() != nil {
		return nil
	}
	if err != nil {
		return failed("cannot read the state", err)
	}
	employee := st.Employee.Identity()
	c := newController(ctx, deps, up, store, files.WGKey.Path, st.AutoCheck)
	defer c.stop()
	srv, err := control.NewServer(control.Config{
		Employee: employee,
		Peers:    deps.Peers,
		Clock:    deps.Clock,
		Handlers: map[string]control.Handler{
			control.CmdStatus: control.Handle(c.status),
			control.CmdUp:     control.Handle(c.up),
			control.CmdDown:   control.Handle(c.down),
		},
	})
	if err != nil {
		return failed("cannot set up the control channel", err)
	}

	endpoint := paths.ControlEndpoint()
	err = deps.Control.Cleanup(ctx, endpoint)
	if ctx.Err() != nil {
		return nil
	}
	if err != nil {
		return failed("cannot clean up the control endpoint", err)
	}
	ln, err := deps.Control.Listen(ctx, endpoint, employee)
	if err != nil {
		if ctx.Err() != nil {
			return nil
		}
		return failed("cannot open the control endpoint", err)
	}

	// The current generation ends with ctx, and not only once Serve has
	// waited for its handlers.
	noticed := make(chan struct{})
	ignore := context.AfterFunc(ctx, func() {
		defer close(noticed)
		c.stop()
	})
	c.start()
	err = srv.Serve(ctx, ln) // closes ln, also when ctx was cancelled meanwhile
	if err != nil {
		err = failed("the control channel failed", err)
	}
	if !ignore() {
		<-noticed
	}
	c.stop()
	if !c.close() {
		return failed("cannot undo the configuration of an interface", errors.Join(ErrCleanup, err))
	}
	return err
}
