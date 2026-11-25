package daemon

import (
	"context"
	"fmt"

	"github.com/blue126/remotecc-client/internal/core/codes"
	"github.com/blue126/remotecc-client/internal/core/control"
	"github.com/blue126/remotecc-client/internal/core/paths"
	"github.com/blue126/remotecc-client/internal/port"
)

// Deps carries what the daemon needs from outside the package.
type Deps struct {
	// Version is the semver of this build.
	Version string
	// Employee is the registered employee.
	Employee port.Identity
	Control  port.ControlListener
	Peers    port.PeerCred
	Clock    port.Clock
}

// Run serves the control channel until ctx is cancelled, and then returns
// nil. It returns an error when the registered employee is not valid, when
// the endpoint cannot be opened, or when accepting keeps failing.
//
// Run removes a leftover endpoint on entry and has closed the listener when
// it returns, so the caller must hold port.InstanceLock for the whole call.
func Run(ctx context.Context, deps Deps) error {
	srv, err := control.NewServer(control.Config{
		Employee: deps.Employee,
		Peers:    deps.Peers,
		Clock:    deps.Clock,
		Handlers: map[string]control.Handler{
			control.CmdStatus: control.Handle(status(deps.Version)),
		},
	})
	if err != nil {
		return fmt.Errorf("daemon: %w", err)
	}

	endpoint := paths.ControlEndpoint()
	err = deps.Control.Cleanup(ctx, endpoint)
	if ctx.Err() != nil {
		return nil
	}
	if err != nil {
		return fmt.Errorf("daemon: clean up control endpoint: %w", err)
	}
	ln, err := deps.Control.Listen(ctx, endpoint, deps.Employee)
	if err != nil {
		if ctx.Err() != nil {
			return nil
		}
		return fmt.Errorf("daemon: open control endpoint: %w", err)
	}
	// Serve closes ln, also when ctx was cancelled meanwhile.
	if err := srv.Serve(ctx, ln); err != nil {
		return fmt.Errorf("daemon: %w", err)
	}
	return nil
}

// status returns what handles control.CmdStatus.
func status(version string) func(context.Context, control.NoArgs) (control.Result, error) {
	return func(context.Context, control.NoArgs) (control.Result, error) {
		return control.Result{Code: codes.OK, Data: control.StatusData{Version: version}}, nil
	}
}
