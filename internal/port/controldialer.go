package port

import (
	"context"
	"errors"
	"net"
)

// Errors of ControlDialer. Dial wraps one of them when it can tell why the
// connection failed; errors.Is matches them.
var (
	// ErrNoEndpoint reports that there is no control endpoint, or that
	// nobody listens on it: the daemon does not run.
	ErrNoEndpoint = errors.New("no daemon listens on the control endpoint")
	// ErrRefused reports that the system refused the connection to the
	// control endpoint: the account may not connect to it.
	ErrRefused = errors.New("the system refused the connection to the control endpoint")
)

// ControlDialer connects to the control endpoint of the daemon. The
// endpoint is fixed when the implementation is made.
type ControlDialer interface {
	// Dial returns a connection to the control endpoint. It returns within
	// a bounded time once ctx is done. A missing endpoint, or one without a
	// listener, wraps ErrNoEndpoint; a connection that the system refuses
	// for the permissions of the endpoint wraps ErrRefused. The connection
	// carries no protocol yet: that is up to the caller.
	Dial(ctx context.Context) (net.Conn, error)
}
