package port

import (
	"context"
	"net"
)

// ControlListener opens the local endpoint of the control channel.
//
// The caller must hold InstanceLock before it calls either method, and must
// not release the lock before the listener is closed: without the lock,
// Cleanup could remove the endpoint of a running daemon.
//
// The order is Cleanup, Listen, then the first Accept. A step is skipped
// when the one before it failed. Both methods return within a bounded time
// once ctx is cancelled.
type ControlListener interface {
	// Cleanup removes what a previous daemon left at endpoint. It removes
	// nothing but a socket owned by root, and succeeds when there is
	// nothing. Anything else at endpoint is kept and is an error. A
	// directory on the way to the root that is a symbolic link, or that an
	// account other than root can write to, is an error even when there is
	// nothing at endpoint; nothing is removed then. On Windows there is
	// nothing to do.
	Cleanup(ctx context.Context, endpoint string) error
	// Listen opens endpoint for employee and root/SYSTEM alone. The
	// permissions are in force before any peer can connect, and remote
	// clients are refused. An endpoint already in use is an error. A
	// missing parent directory is made writable by root only. On failure
	// nothing is left behind.
	Listen(ctx context.Context, endpoint string, employee Identity) (net.Listener, error)
}
