package darwin

import (
	"context"
	"errors"
	"fmt"
	"net"
	"syscall"

	"github.com/blue126/remotecc-client/internal/port"
)

// ControlDialer is the port.ControlDialer of macOS: it connects to the Unix
// socket of the control endpoint.
type ControlDialer struct {
	endpoint string
}

var _ port.ControlDialer = (*ControlDialer)(nil)

// NewControlDialer returns a ControlDialer for the socket at endpoint.
func NewControlDialer(endpoint string) *ControlDialer { return &ControlDialer{endpoint: endpoint} }

// Dial implements port.ControlDialer. A socket that is missing, a path on
// the way that is not a directory, and a socket nobody listens on wrap
// port.ErrNoEndpoint; a socket or directory whose permissions refuse the
// account wraps port.ErrRefused. The errno stays in the chain.
func (d *ControlDialer) Dial(ctx context.Context) (net.Conn, error) {
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "unix", d.endpoint)
	if err == nil {
		return conn, nil
	}
	var errno syscall.Errno
	if errors.As(err, &errno) {
		switch errno {
		case syscall.ENOENT, syscall.ENOTDIR, syscall.ECONNREFUSED:
			return nil, fmt.Errorf("darwin: dial the control endpoint: %w: %w", port.ErrNoEndpoint, err)
		case syscall.EACCES, syscall.EPERM:
			return nil, fmt.Errorf("darwin: dial the control endpoint: %w: %w", port.ErrRefused, err)
		}
	}
	return nil, fmt.Errorf("darwin: dial the control endpoint: %w", err)
}
