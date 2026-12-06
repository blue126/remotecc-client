package fake

import (
	"context"
	"net"
	"sync"

	"github.com/blue126/remotecc-client/internal/port"
)

var _ port.ControlDialer = (*ControlDialer)(nil)

// ControlDialer is an in-memory way to the control endpoint. Dial answers,
// in this order of precedence: with Err; through Listener, as a process of
// Peer, so that a real control server can serve the connection; or with a
// net.Pipe whose other end goes to Handler, a scripted daemon. Without any
// of them, Dial fails with port.ErrNoEndpoint. Set the fields before use.
type ControlDialer struct {
	// Err, when set, is returned by every Dial.
	Err error
	// Listener and Peer: Dial connects to Listener as Peer.
	Listener *ControlListener
	Peer     port.Identity
	// Handler serves the other end of each connection on a goroutine of its
	// own. It should close the connection when it is done.
	Handler func(conn net.Conn)

	mu    sync.Mutex
	dials int
	wg    sync.WaitGroup
}

// Dial implements port.ControlDialer.
func (d *ControlDialer) Dial(ctx context.Context) (net.Conn, error) {
	d.mu.Lock()
	d.dials++
	d.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	switch {
	case d.Err != nil:
		return nil, d.Err
	case d.Listener != nil:
		client, _, err := d.Listener.Dial(ctx, d.Peer)
		return client, err
	case d.Handler != nil:
		client, server := net.Pipe()
		d.wg.Add(1)
		go func() {
			defer d.wg.Done()
			d.Handler(server)
		}()
		return client, nil
	}
	return nil, port.ErrNoEndpoint
}

// Dials returns how often Dial was called.
func (d *ControlDialer) Dials() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.dials
}

// Wait waits until every Handler has returned.
func (d *ControlDialer) Wait() { d.wg.Wait() }
