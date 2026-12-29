package fake

import (
	"context"
	"errors"
	"net"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/blue126/remotecc-client/internal/port"
)

var _ port.ControlListener = (*ControlListener)(nil)

// ErrControlNotListening is returned by ControlListener.Dial before Listen.
var ErrControlNotListening = errors.New("fake: control endpoint is not listening")

// ErrControlInUse is returned by ControlListener.Listen while a listener is
// open.
var ErrControlInUse = errors.New("fake: control endpoint in use")

// ControlOp names a step of opening the control endpoint.
type ControlOp string

// Control endpoint steps.
const (
	ControlCleanup ControlOp = "cleanup"
	ControlListen  ControlOp = "listen"
	ControlAccept  ControlOp = "accept"
)

// ControlCall records one step.
type ControlCall struct {
	Op ControlOp
	// Endpoint is the argument of Cleanup and Listen.
	Endpoint string
	// Employee is the argument of Listen.
	Employee port.Identity
}

// ControlListener is an in-memory control endpoint over net.Pipe. Set the
// hooks before use.
type ControlListener struct {
	// OnCleanup and OnListen, when set, run inside the step; a non-nil
	// error makes the step fail with it.
	OnCleanup, OnListen func(ctx context.Context) error
	// OnAccept, when set, runs at the start of every Accept; a non-nil
	// error makes that Accept fail with it.
	OnAccept func() error

	mu    sync.Mutex
	calls []ControlCall
	open  *pipeListener
}

func (l *ControlListener) record(c ControlCall) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.calls = append(l.calls, c)
}

// Calls returns the steps so far, in order.
func (l *ControlListener) Calls() []ControlCall {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.calls)
}

// Cleanup implements port.ControlListener.
func (l *ControlListener) Cleanup(ctx context.Context, endpoint string) error {
	l.record(ControlCall{Op: ControlCleanup, Endpoint: endpoint})
	if l.OnCleanup != nil {
		return l.OnCleanup(ctx)
	}
	return nil
}

// Listen implements port.ControlListener.
func (l *ControlListener) Listen(ctx context.Context, endpoint string, employee port.Identity) (net.Listener, error) {
	l.record(ControlCall{Op: ControlListen, Endpoint: endpoint, Employee: employee})
	if l.OnListen != nil {
		if err := l.OnListen(ctx); err != nil {
			return nil, err
		}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.open != nil && !l.open.isClosed() {
		return nil, ErrControlInUse
	}
	l.open = &pipeListener{
		owner: l, endpoint: endpoint,
		conns: make(chan *ControlConn), closed: make(chan struct{}),
	}
	return l.open, nil
}

// Closed reports whether the listener was opened and then closed.
func (l *ControlListener) Closed() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.open != nil && l.open.isClosed()
}

// Dial connects to the open listener as a process of the account peer. It
// returns, once Accept has taken the connection, its two ends.
func (l *ControlListener) Dial(ctx context.Context, peer port.Identity) (client net.Conn, server *ControlConn, err error) {
	l.mu.Lock()
	open := l.open
	l.mu.Unlock()
	if open == nil {
		return nil, nil, ErrControlNotListening
	}
	client, end := net.Pipe()
	server = &ControlConn{Conn: end, Peer: peer}
	err = net.ErrClosed
	select {
	case open.conns <- server:
		return client, server, nil
	case <-open.closed:
	case <-ctx.Done():
		err = ctx.Err()
	}
	_ = client.Close()
	_ = end.Close()
	return nil, nil, err
}

// ControlConn is the server's end of a connection.
type ControlConn struct {
	net.Conn
	// Peer is the account that dialed.
	Peer   port.Identity
	reads  atomic.Int64
	closed atomic.Bool
}

// Close implements net.Conn.
func (c *ControlConn) Close() error {
	c.closed.Store(true)
	return c.Conn.Close()
}

// Closed reports whether the server has closed its end.
func (c *ControlConn) Closed() bool { return c.closed.Load() }

// Read implements net.Conn.
func (c *ControlConn) Read(p []byte) (int, error) {
	c.reads.Add(1)
	return c.Conn.Read(p)
}

// Reads returns how often Read was called.
func (c *ControlConn) Reads() int { return int(c.reads.Load()) }

type pipeListener struct {
	owner    *ControlListener
	endpoint string
	conns    chan *ControlConn
	once     sync.Once
	closed   chan struct{}
}

func (p *pipeListener) Accept() (net.Conn, error) {
	p.owner.record(ControlCall{Op: ControlAccept})
	if p.isClosed() {
		return nil, net.ErrClosed
	}
	if p.owner.OnAccept != nil {
		if err := p.owner.OnAccept(); err != nil {
			return nil, err
		}
	}
	select {
	case c := <-p.conns:
		return c, nil
	case <-p.closed:
		return nil, net.ErrClosed
	}
}

func (p *pipeListener) Close() error {
	err := net.ErrClosed
	p.once.Do(func() {
		close(p.closed)
		err = nil
	})
	return err
}

func (p *pipeListener) isClosed() bool {
	select {
	case <-p.closed:
		return true
	default:
		return false
	}
}

func (p *pipeListener) Addr() net.Addr { return pipeAddr(p.endpoint) }

// pipeAddr is the address of a pipeListener.
type pipeAddr string

func (pipeAddr) Network() string  { return "fake" }
func (a pipeAddr) String() string { return string(a) }
