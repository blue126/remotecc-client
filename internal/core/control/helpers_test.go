package control

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/blue126/remotecc-client/internal/core/codes"
	"github.com/blue126/remotecc-client/internal/port"
	"github.com/blue126/remotecc-client/internal/port/fake"
)

// patience bounds every wait of a test in real time. Nothing waits that long
// unless the test fails.
const patience = 20 * time.Second

const (
	hello     = `{"v":"1.0"}`
	statusReq = `{"id":"s","cmd":"status"}`
	statusOK  = `{"id":"s","code":"OK","data":{"version":"1.2.3"},"next":null}`
	busy      = `{"id":null,"code":"CONTROL_BUSY","data":null,"next":null}`
	denied    = `{"id":null,"code":"NOT_AUTHORIZED","data":null,"next":null}`
	mismatch  = `{"id":null,"code":"PROTOCOL_MISMATCH","data":null,"next":null}`
	rejected  = `{"id":null,"code":"COMMAND_REJECTED","data":null,"next":null}`
)

var (
	employee = port.Identity{Kind: port.IdentityUID, Value: "501"}
	root     = port.Identity{Kind: port.IdentityUID, Value: "0"}
)

func statusHandler(context.Context, NoArgs) (Result, error) {
	return Result{Code: codes.OK, Data: map[string]string{"version": "1.2.3"}}, nil
}

// recorder counts what the hooks report.
type recorder struct {
	mu      sync.Mutex
	seen    map[net.Conn]map[phase]int
	tasks   int
	started int
	conns   int
	changed chan struct{}
}

func (r *recorder) phase(conn net.Conn, p phase) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.seen[conn] == nil {
		r.seen[conn] = map[phase]int{}
	}
	r.seen[conn][p]++
	r.notify()
}

// notify is called with mu held.
func (r *recorder) notify() {
	close(r.changed)
	r.changed = make(chan struct{})
}

func (r *recorder) setConns(n int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.conns = n
	r.notify()
}

func (r *recorder) task(delta int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.tasks += delta
	r.started += max(delta, 0)
	r.notify()
}

func (r *recorder) count(conn net.Conn, p phase) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.seen[conn][p]
}

// until waits until done, which is called with mu held, reports true.
func (r *recorder) until(done func() bool) bool {
	limit := time.After(patience)
	for {
		r.mu.Lock()
		ok, changed := done(), r.changed
		r.mu.Unlock()
		if ok {
			return true
		}
		select {
		case <-changed:
		case <-limit:
			return false
		}
	}
}

// await waits until phase p of conn was reported n times.
func (r *recorder) await(conn net.Conn, p phase, n int) error {
	if !r.until(func() bool { return r.seen[conn][p] >= n }) {
		return fmt.Errorf("phase %q: seen %d times, want %d", p, r.count(conn, p), n)
	}
	return nil
}

// receive takes a value from ch.
func receive[T any](t *testing.T, ch <-chan T) (v T) {
	t.Helper()
	select {
	case v = <-ch:
	case <-time.After(patience):
		t.Fatal("nothing to receive")
	}
	return v
}

// hookListener runs accepted before Accept returns a connection, and closing
// before it closes.
type hookListener struct {
	net.Listener
	accepted func(net.Conn)
	closing  func()
}

func (l *hookListener) Close() error {
	if l.closing != nil {
		l.closing()
	}
	return l.Listener.Close()
}

func (l *hookListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err == nil && l.accepted != nil {
		l.accepted(c)
	}
	return c, err
}

// options change what start does.
type options struct {
	employee port.Identity // default: employee
	handlers map[string]Handler
	identify func(net.Conn) (port.Identity, error) // default: as dialed
	onAccept func() error
	accepted func(h *harness, conn net.Conn)
	closing  func()
	report   func(Event)
	wantErr  error
	// inner, when set, is the listener that Serve accepts from. The harness
	// then has no fake ControlListener: lis is nil.
	inner closedListener
}

// closedListener is a listener that reports whether it was closed.
type closedListener interface {
	net.Listener
	Closed() bool
}

// harness is a running server.
type harness struct {
	t      *testing.T
	clock  *fake.Clock
	lis    *fake.ControlListener
	ln     net.Listener
	closed func() bool // reports whether the inner listener was closed
	rec    *recorder
	cancel context.CancelFunc
	done   chan struct{} // closed when Serve returned
	err    error

	mu         sync.Mutex
	identified map[net.Conn]int
}

// start runs a server. When the test ends, the server is stopped; it must
// then have returned, with everything that it started and every timer gone.
func start(t *testing.T, o options) *harness {
	t.Helper()
	h := &harness{
		t:          t,
		clock:      fake.NewClock(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)),
		rec:        &recorder{seen: map[net.Conn]map[phase]int{}, changed: make(chan struct{})},
		done:       make(chan struct{}),
		identified: map[net.Conn]int{},
	}
	if o.identify == nil {
		o.identify = fake.PeerOf
	}
	if o.employee == (port.Identity{}) {
		o.employee = employee
	}
	if o.handlers == nil {
		o.handlers = map[string]Handler{}
	}
	if _, ok := o.handlers[CmdStatus]; !ok {
		o.handlers[CmdStatus] = Handle(statusHandler)
	}
	srv, err := NewServer(Config{
		Employee: o.employee,
		Peers: &fake.PeerCred{ByConn: func(c net.Conn) (port.Identity, error) {
			h.mu.Lock()
			h.identified[c]++
			h.mu.Unlock()
			return o.identify(c)
		}},
		Clock:    h.clock,
		Handlers: o.handlers,
		Report:   o.report,
	})
	if err != nil {
		t.Fatal(err)
	}
	srv.hooks = hooks{phase: h.rec.phase, task: h.rec.task, conns: h.rec.setConns}
	var inner net.Listener
	if o.inner != nil {
		inner, h.closed = o.inner, o.inner.Closed
	} else {
		h.lis = &fake.ControlListener{OnAccept: o.onAccept}
		inner, err = h.lis.Listen(context.Background(), "endpoint", o.employee)
		if err != nil {
			t.Fatal(err)
		}
		h.closed = h.lis.Closed
	}
	ln := &hookListener{Listener: inner, closing: o.closing}
	if o.accepted != nil {
		ln.accepted = func(c net.Conn) { o.accepted(h, c) }
	}
	h.ln = ln
	ctx, cancel := context.WithCancel(context.Background())
	h.cancel = cancel
	go func() {
		defer close(h.done)
		h.err = srv.Serve(ctx, ln)
	}()
	t.Cleanup(func() {
		cancel()
		h.stopped(o.wantErr)
	})
	return h
}

// stopped waits until Serve returned and checks that nothing is left.
func (h *harness) stopped(wantErr error) {
	h.t.Helper()
	select {
	case <-h.done:
	case <-time.After(patience):
		h.t.Fatal("Serve did not return")
	}
	if wantErr == nil && h.err != nil || !errors.Is(h.err, wantErr) {
		h.t.Errorf("Serve: %v, want %v", h.err, wantErr)
	}
	h.rec.mu.Lock()
	tasks, started := h.rec.tasks, h.rec.started
	h.rec.mu.Unlock()
	if tasks != 0 || started == 0 {
		h.t.Errorf("%d of %d tasks left", tasks, started)
	}
	gone, cancel := context.WithCancel(context.Background())
	cancel()
	if err := h.clock.BlockUntil(gone, 1); err == nil {
		h.t.Error("a timer is left")
	}
	if !h.closed() {
		h.t.Error("the listener is open")
	}
}

func (h *harness) await(conn net.Conn, p phase, n int) {
	h.t.Helper()
	if err := h.rec.await(conn, p, n); err != nil {
		h.t.Fatal(err)
	}
}

func (h *harness) identifications(conn net.Conn) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.identified[conn]
}

// client is the client's end of a connection.
type client struct {
	net.Conn
	h      *harness
	t      *testing.T
	server *fake.ControlConn
	r      *bufio.Reader
}

// dial connects as peer and returns once Accept took the connection.
func (h *harness) dial(peer port.Identity) *client {
	h.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), patience)
	defer cancel()
	conn, server, err := h.lis.Dial(ctx, peer)
	if err != nil {
		h.t.Fatal(err)
	}
	h.t.Cleanup(func() { _ = conn.Close() })
	// It fails when the server has closed the connection already.
	_ = conn.SetDeadline(time.Now().Add(patience))
	return &client{Conn: conn, h: h, t: h.t, server: server, r: bufio.NewReaderSize(conn, 2*MaxLine)}
}

// connect dials as the employee and completes the handshake.
func (h *harness) connect() *client {
	h.t.Helper()
	c := h.dial(employee)
	c.send(hello + "\n")
	c.expect(hello)
	c.await(phaseIdle, 1)
	return c
}

func (c *client) await(p phase, n int) {
	c.t.Helper()
	c.h.await(c.server, p, n)
}

// send writes s and returns when the server has read all of it.
func (c *client) send(s string) {
	c.t.Helper()
	if _, err := io.WriteString(c.Conn, s); err != nil {
		c.t.Fatalf("send: %v", err)
	}
}

// receive returns the next line without its newline.
func (c *client) receive() string {
	c.t.Helper()
	line, err := c.r.ReadString('\n')
	if err != nil {
		c.t.Fatalf("receive: %q, %v", line, err)
	}
	if len(line) > MaxLine {
		c.t.Fatalf("receive: %d bytes", len(line))
	}
	return line[:len(line)-1]
}

func (c *client) expect(want string) {
	c.t.Helper()
	if got := c.receive(); got != want {
		c.t.Fatalf("received %s\nwant %s", got, want)
	}
}

// status checks that the connection works.
func (c *client) status() {
	c.t.Helper()
	c.send(statusReq + "\n")
	c.expect(statusOK)
}

// closed checks that the server closed the connection, with nothing more to
// read and its slot free.
func (c *client) closed() {
	c.t.Helper()
	c.await(phaseEnded, 1) // first, or a blocked write could still succeed
	c.end()
}

// end checks that there is nothing more to read.
func (c *client) end() {
	c.t.Helper()
	if b, err := c.r.ReadByte(); !errors.Is(err, io.EOF) {
		c.t.Fatalf("read %q, %v, want the end", b, err)
	}
}

// untilClosed is an identify function that blocks until conn is closed.
func untilClosed(conn net.Conn) (port.Identity, error) {
	_, err := conn.(*fake.ControlConn).Conn.Read(make([]byte, 1)) // not counted
	return port.Identity{}, err
}

// blocker is a handler that tests release.
type blocker struct {
	entered chan struct{}
	release chan struct{}
}

func newBlocker() *blocker {
	return &blocker{make(chan struct{}, 64), make(chan struct{})}
}

// handle waits for release, or for ctx.
func (b *blocker) handle(ctx context.Context, _ NoArgs) (Result, error) {
	b.entered <- struct{}{}
	select {
	case <-b.release:
		return Result{Code: codes.OK}, nil
	case <-ctx.Done():
		return Result{}, ctx.Err()
	}
}
