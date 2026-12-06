package control

import (
	"context"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/blue126/remotecc-client/internal/port"
	"github.com/blue126/remotecc-client/internal/port/fake"
)

const tick = time.Nanosecond

var stranger = port.Identity{Kind: port.IdentityUID, Value: "502"}

// TestLimits keeps the limits at what the protocol promises.
func TestLimits(t *testing.T) {
	for name, tc := range map[string]struct{ got, want int64 }{
		"line":            {MaxLine, 4096},
		"id":              {maxID, 64},
		"sessions":        {maxSessions, 16},
		"refusals":        {maxRefusals, 16},
		"accept failures": {maxAcceptFailures, 10},
		"accept retry":    {int64(acceptRetry), 1_000_000_000},
		"handshake":       {int64(handshakeTimeout), 5_000_000_000},
		"write":           {int64(writeTimeout), 5_000_000_000},
		"idle":            {int64(idleTimeout), 300_000_000_000},
		"request":         {int64(requestTimeout), 600_000_000_000},
	} {
		if tc.got != tc.want {
			t.Errorf("%s: %d, want %d", name, tc.got, tc.want)
		}
	}
}

// ---- slots ----

func TestSeventeenthConnection(t *testing.T) {
	h := start(t, options{})
	var clients []*client
	for range maxSessions {
		clients = append(clients, h.connect())
	}
	c := h.dial(employee)
	c.expect(busy)
	c.closed()
	if c.server.Reads() != 0 || h.identifications(c.server) != 0 {
		t.Errorf("%d reads, %d identifications", c.server.Reads(), h.identifications(c.server))
	}
	for _, c := range clients {
		c.status()
	}
	_ = clients[3].Close()
	clients[3].await(phaseEnded, 1)
	h.connect().status()
	h.dial(employee).expect(busy)
}

// TestEveryStageTakesASlot fills the slots with connections that never get
// past the handshake.
func TestEveryStageTakesASlot(t *testing.T) {
	var block sync.Map
	h := start(t, options{
		identify: func(c net.Conn) (port.Identity, error) {
			if _, ok := block.Load(c.(*fake.ControlConn).Peer); ok {
				return untilClosed(c)
			}
			return fake.PeerOf(c)
		},
	})
	block.Store(root, true)
	var pending []*client
	for range maxSessions / 4 {
		c := h.dial(root)
		c.await(phaseIdentify, 1)
		pending = append(pending, c)
		c = h.dial(stranger) // does not read the refusal
		c.await(phaseHandshakeWrite, 1)
		pending = append(pending, c)
		c = h.dial(employee)
		c.await(phaseHandshakeRead, 1)
		pending = append(pending, c)
		c = h.dial(employee)
		c.send(hello + "\n") // does not read the answer
		c.await(phaseHandshakeWrite, 1)
		pending = append(pending, c)
	}
	c := h.dial(employee)
	c.expect(busy)
	c.closed()

	h.clock.Advance(handshakeTimeout)
	for _, c := range pending {
		c.closed()
	}
	for range maxSessions {
		h.connect().status()
	}
}

func TestBlockedRefusals(t *testing.T) {
	h := start(t, options{})
	var sessions, refused, dropped []*client
	for range maxSessions {
		sessions = append(sessions, h.connect())
	}
	for range maxRefusals {
		refused = append(refused, h.dial(employee))
	}
	for _, c := range refused {
		c.await(phaseRefuse, 1)
	}
	for range 5 {
		dropped = append(dropped, h.dial(employee))
	}
	for _, c := range dropped {
		c.await(phaseDropped, 1)
		c.end()
	}
	for _, c := range append(refused, dropped...) {
		if c.server.Reads() != 0 || h.identifications(c.server) != 0 {
			t.Errorf("%d reads, %d identifications", c.server.Reads(), h.identifications(c.server))
		}
	}

	// One that reads makes room for one more.
	h.clock.Advance(handshakeTimeout - tick)
	refused[0].expect(busy)
	refused[0].closed()
	last := h.dial(employee)
	last.await(phaseRefuse, 1)

	h.clock.Advance(tick)
	for _, c := range refused[1:] {
		c.closed()
	}
	last.expect(busy)
	last.closed()
	for range maxRefusals {
		c := h.dial(employee)
		c.await(phaseRefuse, 1)
	}
	for _, c := range sessions {
		c.status()
	}
}

// ---- time limits ----

func TestHandshakeLimit(t *testing.T) {
	t.Run("read", func(t *testing.T) {
		h := start(t, options{})
		in := h.dial(employee)
		late := h.dial(employee)
		in.await(phaseHandshakeRead, 1)
		late.await(phaseHandshakeRead, 1)
		h.clock.Advance(handshakeTimeout - tick)
		in.send(hello + "\n")
		in.expect(hello)
		in.await(phaseIdle, 1)
		late.send(hello) // half a line
		h.clock.Advance(tick)
		late.closed()
		in.status()
	})
	t.Run("write", func(t *testing.T) {
		h := start(t, options{})
		in, late := h.dial(employee), h.dial(employee)
		in.await(phaseHandshakeRead, 1)
		late.await(phaseHandshakeRead, 1)
		h.clock.Advance(4900 * time.Millisecond)
		in.send(hello + "\n")
		late.send(hello + "\n")
		in.await(phaseHandshakeWrite, 1)
		late.await(phaseHandshakeWrite, 1)
		h.clock.Advance(100*time.Millisecond - tick)
		in.expect(hello)
		in.await(phaseIdle, 1)
		h.clock.Advance(tick)
		late.closed()
		in.status()
	})
	t.Run("refusals", func(t *testing.T) {
		h := start(t, options{})
		unknown, old := h.dial(stranger), h.dial(employee)
		unknown.await(phaseHandshakeWrite, 1)
		old.send(`{"v":"2.0"}` + "\n")
		old.await(phaseHandshakeWrite, 1)
		h.clock.Advance(handshakeTimeout)
		unknown.closed()
		old.closed()
	})
}

func TestIdentificationThatNeverReturns(t *testing.T) {
	h := start(t, options{identify: func(c net.Conn) (port.Identity, error) {
		if c.(*fake.ControlConn).Peer == root {
			return untilClosed(c)
		}
		return fake.PeerOf(c)
	}})
	other := h.connect()
	var stuck []*client
	for range maxSessions - 1 {
		c := h.dial(root)
		c.await(phaseIdentify, 1)
		stuck = append(stuck, c)
	}
	h.clock.Advance(handshakeTimeout - tick)
	other.status()
	h.dial(employee).expect(busy)
	h.clock.Advance(tick)
	for _, c := range stuck {
		c.closed()
	}
	other.status()
	h.connect().status()
}

// TestIdentificationInTheLastMoment lets Identify succeed when the time is
// already up.
func TestIdentificationInTheLastMoment(t *testing.T) {
	proceed := make(chan struct{})
	h := start(t, options{identify: func(c net.Conn) (port.Identity, error) {
		<-proceed
		return fake.PeerOf(c)
	}})
	c := h.dial(employee)
	c.await(phaseIdentify, 1)
	h.clock.Advance(handshakeTimeout)
	c.end()
	close(proceed)
	c.closed()
}

func TestIdleLimit(t *testing.T) {
	for name, requests := range map[string]int{"first request": 0, "between requests": 2} {
		for stage, part := range map[string]string{"nothing": "", "half a line": statusReq[:10]} {
			t.Run(name+", "+stage, func(t *testing.T) {
				h := start(t, options{})
				in, late := h.connect(), h.connect()
				for _, c := range []*client{in, late} {
					for range requests {
						c.status()
					}
					c.await(phaseIdle, requests+1)
				}
				h.clock.Advance(idleTimeout / 2)
				for _, c := range []*client{in, late} {
					if part != "" {
						c.send(part) // does not start the time again
					}
				}
				h.clock.Advance(idleTimeout/2 - tick)
				in.send(statusReq[len(part):] + "\n")
				in.expect(statusOK)
				in.await(phaseIdle, requests+2)
				h.clock.Advance(tick)
				late.closed()
				in.status()
			})
		}
	}
}

// TestIdleTimeStartsAfterTheResponse also counts handling out.
func TestIdleTimeStartsAfterTheResponse(t *testing.T) {
	b := newBlocker()
	h := start(t, options{handlers: map[string]Handler{CmdUp: Handle(b.handle)}})
	c := h.connect()
	c.send(`{"id":"1","cmd":"up"}` + "\n")
	c.await(phaseHandle, 1)
	h.clock.Advance(idleTimeout + time.Minute)
	close(b.release)
	c.await(phaseWrite, 1)
	h.clock.Advance(writeTimeout - tick)
	c.expect(`{"id":"1","code":"OK","data":null,"next":null}`)
	c.await(phaseIdle, 2)
	h.clock.Advance(idleTimeout - tick)
	c.status()
	c.await(phaseIdle, 3)
	h.clock.Advance(idleTimeout)
	c.closed()
}

func TestWriteLimit(t *testing.T) {
	for name, req := range map[string]string{
		"response": statusReq + "\n", "rejection": "x\n", "too long": strings.Repeat("x", MaxLine),
	} {
		t.Run(name, func(t *testing.T) {
			h := start(t, options{})
			late := h.connect()
			late.send(req)
			late.await(phaseWrite, 1)
			h.clock.Advance(writeTimeout - tick)
			// Reading some of it does not start the time again.
			if _, err := io.ReadFull(late.Conn, make([]byte, 8)); err != nil {
				t.Fatal(err)
			}
			h.clock.Advance(tick)
			late.await(phaseEnded, 1)

			in := h.connect()
			in.send(statusReq + "\n")
			in.await(phaseWrite, 1)
			h.clock.Advance(writeTimeout - tick)
			in.expect(statusOK)
			in.await(phaseIdle, 2)
			h.clock.Advance(tick)
			in.status()
		})
	}
}

func TestRequestLimit(t *testing.T) {
	causes := make(chan error, 1)
	b := newBlocker()
	h := start(t, options{handlers: map[string]Handler{
		CmdDown: Handle(func(ctx context.Context, _ NoArgs) (Result, error) {
			<-ctx.Done()
			causes <- context.Cause(ctx)
			return Result{}, ctx.Err()
		}),
		CmdUp: Handle(b.handle),
	}})
	for _, cmd := range []string{CmdDown, CmdUp} {
		c := h.connect()
		c.send(`{"id":"1","cmd":"` + cmd + `"}` + "\n")
		c.await(phaseHandle, 1)
		h.clock.Advance(requestTimeout - tick)
		if len(causes) != 0 {
			t.Error("cancelled too early")
		}
		if cmd == CmdUp {
			close(b.release)
			c.expect(`{"id":"1","code":"OK","data":null,"next":null}`)
			continue
		}
		h.clock.Advance(tick)
		c.expect(`{"id":"1","code":"INTERNAL_ERROR","data":null,"next":null}`)
		if cause := receive(t, causes); !errors.Is(cause, context.DeadlineExceeded) {
			t.Errorf("cause %v", cause)
		}
		c.status()
	}
}

func TestHandlersGiveTheirSlotBack(t *testing.T) {
	b := newBlocker()
	h := start(t, options{handlers: map[string]Handler{CmdUp: Handle(b.handle)}})
	var clients []*client
	for range maxSessions {
		c := h.connect()
		c.send(`{"id":"1","cmd":"up"}` + "\n")
		c.await(phaseHandle, 1)
		_ = c.Close()
		clients = append(clients, c)
	}
	h.dial(employee).expect(busy)
	h.clock.Advance(requestTimeout)
	for _, c := range clients {
		c.await(phaseEnded, 1)
	}
	h.connect().status()
}

// TestNothingPilesUp checks that a running server gives back, with every
// request and every connection, what it took.
func TestNothingPilesUp(t *testing.T) {
	h := start(t, options{})
	settle := func(what string, tasks, conns int) {
		t.Helper()
		if !h.rec.until(func() bool { return h.rec.tasks == tasks && h.rec.conns == conns }) {
			h.rec.mu.Lock()
			defer h.rec.mu.Unlock()
			t.Fatalf("%s: %d tasks, %d connections, want %d, %d", what, h.rec.tasks, h.rec.conns, tasks, conns)
		}
	}
	settle("start", 1, 0) // the one that waits for the stop
	c := h.connect()
	settle("idle", 3, 1) // and the session, and its time limit
	for range 5 {
		c.status()
	}
	c.await(phaseIdle, 6)
	settle("after requests", 3, 1)
	_ = c.Close()
	settle("closed", 1, 0)
	for range 5 {
		c := h.connect()
		c.status()
		_ = c.Close()
		h.dial(stranger).expect(denied)
	}
	settle("after connections", 1, 0)
	for range maxSessions {
		h.connect()
	}
	for range 5 {
		c := h.dial(employee)
		c.expect(busy)
		c.closed()
	}
	settle("after refusals", 1+2*maxSessions, maxSessions)
}

// ---- accept errors ----

var errAccept = errors.New("accept failed")

// failing returns an OnAccept hook that fails for the calls, counted from
// 1, that bad reports.
func failing(bad func(n int) bool) func() error {
	n := 0
	return func() error {
		n++
		if bad(n) {
			return errAccept
		}
		return nil
	}
}

func (h *harness) accepts() int {
	n := 0
	for _, c := range h.lis.Calls() {
		if c.Op == fake.ControlAccept {
			n++
		}
	}
	return n
}

func TestAcceptRecovers(t *testing.T) {
	// 9 failures, a connection, 9 failures, a connection.
	h := start(t, options{onAccept: failing(func(n int) bool { return n%10 != 0 && n < 20 })})
	for i := range 18 {
		h.await(nil, phaseRetry, i+1)
		before := h.accepts()
		h.clock.Advance(acceptRetry - tick)
		if n := h.accepts(); n != before {
			t.Fatalf("retried too early: %d, %d", before, n)
		}
		h.clock.Advance(tick)
		if i == 8 {
			h.connect().status()
		}
	}
	h.connect().status()
}

func TestAcceptGivesUp(t *testing.T) {
	h := start(t, options{
		onAccept: failing(func(n int) bool { return n > 3 }), wantErr: errAccept,
		identify: func(c net.Conn) (port.Identity, error) {
			if c.(*fake.ControlConn).Peer == root {
				return untilClosed(c)
			}
			return fake.PeerOf(c)
		},
		handlers: map[string]Handler{CmdUp: Handle(newBlocker().handle)},
	})
	idle, handling, identifying := h.connect(), h.connect(), h.dial(root)
	handling.send(`{"id":"1","cmd":"up"}` + "\n")
	handling.await(phaseHandle, 1)
	identifying.await(phaseIdentify, 1)
	for i := range maxAcceptFailures - 1 {
		h.await(nil, phaseRetry, i+1)
		h.clock.Advance(acceptRetry)
	}
	for _, c := range []*client{idle, handling, identifying} {
		c.await(phaseEnded, 1)
	}
	h.stopped(errAccept)
	if n := h.accepts(); n != 3+maxAcceptFailures {
		t.Errorf("%d accepts", n)
	}
}

func TestStopDuringRetry(t *testing.T) {
	h := start(t, options{onAccept: failing(func(int) bool { return true })})
	h.await(nil, phaseRetry, 1)
	h.cancel()
	h.stopped(nil)
}

func TestListenerClosedByOthers(t *testing.T) {
	h := start(t, options{wantErr: net.ErrClosed})
	c := h.connect()
	_ = h.ln.Close()
	c.closed()
	h.stopped(net.ErrClosed)
	if h.rec.count(nil, phaseRetry) != 0 {
		t.Error("retried")
	}
}

// ---- stop ----

// TestStop stops the server, without any time passing, in every state a
// connection can be in.
func TestStop(t *testing.T) {
	state := map[string]func(h *harness) *client{
		"identify": func(h *harness) *client {
			c := h.dial(root)
			c.await(phaseIdentify, 1)
			return c
		},
		"refused identity": func(h *harness) *client {
			c := h.dial(stranger)
			c.await(phaseHandshakeWrite, 1)
			return c
		},
		"handshake": func(h *harness) *client {
			c := h.dial(employee)
			c.await(phaseHandshakeRead, 1)
			return c
		},
		"half a handshake": func(h *harness) *client {
			c := h.dial(employee)
			c.send(hello)
			return c
		},
		"handshake answer": func(h *harness) *client {
			c := h.dial(employee)
			c.send(hello + "\n")
			c.await(phaseHandshakeWrite, 1)
			return c
		},
		"idle": (*harness).connect,
		"half a request": func(h *harness) *client {
			c := h.connect()
			c.send(statusReq)
			return c
		},
		"handling": func(h *harness) *client {
			c := h.connect()
			c.send(`{"id":"1","cmd":"up"}` + "\n" + statusReq + "\n")
			c.await(phaseHandle, 1)
			return c
		},
		"response": func(h *harness) *client {
			c := h.connect()
			c.send(statusReq + "\n")
			c.await(phaseWrite, 1)
			return c
		},
		"busy": func(h *harness) *client {
			for range maxSessions {
				h.connect()
			}
			c := h.dial(employee)
			c.await(phaseRefuse, 1)
			return c
		},
	}
	setup := func(t *testing.T) *harness {
		return start(t, options{
			identify: func(c net.Conn) (port.Identity, error) {
				if c.(*fake.ControlConn).Peer == root {
					return untilClosed(c)
				}
				return fake.PeerOf(c)
			},
			handlers: map[string]Handler{CmdUp: Handle(newBlocker().handle)},
		})
	}
	check := func(h *harness, clients ...*client) {
		h.t.Helper()
		h.cancel()
		h.stopped(nil)
		for _, c := range clients {
			if n := h.rec.count(c.server, phaseEnded); n != 1 {
				h.t.Errorf("ended %d times", n)
			}
			// Whatever is still read was written before the stop.
			if _, err := io.ReadAll(c.r); err != nil {
				h.t.Errorf("not closed: %v", err)
			}
		}
	}
	for name, enter := range state {
		t.Run(name, func(t *testing.T) {
			h := setup(t)
			check(h, enter(h))
		})
	}
	t.Run("all", func(t *testing.T) {
		h := setup(t)
		var clients []*client
		for name, enter := range state {
			if name != "busy" {
				clients = append(clients, enter(h))
			}
		}
		check(h, clients...)
	})
}

// TestStopSkipsBufferedRequests checks that a request which was read along
// with an earlier one is not executed once the server stops, even while the
// connection is still open.
func TestStopSkipsBufferedRequests(t *testing.T) {
	var calls atomic.Int32
	entered, gate := make(chan struct{}), make(chan struct{})
	open := sync.OnceFunc(func() { close(gate) })
	h := start(t, options{
		// The connections are closed after the listener.
		closing: func() { <-gate },
		handlers: map[string]Handler{
			CmdUp: Handle(func(ctx context.Context, _ NoArgs) (Result, error) {
				close(entered)
				<-ctx.Done()
				return Result{}, ctx.Err()
			}),
			CmdDown: Handle(func(context.Context, NoArgs) (Result, error) {
				calls.Add(1)
				return Result{}, nil
			}),
		},
	})
	t.Cleanup(open) // before the harness waits for Serve
	c := h.connect()
	c.send(`{"id":"1","cmd":"up"}` + "\n" + `{"id":"2","cmd":"down"}` + "\n")
	receive(t, entered)
	h.cancel()
	c.expect(`{"id":"1","code":"INTERNAL_ERROR","data":null,"next":null}`)
	// The session ends by itself: the stopper has not closed anything yet.
	if b, err := c.r.ReadByte(); !errors.Is(err, io.EOF) {
		t.Errorf("read %q, %v, want the end", b, err)
	}
	open()
	h.stopped(nil)
	if n := calls.Load(); n != 0 {
		t.Errorf("%d calls after the stop", n)
	}
}

// TestStopBetweenAcceptAndRegistration stops the server completely before
// the accept loop gets the connection that Accept returns.
func TestStopBetweenAcceptAndRegistration(t *testing.T) {
	for name, full := range map[string]struct{ sessions, refusals int }{
		"slots free": {3, 0}, "sessions full": {maxSessions, 0}, "all full": {maxSessions, maxRefusals},
	} {
		t.Run(name, func(t *testing.T) {
			var last atomic.Bool
			h := start(t, options{accepted: func(h *harness, _ net.Conn) {
				if last.Load() {
					h.cancel()
					if err := h.rec.await(nil, phaseStopped, 1); err != nil {
						t.Error(err)
					}
				}
			}})
			for range full.sessions {
				h.connect()
			}
			for range full.refusals {
				h.dial(employee).await(phaseRefuse, 1)
			}
			last.Store(true)
			c := h.dial(employee)
			c.await(phaseDropped, 1)
			c.end()
			h.stopped(nil)
			if c.server.Reads() != 0 || h.identifications(c.server) != 0 || h.rec.count(c.server, phaseRefuse) != 0 {
				t.Error("the connection was served")
			}
		})
	}
}

func TestServeAfterCancel(t *testing.T) {
	s, err := NewServer(Config{Employee: employee})
	if err != nil {
		t.Fatal(err)
	}
	lis := &fake.ControlListener{}
	ln, err := lis.Listen(context.Background(), "endpoint", employee)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := s.Serve(ctx, ln); err != nil {
		t.Error(err)
	}
	if !lis.Closed() || len(lis.Calls()) != 1 {
		t.Errorf("closed %v, calls %v", lis.Closed(), lis.Calls())
	}
}

// TestTasksAreCounted keeps the task count honest: every goroutine of the
// server is started by spawn. The client is not part of a server: its
// goroutines end before the call that started them returns.
func TestTasksAreCounted(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	starts := 0
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") || e.Name() == "client.go" {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), e.Name(), nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.GoStmt:
				t.Errorf("%s: go statement", e.Name())
			case *ast.SelectorExpr:
				if n.Sel.Name == "Go" || n.Sel.Name == "AfterFunc" {
					starts++
				}
			}
			return true
		})
	}
	if starts != 1 {
		t.Errorf("%d places start goroutines, want spawn alone", starts)
	}
}
