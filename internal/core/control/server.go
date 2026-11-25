package control

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"sync"
	"time"

	"github.com/blue126/remotecc-client/internal/core/codes"
	"github.com/blue126/remotecc-client/internal/port"
)

// Limits of the server.
const (
	// maxSessions is the number of connections served at a time. A
	// connection counts from Accept until it is closed.
	maxSessions = 16
	// maxRefusals is the number of further connections that are being told
	// that the daemon is busy. Any more are closed without an answer.
	maxRefusals = 16
	// maxAcceptFailures is the number of failures in a row after which
	// Serve gives up.
	maxAcceptFailures = 10
)

// Time limits. [ASSUMPTION]
const (
	// handshakeTimeout runs from Accept until the answer to the handshake,
	// or a refusal, is written.
	handshakeTimeout = 5 * time.Second
	// idleTimeout runs from the end of a response until the next request is
	// complete.
	idleTimeout = 5 * time.Minute
	// writeTimeout covers everything it takes to write one response.
	writeTimeout = 5 * time.Second
	// requestTimeout is the lifetime of the context of a request.
	requestTimeout = 10 * time.Minute
	// acceptRetry is the pause after a failed Accept.
	acceptRetry = time.Second
)

// Result is what a Handler answers.
type Result struct {
	// Code must be a registered code.
	Code codes.Code
	// Data must encode to a JSON object or to null.
	Data any
	// Next is the cursor of the next page, or empty when there is none. A
	// client can send it back only if it is a valid LogsArgs.Cursor: 1 to 64
	// of the characters A-Z, a-z, 0-9, _ and -. It is not checked here.
	Next string
}

// Config configures a Server.
type Config struct {
	// Employee is the registered employee, the only account besides
	// root/SYSTEM that is served.
	Employee port.Identity
	Peers    port.PeerCred
	Clock    port.Clock
	// Handlers has the handlers by the name of their command. A command
	// without one is rejected like one that does not exist.
	Handlers map[string]Handler
	// Report, when set, is called with every event, on any goroutine. It must
	// not block and must not panic.
	Report func(Event)
}

// Server serves the control protocol.
type Server struct {
	cfg   Config // Handlers is a copy
	hooks hooks
}

// phase is a point in the life of a connection, or of Serve itself, that
// tests wait for. Timers of the phase are running when it is reported.
type phase string

const (
	phaseIdentify       phase = "identify"
	phaseHandshakeRead  phase = "handshake read"
	phaseHandshakeWrite phase = "handshake write"
	phaseIdle           phase = "idle"
	phaseHandle         phase = "handle"
	phaseWrite          phase = "write"
	phaseRefuse         phase = "refuse"
	// phaseEnded: closed, and its slot is free.
	phaseEnded phase = "ended"
	// phaseDropped: closed by the accept loop.
	phaseDropped phase = "dropped"
	// phaseRetry: waiting after a failed Accept. No connection.
	phaseRetry phase = "retry"
	// phaseStopped: listener and connections closed. No connection.
	phaseStopped phase = "stopped"
)

// hooks let the tests of this package observe a server.
type hooks struct {
	phase func(conn net.Conn, p phase)
	task  func(delta int) // +1 before a task starts, -1 when it is done
	conns func(n int)     // the number of registered connections changed
}

// NewServer returns a server for cfg, or ErrEmployee or ErrHandler.
func NewServer(cfg Config) (*Server, error) {
	if !cfg.Employee.WellFormed() {
		return nil, ErrEmployee
	}
	cfg.Handlers = maps.Clone(cfg.Handlers)
	if err := checkHandlers(cfg.Handlers); err != nil {
		return nil, err
	}
	return &Server{cfg: cfg}, nil
}

// Serve accepts connections from ln and serves them until ctx is cancelled.
// It then closes ln and every connection, cancels the contexts of the
// handlers, waits for everything it started, and returns nil. It does the
// same and returns the error when ln keeps failing or is closed by someone
// else.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	ctx, cancel := context.WithCancel(ctx)
	r := &run{
		Server:   s,
		ctx:      ctx,
		ln:       ln,
		sessions: make(chan struct{}, maxSessions),
		refusals: make(chan struct{}, maxRefusals),
		conns:    make(map[*peer]struct{}),
	}
	r.spawn(r.stopper)
	err := r.accept()
	// Only the accept loop adds connections, so the wait starts after it.
	cancel()
	r.tasks.Wait()
	return err
}

// run is one call of Serve.
type run struct {
	*Server
	ctx context.Context
	ln  net.Listener

	tasks sync.WaitGroup

	// Slots, taken by the accept loop and given back by the task.
	sessions, refusals chan struct{}

	mu       sync.Mutex
	stopping bool // no connection is added any more
	conns    map[*peer]struct{}
}

// peer is an accepted connection.
type peer struct {
	conn net.Conn
	once sync.Once
}

func (p *peer) close() { p.once.Do(func() { _ = p.conn.Close() }) }

func (r *run) report(conn net.Conn, p phase) {
	if r.hooks.phase != nil {
		r.hooks.phase(conn, p)
	}
}

// countConns is called with mu held.
func (r *run) countConns() {
	if r.hooks.conns != nil {
		r.hooks.conns(len(r.conns))
	}
}

// spawn runs f as a task that Serve waits for. It is called by the accept
// loop, before it, or by another task.
func (r *run) spawn(f func()) {
	if r.hooks.task != nil {
		r.hooks.task(+1)
	}
	r.tasks.Go(func() {
		if r.hooks.task != nil {
			defer r.hooks.task(-1)
		}
		f()
	})
}

// stopper closes the listener and the connections once the context is done.
// A connection that is accepted later is closed by the accept loop.
func (r *run) stopper() {
	<-r.ctx.Done()
	_ = r.ln.Close()
	r.mu.Lock()
	r.stopping = true
	open := make([]*peer, 0, len(r.conns))
	for p := range r.conns {
		open = append(open, p)
	}
	r.mu.Unlock()
	for _, p := range open {
		p.close()
	}
	r.report(nil, phaseStopped)
}

// accept accepts connections until the context is done. It never waits for
// one of them.
func (r *run) accept() error {
	failures := 0
	for r.ctx.Err() == nil {
		conn, err := r.ln.Accept()
		if err == nil {
			failures = 0
			r.admit(conn)
			continue
		}
		if r.ctx.Err() != nil {
			return nil
		}
		failures++
		r.event(Event{Kind: EventAcceptFailed, Err: err})
		if failures == maxAcceptFailures || errors.Is(err, net.ErrClosed) {
			return fmt.Errorf("control: accept: %w", err)
		}
		timer := r.cfg.Clock.NewTimer(acceptRetry)
		r.report(nil, phaseRetry)
		select {
		case <-timer.C():
		case <-r.ctx.Done():
			timer.Stop()
		}
	}
	return nil
}

// admit starts the task for a new connection, or closes it.
func (r *run) admit(conn net.Conn) {
	slots, task := r.sessions, r.session
	select {
	case r.sessions <- struct{}{}:
	default:
		slots, task = r.refusals, r.refuse
		select {
		case r.refusals <- struct{}{}:
		default:
			_ = conn.Close()
			r.report(conn, phaseDropped)
			return
		}
	}

	p := &peer{conn: conn}
	r.mu.Lock()
	added := !r.stopping
	if added {
		r.conns[p] = struct{}{}
		r.countConns()
	}
	r.mu.Unlock()
	if !added {
		<-slots
		p.close()
		r.report(conn, phaseDropped)
		return
	}

	timer := r.cfg.Clock.NewTimer(handshakeTimeout)
	r.spawn(func() {
		defer func() {
			p.close()
			r.mu.Lock()
			delete(r.conns, p)
			r.countConns()
			r.mu.Unlock()
			<-slots
			r.report(conn, phaseEnded)
		}()
		task(p, timer)
	})
}

// limit is a time limit on a connection.
type limit struct {
	timer port.Timer
	done  chan struct{}
}

// limit closes p when timer fires, unless it is released before.
func (r *run) limit(p *peer, timer port.Timer) *limit {
	l := &limit{timer, make(chan struct{})}
	r.spawn(func() {
		select {
		case <-l.timer.C():
			p.close()
		case <-l.done:
		}
	})
	return l
}

// release ends the limit and reports whether it was kept.
func (l *limit) release() bool {
	kept := l.timer.Stop()
	close(l.done)
	return kept
}

// refuse tells p that the daemon is busy. It reads nothing and does not ask
// who it is.
func (r *run) refuse(p *peer, timer port.Timer) {
	l := r.limit(p, timer)
	defer l.release()
	r.report(p.conn, phaseRefuse)
	r.send(p, failure(nil, codes.ControlBusy))
}

// session serves p until it ends.
func (r *run) session(p *peer, timer port.Timer) {
	lines := &lineReader{r: p.conn}

	l := r.limit(p, timer)
	ok := r.handshake(p, lines)
	if !l.release() || !ok {
		return
	}

	for {
		l = r.limit(p, r.cfg.Clock.NewTimer(idleTimeout))
		r.report(p.conn, phaseIdle)
		line, err := lines.next()
		// Requests may be left in the buffer of a closed connection.
		if !l.release() || r.ctx.Err() != nil {
			return
		}
		var answer []byte
		ok := false
		switch {
		case err == nil:
			answer, ok = r.handle(p, line)
		case errors.Is(err, errLineTooLong):
			answer = failure(nil, codes.CommandRejected)
		default:
			return
		}

		l = r.limit(p, r.cfg.Clock.NewTimer(writeTimeout))
		r.report(p.conn, phaseWrite)
		sent := r.send(p, answer)
		if !l.release() || !sent || !ok {
			return
		}
	}
}

// handshake checks who p is, before it reads anything, and the version, and
// reports whether p may send requests.
func (r *run) handshake(p *peer, lines *lineReader) bool {
	r.report(p.conn, phaseIdentify)
	id, err := r.cfg.Peers.Identify(p.conn)
	refused := err != nil || !authorized(r.cfg.Employee, id)
	switch {
	case err != nil && r.ctx.Err() != nil: // the stop has closed the connection
	case err != nil:
		r.event(Event{Kind: EventIdentifyFailed, Err: err})
	case refused:
		e := Event{Kind: EventPeerRefused}
		if id.WellFormed() {
			e.Peer = id
		}
		r.event(e)
	}
	if refused {
		r.report(p.conn, phaseHandshakeWrite)
		r.send(p, failure(nil, codes.NotAuthorized))
		return false
	}

	r.report(p.conn, phaseHandshakeRead)
	line, err := lines.next()
	if err != nil && !errors.Is(err, errLineTooLong) {
		return false
	}
	ok := err == nil && parseHello(line)
	answer := failure(nil, codes.ProtocolMismatch)
	if ok {
		if answer, err = encode(Hello{V: Version}); err != nil {
			return false
		}
	}
	r.report(p.conn, phaseHandshakeWrite)
	return r.send(p, answer) && ok
}

// handle answers one request and reports whether p may send another.
func (r *run) handle(p *peer, line []byte) (answer []byte, ok bool) {
	// Everything is covered: the checks, the handler, and the encoding, which
	// runs methods of the handler's data.
	var id *string
	name := "" // of the command, once it is known to be one
	defer func() {
		if recover() != nil {
			r.event(Event{Kind: EventHandlerPanicked, Command: name})
			answer, ok = failure(id, codes.InternalError), false
		}
	}()

	req, id, valid := parseRequest(line)
	if !valid {
		return failure(id, codes.CommandRejected), true
	}
	cmd, known := lookup(req.Cmd)
	h := r.cfg.Handlers[req.Cmd]
	if !known || h.call == nil {
		return failure(id, codes.CommandRejected), true
	}
	name = cmd.Name
	args, valid := cmd.parseArgs(req.Args)
	if !valid {
		return failure(id, codes.CommandRejected), true
	}

	ctx, cancel := context.WithCancelCause(r.ctx)
	defer cancel(nil)
	timer := r.cfg.Clock.NewTimer(requestTimeout)
	defer timer.Stop()
	r.spawn(func() {
		select {
		case <-timer.C():
			cancel(context.DeadlineExceeded)
		case <-ctx.Done():
		}
	})
	r.report(p.conn, phaseHandle)

	res, err := h.call(ctx, args)
	if err != nil {
		if r.ctx.Err() == nil { // at a stop, handlers end with an error
			r.event(Event{Kind: EventHandlerFailed, Command: name})
		}
	} else if answer, ok = success(req.ID, res); ok {
		return answer, true
	} else {
		r.event(Event{Kind: EventResultRejected, Command: name})
	}
	return failure(id, codes.InternalError), true
}

// send writes an encoded line and reports whether all of it was written.
func (r *run) send(p *peer, line []byte) bool {
	_, err := p.conn.Write(line)
	return err == nil
}
