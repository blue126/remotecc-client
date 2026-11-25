package control

import (
	"context"
	"errors"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/blue126/remotecc-client/internal/core/codes"
	"github.com/blue126/remotecc-client/internal/port"
	"github.com/blue126/remotecc-client/internal/port/fake"
)

// events collects what a server reports.
type events struct {
	mu   sync.Mutex
	list []Event
}

func (e *events) add(ev Event) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.list = append(e.list, ev)
}

func (e *events) want(t *testing.T, want ...Event) {
	t.Helper()
	e.mu.Lock()
	defer e.mu.Unlock()
	if !slices.Equal(e.list, want) {
		t.Errorf("events %+v, want %+v", e.list, want)
	}
	e.list = nil
}

func TestEventsOfPeers(t *testing.T) {
	failed := errors.New("MARKER")
	for name, tc := range map[string]struct {
		id   port.Identity
		err  error
		want []Event
	}{
		"employee":      {employee, nil, nil},
		"root":          {root, nil, nil},
		"other":         {stranger, nil, []Event{{Kind: EventPeerRefused, Peer: stranger}}},
		"other kind":    {port.Identity{Kind: port.IdentitySID, Value: "S-1-5-18"}, nil, []Event{{Kind: EventPeerRefused, Peer: port.Identity{Kind: port.IdentitySID, Value: "S-1-5-18"}}}},
		"malformed":     {port.Identity{Kind: port.IdentityUID, Value: "MARKER"}, nil, []Event{{Kind: EventPeerRefused}}},
		"unknown kind":  {port.Identity{Kind: "MARKER", Value: "501"}, nil, []Event{{Kind: EventPeerRefused}}},
		"empty":         {port.Identity{}, nil, []Event{{Kind: EventPeerRefused}}},
		"error":         {port.Identity{}, failed, []Event{{Kind: EventIdentifyFailed, Err: failed}}},
		"error, and ID": {employee, failed, []Event{{Kind: EventIdentifyFailed, Err: failed}}},
	} {
		t.Run(name, func(t *testing.T) {
			var ev events
			h := start(t, options{report: ev.add, identify: func(net.Conn) (port.Identity, error) { return tc.id, tc.err }})
			c := h.dial(employee)
			if tc.want == nil {
				c.send(hello + "\n")
				c.expect(hello)
				c.await(phaseIdle, 1)
			} else {
				c.expect(denied)
				c.closed()
			}
			ev.want(t, tc.want...)
		})
	}
}

func TestEventsOfCommands(t *testing.T) {
	var ev events
	fails := func(res Result, err error) Handler {
		return Handle(func(context.Context, NoArgs) (Result, error) { return res, err })
	}
	h := start(t, options{report: ev.add, handlers: map[string]Handler{
		CmdUp:          fails(Result{}, errors.New("MARKER")),
		CmdDown:        Handle(func(context.Context, NoArgs) (Result, error) { panic("MARKER") }),
		CmdCheckUpdate: fails(Result{Code: codes.OK, Data: map[string]any{"MARKER": func() {}}}, nil),
		CmdApplyUpdate: fails(Result{Code: codes.OK, Data: bomb{}}, nil),
		CmdSetAutoCheck: Handle(func(context.Context, AutoCheckArgs) (Result, error) {
			return Result{Code: codes.OK, Data: strings.Repeat("x", MaxLine)}, nil
		}),
	}})
	for _, tc := range []struct {
		line string
		want []Event
	}{
		{statusReq, nil},
		{`{"id":"1","cmd":"MARKER"}`, nil},
		{`{"id":"1","cmd":"up","args":{"MARKER":"x"}}`, nil},
		{`{"id":"1","cmd":"logs"}`, nil}, // without a handler
		{`{"id":"1","cmd":"up"}`, []Event{{Kind: EventHandlerFailed, Command: CmdUp}}},
		{`{"id":"1","cmd":"down"}`, []Event{{Kind: EventHandlerPanicked, Command: CmdDown}}},
		{`{"id":"1","cmd":"check-update"}`, []Event{{Kind: EventResultRejected, Command: CmdCheckUpdate}}},
		{`{"id":"1","cmd":"apply-update"}`, []Event{{Kind: EventHandlerPanicked, Command: CmdApplyUpdate}}},
		{`{"id":"1","cmd":"set-auto-check","args":{"state":"on"}}`, []Event{{Kind: EventResultRejected, Command: CmdSetAutoCheck}}},
	} {
		c := h.connect()
		c.send(tc.line + "\n")
		if got := c.receive(); strings.Contains(got, "MARKER") {
			t.Errorf("answer %s", got)
		}
		ev.want(t, tc.want...)
	}
}

// TestEventOfACheck panics before the handler.
func TestEventOfACheck(t *testing.T) {
	table := commands
	t.Cleanup(func() { commands = table }) // after the server stopped
	commands = append(slices.Clone(table), define("bad", func(members) (NoArgs, bool) { panic("MARKER") }))
	var ev events
	h := start(t, options{report: ev.add, handlers: map[string]Handler{"bad": Handle(statusHandler)}})
	c := h.connect()
	c.send(`{"id":"1","cmd":"bad"}` + "\n")
	c.receive()
	ev.want(t, Event{Kind: EventHandlerPanicked, Command: "bad"})
}

// TestEventsOfAccept has every failure, also the last one, but not the end.
func TestEventsOfAccept(t *testing.T) {
	var ev events
	h := start(t, options{report: ev.add, onAccept: failing(func(n int) bool { return n <= 3 })})
	for i := range 3 {
		h.await(nil, phaseRetry, i+1)
		h.clock.Advance(acceptRetry)
	}
	h.connect().status()
	e := Event{Kind: EventAcceptFailed, Err: errAccept}
	ev.want(t, e, e, e)
	h.cancel()
	h.stopped(nil)
	ev.want(t)

	h = start(t, options{report: ev.add, onAccept: func() error { return net.ErrClosed }, wantErr: net.ErrClosed})
	h.stopped(net.ErrClosed)
	ev.want(t, Event{Kind: EventAcceptFailed, Err: net.ErrClosed})
}

// TestNoEventsOfAStop stops the server while a handler runs and a peer is
// being identified. Both then fail, but without a stop that is reported.
func TestNoEventsOfAStop(t *testing.T) {
	setup := func(t *testing.T, ev *events) *harness {
		return start(t, options{
			report: ev.add,
			identify: func(c net.Conn) (port.Identity, error) {
				if c.(*fake.ControlConn).Peer == root {
					return untilClosed(c)
				}
				return fake.PeerOf(c)
			},
			handlers: map[string]Handler{CmdDown: Handle(newBlocker().handle)},
		})
	}
	identifying := func(h *harness) *client {
		c := h.dial(root)
		c.await(phaseIdentify, 1)
		return c
	}
	handling := func(h *harness) *client {
		c := h.connect()
		c.send(`{"id":"1","cmd":"down"}` + "\n")
		c.await(phaseHandle, 1)
		return c
	}
	t.Run("stop", func(t *testing.T) {
		var ev events
		h := setup(t, &ev)
		identifying(h)
		handling(h)
		h.cancel()
		h.stopped(nil)
		ev.want(t)
	})
	t.Run("identify times out", func(t *testing.T) {
		var ev events
		h := setup(t, &ev)
		c := identifying(h)
		h.clock.Advance(handshakeTimeout)
		c.closed()
		ev.mu.Lock()
		defer ev.mu.Unlock()
		if len(ev.list) != 1 || ev.list[0].Kind != EventIdentifyFailed || ev.list[0].Err == nil {
			t.Errorf("events %+v", ev.list)
		}
	})
	t.Run("request times out", func(t *testing.T) {
		var ev events
		h := setup(t, &ev)
		c := handling(h)
		h.clock.Advance(requestTimeout)
		c.expect(`{"id":"1","code":"INTERNAL_ERROR","data":null,"next":null}`)
		ev.want(t, Event{Kind: EventHandlerFailed, Command: CmdDown})
	})
}
