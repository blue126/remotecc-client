package daemon

import (
	"context"
	"io/fs"
	"math/rand/v2"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/blue126/remotecc-client/internal/port"
	"github.com/blue126/remotecc-client/internal/port/fake"
	"github.com/blue126/remotecc-client/test/e2e/fakehub"
)

// conflict sets whether another interface occupies the addresses, and tells
// the daemon that a route changed.
func (e *env) conflict(taken bool) {
	e.t.Helper()
	e.nc.SetConflict(taken, nil)
	e.ev.Emit(port.NetEvent{Kind: port.RoutesChanged})
	e.settle()
}

// wantProblem checks the state of the tunnel and the problem, "" is none.
func (e *env) wantProblem(tunnel, problem string) {
	e.t.Helper()
	e.wantTunnel(tunnel)
	want := `"problem":null`
	if problem != "" {
		want = `"problem":"` + problem + `"`
	}
	if got := e.status(); !strings.Contains(got, want) {
		e.t.Errorf("status %s, want %s", got, want)
	}
}

// TestConflictOnline has another interface take the addresses while the
// tunnel is up, and give them back.
func TestConflictOnline(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := connected(t)
		e.wantProblem("up", "")
		e.wantLog(begun...)
		waiting := e.send("up")
		waiting.want("")

		e.conflict(true)
		waiting.want("ROUTE_CONFLICT")
		e.wantProblem("connecting", "ROUTE_CONFLICT")
		e.wantLog("tunnel_down route_conflict")
		if e.open != 0 || len(e.nc.Interfaces) != 0 || e.nc.Resets != 1 {
			t.Errorf("%d interfaces open, %d resets, left %v", e.open, e.nc.Resets, e.nc.Interfaces)
		}

		// It looks every 5 s, and makes no interface.
		opens, checks := len(e.tuns), len(e.nc.Checks())
		e.pass(time.Minute)
		e.do("up", "ROUTE_CONFLICT")
		if got := len(e.nc.Checks()) - checks; got != 13 {
			t.Errorf("%d checks", got)
		}
		if len(e.tuns) != opens {
			t.Errorf("%d interfaces made", len(e.tuns)-opens)
		}
		e.wantProblem("connecting", "ROUTE_CONFLICT")

		e.log.reset()
		e.handshake = e.clock.Now()
		e.nc.SetConflict(false, nil)
		e.pass(retryDelay)
		e.wantProblem("up", "")
		e.do("up", "OK")
		if len(e.tuns) != opens+1 {
			t.Errorf("%d interfaces made", len(e.tuns)-opens)
		}
		e.finish()
	})
}

// TestConflictUpAfterwards does not wait for the next attempt.
func TestConflictUpAfterwards(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := connected(t)
		e.conflict(true)
		e.handshake = e.clock.Now()
		e.nc.SetConflict(false, nil)
		e.do("up", "OK")
		e.wantProblem("up", "")
		e.finish()
	})
}

// TestConflictAtStart makes no interface, and looks nothing up.
func TestConflictAtStart(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := newEnv(t)
		e.nc.SetConflict(true, nil)
		e.begin()
		e.wantLog("daemon_started", "connect_failed route_conflict")
		if got, want := e.nc.Checks()[0], (fake.NetConfigCheck{Local: fakehub.DeviceAddress, Peer: fakehub.Gateway}); got != want {
			t.Errorf("check %v", got)
		}
		e.wantProblem("connecting", "ROUTE_CONFLICT")
		e.do("up", "ROUTE_CONFLICT")
		e.pass(30 * time.Second)
		e.wantCounts(counts{}, counts{reads: 1 + 8*3})
		// The route can be selected meanwhile.
		e.route(otherRoute).want("ROUTE_CHANGED")
		e.wantWrites(1)
		e.wantProblem("connecting", "ROUTE_CONFLICT")
		e.nc.SetConflict(false, nil)
		e.pass(retryDelay)
		e.wantStatus("up", "demo", otherRoute, "")
		e.finish()
	})
}

// TestConflictThenAnotherFailure does not go on to blame the conflict.
func TestConflictThenAnotherFailure(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := connected(t)
		e.conflict(true)
		e.res.Err = errInjected
		e.pass(retryDelay)
		e.wantProblem("connecting", "ROUTE_CONFLICT")
		e.nc.SetConflict(false, nil)
		e.pass(retryDelay)
		e.wantProblem("connecting", "")
		e.do("up", "TUNNEL_DOWN")
		e.finish()
	})
}

// TestConflictDown disconnects during a conflict, for good.
func TestConflictDown(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := connected(t)
		e.conflict(true)
		e.do("down", "OK")
		e.wantProblem("down", "")
		checks := len(e.nc.Checks())
		e.pass(time.Minute)
		e.conflict(false)
		e.pass(time.Minute)
		e.wantProblem("down", "")
		if got := len(e.nc.Checks()) - checks; got != 0 {
			t.Errorf("%d checks", got)
		}
		e.wantCounts(counts{}, counts{opens: 1, lookups: 1, reads: 4, resets: 1})
		e.finish()
	})
}

// TestConflictUnreadable keeps the tunnel, and looks again after 5 s.
func TestConflictUnreadable(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := connected(t)
		e.wantLog(begun...)
		e.nc.SetConflict(true, fs.ErrPermission)
		e.ev.Emit(port.NetEvent{Kind: port.RoutesChanged})
		e.pass(retryDelay - pollInterval)
		e.wantProblem("up", "")
		e.wantOneInterface()
		e.wantLog("route_check_failed cause=permission_denied")
		e.nc.SetConflict(true, nil)
		e.pass(pollInterval)
		e.wantProblem("connecting", "ROUTE_CONFLICT")

		// The conflict goes on until the table can be read and it is over.
		e.nc.SetConflict(false, fs.ErrPermission)
		e.pass(2 * retryDelay)
		e.do("up", "ROUTE_CONFLICT")
		e.wantProblem("connecting", "ROUTE_CONFLICT")
		if len(e.tuns) != 1 {
			t.Errorf("%d interfaces made", len(e.tuns))
		}
		e.nc.SetConflict(false, nil)
		e.pass(retryDelay)
		e.wantProblem("up", "")

		// Without a conflict before, it goes on: to configure the interface
		// reads the same again.
		e.do("down", "OK")
		e.nc.SetConflict(false, fs.ErrPermission)
		e.handshake = e.clock.Now()
		e.do("up", "OK")
		e.nc.SetConflict(false, fs.ErrPermission)
		e.ev.Emit(port.NetEvent{Kind: port.RoutesChanged})
		e.settle()
		e.finish() // which waits for no timer
	})
}

// TestConflictWhileConnecting has the addresses taken during the lookup, and
// after the interface was made.
func TestConflictWhileConnecting(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := newEnv(t)
		e.res.OnLookup = func(context.Context, string) error { e.nc.SetConflict(true, nil); return nil }
		e.begin()
		e.wantProblem("connecting", "ROUTE_CONFLICT")
		e.wantCounts(counts{}, counts{lookups: 1, reads: 4})
		e.finish()
	})
	bubble(t, func(t *testing.T) {
		e := newEnv(t)
		e.onOpen = func() { e.nc.SetConflict(true, nil) }
		e.begin()
		e.wantLog("daemon_started", "connect_failed interface_configure cause=route_conflict")
		e.wantProblem("connecting", "ROUTE_CONFLICT")
		e.do("up", "ROUTE_CONFLICT")
		if len(e.tuns) != 1 || e.open != 0 {
			t.Errorf("%d interfaces made, %d open", len(e.tuns), e.open)
		}
		e.finish()
	})
}

// hold makes the checks of the interface that is up wait at the gate.
func (e *env) hold() *gate {
	g := &gate{}
	e.nc.OnConflict = func(ifname string) {
		if ifname != "" {
			_ = g.pass(e.ctx)
		}
	}
	return g
}

// TestConflictCheckAgain has routes change during a check: one more follows,
// however many events there were.
func TestConflictCheckAgain(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := newEnv(t)
		g := e.hold()
		e.begin()
		before := len(e.nc.Checks())
		g.close()
		for range 5 {
			e.ev.Emit(port.NetEvent{Kind: port.RoutesChanged})
			e.settle()
		}
		if got := len(e.nc.Checks()) - before; got != 1 {
			t.Errorf("%d checks at a time", got)
		}
		g.open()
		e.settle()
		want := fake.NetConfigCheck{Interface: "utun0", Local: fakehub.DeviceAddress, Peer: fakehub.Gateway}
		if got := e.nc.Checks()[before:]; !slices.Equal(got, []fake.NetConfigCheck{want, want}) {
			t.Errorf("checks %v", got)
		}
		e.wantOneInterface()
		e.finish()
	})
}

// TestConflictLate has a check that ends after its tunnel is gone.
func TestConflictLate(t *testing.T) {
	for name, tc := range map[string]struct {
		do     func(e *env)
		tunnel string
	}{
		"down":      {func(e *env) { e.do("down", "OK") }, "down"},
		"reconnect": {func(e *env) { e.do("down", "OK"); e.handshake = e.clock.Now(); e.do("up", "OK") }, "up"},
	} {
		t.Run(name, func(t *testing.T) {
			bubble(t, func(t *testing.T) {
				e := newEnv(t)
				g := e.hold()
				e.begin()
				g.close()
				e.ev.Emit(port.NetEvent{Kind: port.RoutesChanged})
				e.settle()
				tc.do(e)
				e.nc.SetConflict(true, nil)
				g.open()
				e.settle()
				e.wantProblem(tc.tunnel, "")
				e.finish()
			})
		})
	}
}

// TestConflictDuringSwitch takes the tunnel away while a route command runs:
// the command does what it was asked for, and the next tunnel uses the route.
func TestConflictDuringSwitch(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := connected(t, onRoute(otherRoute))
		g := &gate{}
		g.close()
		e.res.OnLookup = func(ctx context.Context, _ string) error { return g.pass(ctx) }
		c := e.route(firstRoute)
		c.want("")
		e.conflict(true)
		// Without time passing: the lookup that hangs holds up neither the
		// addresses nor the answer.
		e.wantProblem("connecting", "ROUTE_CONFLICT")
		if e.open != 0 || e.nc.Resets != 1 {
			t.Errorf("%d interfaces open, %d resets", e.open, e.nc.Resets)
		}
		c.want("ROUTE_CHANGED")
		g.open()
		e.wantWrites(1)
		if got := e.storedRoute(); got != firstRoute {
			t.Errorf("stored %q", got)
		}
		e.pass(retryDelay)
		e.wantProblem("connecting", "ROUTE_CONFLICT")
		e.nc.SetConflict(false, nil)
		e.pass(retryDelay)
		e.wantStatus("up", "demo", firstRoute, "")
		e.finish()
	})
}

// TestConflictDuringRefresh has the way out change along with the conflict:
// the lookup that this starts does not hold up giving the addresses back.
func TestConflictDuringRefresh(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := connected(t, func(e *env) { e.handshake = e.clock.Now() })
		g := &gate{}
		g.close()
		e.res.OnLookup = func(ctx context.Context, _ string) error { return g.pass(ctx) }
		e.ev.Emit(port.NetEvent{Kind: port.NetworkChanged})
		e.wantHandshakes(1)
		e.conflict(true)
		e.wantProblem("connecting", "ROUTE_CONFLICT") // without time passing
		if e.open != 0 || e.nc.Resets != 1 {
			t.Errorf("%d interfaces open, %d resets", e.open, e.nc.Resets)
		}
		g.open()
		e.nc.SetConflict(false, nil)
		e.pass(retryDelay)
		e.wantProblem("up", "")
		e.finish()
	})
}

// TestConflictDuringProbe ends the join along with the tunnel.
func TestConflictDuringProbe(t *testing.T) {
	bubble(t, func(t *testing.T) {
		n := fellBack(t, direct)
		n.until(12*time.Second + tick)
		n.conflict(true)
		n.wantProblem("connecting", "ROUTE_CONFLICT")
		n.wantJoin("", "", "none")
		n.nc.SetConflict(false, nil)
		n.run(retryDelay)
		n.wantJoin(fast, fast, "joining")
		n.run(joinTimeout)
		n.wantJoin(fast, direct, "joining")
		n.finish()
	})
}

// TestConflictWithCommands has conflicts and events at any time, along with
// commands from several clients.
func TestConflictWithCommands(t *testing.T) {
	for seed := range uint64(8) {
		bubble(t, func(t *testing.T) {
			r := rand.New(rand.NewPCG(seed, 11))
			n := newJoin(t, fast, direct)
			n.begin()
			kinds := []port.NetEventKind{port.Wake, port.NetworkChanged, port.RoutesChanged}
			var calls []*call
			taken := false
			for range 60 {
				n.run(time.Duration(r.IntN(12)) * tick)
				n.set(r.IntN(2) == 0, fast)
				for range 1 + r.IntN(4) {
					switch r.IntN(6) {
					case 0:
						calls = append(calls, n.send("down"))
					case 1:
						calls = append(calls, n.send("up"))
					case 2:
						calls = append(calls, n.route([]string{fast, direct}[r.IntN(2)]))
					case 3:
						taken = !taken
						n.nc.SetConflict(taken, nil)
						n.ev.Emit(port.NetEvent{Kind: port.RoutesChanged})
					default:
						n.ev.Emit(port.NetEvent{Kind: kinds[r.IntN(len(kinds))]})
					}
				}
				n.settle()
				if s := n.data(); taken && s.Tunnel == "up" || s.Problem != nil && s.Tunnel != "connecting" {
					t.Errorf("seed %d: conflict %v: %s, problem %v", seed, taken, s.Tunnel, s.Problem)
				}
				calls = slices.DeleteFunc(calls, func(c *call) bool { return c.code() != "" })
				if len(calls) > 3 {
					n.do("down", "OK")
					n.settle()
					calls = slices.DeleteFunc(calls, func(c *call) bool { return c.code() != "" })
				}
			}
			n.set(true, fast, direct)
			n.nc.SetConflict(true, nil)
			n.ev.Emit(port.NetEvent{Kind: port.RoutesChanged})
			n.do("up", "ROUTE_CONFLICT")
			n.wantProblem("connecting", "ROUTE_CONFLICT")
			n.nc.SetConflict(false, nil)
			n.run(retryDelay + 2*time.Second)
			n.do("up", "OK")
			n.wantProblem("up", "")
			for _, c := range calls {
				if c.code() == "" {
					t.Errorf("seed %d: no answer", seed)
				}
			}
			n.own = len(n.fs.Writes()) - 1 // of the route commands
			n.finish()
		})
	}
}

// ---- the source of the events ----

// flakyEvents is a source of events that ends when the test says so.
type flakyEvents struct {
	mu    sync.Mutex
	err   error
	subs  int
	ch    chan port.NetEvent
	ended bool
}

func (f *flakyEvents) Subscribe(ctx context.Context) (<-chan port.NetEvent, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.subs++
	if f.err != nil {
		return nil, f.err
	}
	ch := make(chan port.NetEvent)
	f.ch, f.ended = ch, false
	context.AfterFunc(ctx, func() { f.end(ch) })
	return ch, nil
}

func (f *flakyEvents) end(ch chan port.NetEvent) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if ch == f.ch && !f.ended {
		f.ended = true
		close(ch)
	}
}

// TestNetEventsEnd has the source fail while the daemon runs, and then also
// to subscribe. Every 60 s it subscribes again and looks for a conflict.
func TestNetEventsEnd(t *testing.T) {
	bubble(t, func(t *testing.T) {
		f := &flakyEvents{}
		e := newEnv(t)
		e.deps.NetEvents = f
		e.begin()
		e.wantLog(begun...)
		f.ch <- port.NetEvent{Kind: port.NetworkChanged}
		e.wantHandshakes(1)

		f.end(f.ch)
		e.wantLog("net_events_failed closed")
		e.wantProblem("up", "")
		f.err = fs.ErrPermission
		checks := len(e.nc.Checks())
		e.pass(resubscribeDelay - time.Second)
		if f.subs != 1 || len(e.nc.Checks()) != checks {
			t.Errorf("%d subscriptions, %d checks", f.subs, len(e.nc.Checks())-checks)
		}
		e.pass(time.Second)
		if f.subs != 2 || len(e.nc.Checks()) != checks+1 {
			t.Errorf("%d subscriptions, %d checks", f.subs, len(e.nc.Checks())-checks)
		}
		e.wantLog("net_events_failed cause=permission_denied")
		e.wantHandshakes(1)

		// The network may have changed meanwhile.
		f.err = nil
		e.pass(resubscribeDelay)
		if f.subs != 3 {
			t.Errorf("%d subscriptions", f.subs)
		}
		e.wantHandshakes(2)
		e.wantOneInterface()
		f.end(f.ch)

		// A conflict that no event tells of.
		e.nc.SetConflict(true, nil)
		e.pass(resubscribeDelay)
		if f.subs != 4 {
			t.Errorf("%d subscriptions", f.subs)
		}
		e.wantProblem("connecting", "ROUTE_CONFLICT")
		e.nc.SetConflict(false, nil)
		e.pass(retryDelay)
		e.wantProblem("up", "")
		f.ch <- port.NetEvent{Kind: port.Wake}
		e.wantHandshakes(1)
		e.finish()
	})
}
