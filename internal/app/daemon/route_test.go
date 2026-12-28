package daemon

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/netip"
	"testing"
	"time"

	"github.com/blue126/remotecc-client/internal/core/bundle"
	"github.com/blue126/remotecc-client/internal/core/control"
	"github.com/blue126/remotecc-client/internal/core/state"
	"github.com/blue126/remotecc-client/internal/core/tunnel"
	"github.com/blue126/remotecc-client/internal/port"
	"github.com/blue126/remotecc-client/test/e2e/fakehub"
)

var (
	// The endpoints of the two routes of the device, and another address of
	// the host of the first.
	firstEndpoint = netip.AddrPortFrom(hubAddr, bundle.WireGuardPort)
	otherEndpoint = netip.MustParseAddrPort(otherHost + ":51824")
	movedAddr     = netip.MustParseAddr("203.0.113.32")
	movedEndpoint = netip.AddrPortFrom(movedAddr, bundle.WireGuardPort)
)

// route sends a route command on a connection of its own.
func (e *env) route(name string) *call {
	e.t.Helper()
	args, err := json.Marshal(control.RouteArgs{Name: name})
	if err != nil {
		e.t.Fatal(err)
	}
	cl := e.dial(employee)
	c := &call{e: e, client: cl, out: cl.send(`{"id":"1","cmd":"route","args":` + string(args) + `}`)}
	e.settle()
	return c
}

// storedRoute returns the route in state.json, read as the daemon reads it.
func (e *env) storedRoute() string {
	e.t.Helper()
	store, err := state.New(e.fs, e.roots)
	if err != nil {
		e.t.Fatal(err)
	}
	st, err := store.State()
	if err != nil {
		e.t.Fatal(err)
	}
	return st.Route
}

// wantWrites checks that the daemon tried to write n times since the last
// check, and counts the writes as the test's own.
func (e *env) wantWrites(n int) {
	e.t.Helper()
	e.settle()
	got := len(e.fs.Writes()) - e.own - 1 // and the directory
	if got != n {
		e.t.Errorf("the daemon wrote %d times, want %d", got, n)
	}
	e.own += got
}

// wantTarget checks the endpoint of the latest tunnel, and how many times it
// was set since Up.
func (e *env) wantTarget(want netip.AddrPort, sets int) {
	e.t.Helper()
	e.settle()
	if got, n := e.last().target(); got != want || n != sets {
		e.t.Errorf("endpoint %v after %d changes, want %v after %d", got, n, want, sets)
	}
}

// wantHandshakes checks how many handshakes the latest tunnel was asked to
// start since Up.
func (e *env) wantHandshakes(n int) {
	e.t.Helper()
	e.settle()
	if got := e.last().started(); got != n {
		e.t.Errorf("%d handshakes started, want %d", got, n)
	}
}

// wantOneInterface checks that the tunnel is still the first one, on the
// interface that was configured once.
func (e *env) wantOneInterface() {
	e.t.Helper()
	e.settle()
	if len(e.tuns) != 1 || len(e.configs) != 1 || len(e.links) != 1 || e.nc.Resets != 0 || len(e.nc.Interfaces) != 1 {
		e.t.Errorf("%d interfaces, %d tunnels, %d resets, configured %v", len(e.tuns), len(e.links), e.nc.Resets, e.nc.Interfaces)
	}
}

func onRoute(route string) func(*env) {
	return func(e *env) {
		e.install(func(_ *bundle.Bundle, st *state.State) { st.Route = route })
	}
}

// ---- route ----

// TestRouteSwitch switches between a route whose host is an address and one
// whose host is a name, in place.
func TestRouteSwitch(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := connected(t)
		e.wantLog(begun...)
		before := e.counts()
		e.route(otherRoute).want("ROUTE_CHANGED")
		e.wantCounts(before, counts{reads: 2}) // state.json, before and to change it
		e.wantTarget(otherEndpoint, 1)
		e.wantHandshakes(1)
		e.wantWrites(1)
		e.wantStatus("up", "demo", otherRoute, "")
		if got := e.storedRoute(); got != otherRoute {
			t.Errorf("stored %q", got)
		}
		e.wantLog("route_changed")

		before = e.counts()
		e.route(firstRoute).want("ROUTE_CHANGED")
		e.wantCounts(before, counts{lookups: 1, reads: 2})
		e.wantTarget(firstEndpoint, 2)
		e.wantHandshakes(2)
		e.wantWrites(1)
		e.wantStatus("up", "demo", firstRoute, "")
		e.wantOneInterface()
		e.wantLog("route_changed")
		e.finish()
	})
}

// TestRouteSame looks the host up again, and sets the endpoint again, but
// writes nothing.
func TestRouteSame(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := connected(t)
		e.res.Hosts[hubHost] = []netip.Addr{movedAddr}
		before := e.counts()
		e.route(firstRoute).want("ROUTE_CHANGED")
		e.wantCounts(before, counts{lookups: 1, reads: 2})
		e.wantTarget(movedEndpoint, 1)
		e.wantHandshakes(1) // the endpoint was set again
		e.wantWrites(0)
		e.wantStatus("up", "demo", firstRoute, "")
		e.wantOneInterface()
		e.finish()
	})
}

// TestRouteUnknown has names that are not those of a route of the device,
// up and down.
func TestRouteUnknown(t *testing.T) {
	names := []string{"主线路", "线路", firstRoute + "x", "普", "line2", otherHost}
	bubble(t, func(t *testing.T) {
		e := connected(t)
		for _, name := range names {
			e.route(name).want("COMMAND_REJECTED")
		}
		e.wantTarget(firstEndpoint, 0)
		e.wantHandshakes(0)
		e.wantCounts(counts{}, counts{opens: 1, lookups: 1, reads: 4})
		e.wantStatus("up", "demo", firstRoute, "")
		e.do("down", "OK")
		for _, name := range names {
			e.route(name).want("COMMAND_REJECTED")
		}
		e.wantWrites(0)
		e.wantStatus("down", "demo", "", "")
		e.wantLog(append(begun, "target_changed disconnect", "tunnel_down disconnect")...)
		e.finish()
	})
}

// TestRouteResolveFails keeps the route whose host is an address.
func TestRouteResolveFails(t *testing.T) {
	each(t, map[string]struct {
		edit func(e *env)
		log  string
	}{
		"error":     {func(e *env) { e.res.Err = errInjected }, "route_change_failed resolve"},
		"not found": {func(e *env) { e.res.Hosts = nil }, "route_change_failed resolve cause=dns_not_found"},
		"timeout": {func(e *env) {
			g := &gate{}
			g.close()
			e.res.OnLookup = func(ctx context.Context, _ string) error { return g.pass(ctx) }
		}, "route_change_failed resolve cause=dns_timeout"},
		"no usable address": {func(e *env) { e.res.Hosts[hubHost] = []netip.Addr{fakehub.Gateway} }, "route_change_failed no_usable_address"},
	}, func(t *testing.T, tc struct {
		edit func(e *env)
		log  string
	}) {
		e := connected(t, onRoute(otherRoute))
		e.wantLog(begun...)
		tc.edit(e)
		c := e.route(firstRoute)
		e.pass(resolveTimeout)
		c.want("ROUTE_APPLY_FAILED")
		e.wantTarget(otherEndpoint, 0)
		e.wantHandshakes(0)
		e.wantWrites(0)
		e.wantStatus("up", "demo", otherRoute, "")
		if got := e.storedRoute(); got != otherRoute {
			t.Errorf("stored %q", got)
		}
		e.wantLog(tc.log)
		e.finish()
	})
}

// TestRouteCancelledByDown has a down while the switch waits for its lookup:
// both end at once, and nothing is recorded.
func TestRouteCancelledByDown(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := connected(t, onRoute(otherRoute))
		g := &gate{}
		g.close()
		e.res.OnLookup = func(ctx context.Context, _ string) error { return g.pass(ctx) }
		c := e.route(firstRoute)
		c.want("")
		d := e.send("down")
		c.want("ROUTE_APPLY_FAILED")
		d.want("OK")
		e.wantWrites(0)
		if got := e.storedRoute(); got != otherRoute {
			t.Errorf("stored %q", got)
		}
		e.wantStatus("down", "demo", "", "")
		e.finish()
	})
}

// TestRouteApplyFails has a WireGuard device that refuses the endpoint.
func TestRouteApplyFails(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := connected(t)
		e.wantLog(begun...)
		e.last().setErr = tunnel.ErrEndpoint
		e.route(otherRoute).want("ROUTE_APPLY_FAILED")
		e.wantTarget(firstEndpoint, 1)
		e.wantHandshakes(0)
		e.wantWrites(2) // the route, and the old one again
		e.wantStatus("up", "demo", firstRoute, "")
		if got := e.storedRoute(); got != firstRoute {
			t.Errorf("stored %q", got)
		}
		e.wantLog("route_change_failed apply")
		e.finish()
	})
}

// TestRouteHandshakeFails has a WireGuard device that cannot start the
// handshake after the switch: it is logged, and the route has changed.
func TestRouteHandshakeFails(t *testing.T) {
	for reason, err := range map[string]error{"send": tunnel.ErrHandshake, "closed": tunnel.ErrClosed} {
		t.Run(reason, func(t *testing.T) {
			bubble(t, func(t *testing.T) {
				e := connected(t)
				e.wantLog(begun...)
				e.last().handshakeErr = err
				e.route(otherRoute).want("ROUTE_CHANGED")
				e.wantTarget(otherEndpoint, 1)
				e.wantHandshakes(1)
				e.wantWrites(1)
				e.wantStatus("up", "demo", otherRoute, "")
				if got := e.storedRoute(); got != otherRoute {
					t.Errorf("stored %q", got)
				}
				e.wantLog("route_changed", "route_handshake_failed "+reason)
				e.finish()
			})
		})
	}
}

// TestRouteRestoreFails cannot put the old route back.
func TestRouteRestoreFails(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := connected(t)
		e.wantLog(begun...)
		l := e.last()
		l.setErr = tunnel.ErrEndpoint
		l.onSet = func() { e.fs.FailWrite(e.files.State.Path, fs.ErrPermission, false) }
		e.route(otherRoute).want("ROUTE_APPLY_FAILED")
		e.fs.FailWrite(e.files.State.Path, nil, false)
		e.wantWrites(2)
		e.wantStatus("up", "demo", firstRoute, "")
		e.wantLog("route_change_failed apply", "route_restore_failed cause=permission_denied")
		e.finish()
	})
}

// TestRoutePersistFails does not change the endpoint when state.json cannot
// be read or written.
func TestRoutePersistFails(t *testing.T) {
	each(t, map[string]struct {
		edit   func(e *env)
		writes int
		log    string
	}{
		"write": {func(e *env) { e.fs.FailWrite(e.files.State.Path, fs.ErrPermission, false) }, 1, "route_change_failed persist cause=permission_denied"},
		"read":  {func(e *env) { e.fs.FailRead(e.files.State.Path, fs.ErrPermission) }, 0, "route_change_failed state_unreadable cause=permission_denied"},
	}, func(t *testing.T, tc struct {
		edit   func(e *env)
		writes int
		log    string
	}) {
		e := connected(t)
		e.wantLog(begun...)
		tc.edit(e)
		e.route(otherRoute).want("ROUTE_APPLY_FAILED")
		e.fs.FailWrite(e.files.State.Path, nil, false)
		e.fs.FailRead(e.files.State.Path, nil)
		e.wantTarget(firstEndpoint, 0)
		e.wantHandshakes(0)
		e.wantWrites(tc.writes)
		e.wantStatus("up", "demo", firstRoute, "")
		if got := e.storedRoute(); got != firstRoute {
			t.Errorf("stored %q", got)
		}
		e.wantLog(tc.log)
		e.finish()
	})
}

// TestRouteWhileDown records the route, which the next up uses.
func TestRouteWhileDown(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := disconnected(t)
		before := e.counts()
		e.route(otherRoute).want("ROUTE_CHANGED")
		e.wantCounts(before, counts{reads: 2}) // device.json and state.json
		e.wantWrites(1)
		e.wantStatus("down", "demo", "", "")
		e.handshake = e.clock.Now()
		e.do("up", "OK")
		if got := e.configs[len(e.configs)-1].Endpoint; got != otherEndpoint {
			t.Errorf("endpoint %v", got)
		}
		e.wantHandshakes(0) // Up makes its own
		e.wantStatus("up", "demo", otherRoute, "2026-01-01T00:00:00Z")
		e.finish()
	})
}

// TestRouteWhileDownFails cannot read device.json, or write state.json.
func TestRouteWhileDownFails(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := disconnected(t)
		e.log.reset()
		e.fs.FailRead(e.files.Device.Path, fs.ErrPermission)
		e.route(otherRoute).want("INTERNAL_ERROR")
		e.fs.FailRead(e.files.Device.Path, nil)
		e.wantWrites(0)
		e.fs.FailWrite(e.files.State.Path, fs.ErrPermission, false)
		e.route(otherRoute).want("ROUTE_APPLY_FAILED")
		e.fs.FailWrite(e.files.State.Path, nil, false)
		e.wantWrites(1)
		if got := e.storedRoute(); got != firstRoute {
			t.Errorf("stored %q", got)
		}
		e.wantLog("route_change_failed device_unreadable cause=permission_denied", "route_change_failed persist cause=permission_denied")
		e.wantStatus("down", "demo", "", "")
		e.finish()
	})
}

// TestRouteWhileRetrying starts the next attempt at once, on the new route.
func TestRouteWhileRetrying(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := newEnv(t)
		e.res.Err = errInjected
		e.begin()
		e.wantTunnel("connecting")
		e.route(otherRoute).want("ROUTE_CHANGED")
		e.wantWrites(1)
		e.wantStatus("up", "demo", otherRoute, "")
		e.wantTarget(otherEndpoint, 0)
		e.wantHandshakes(0)
		e.finish()
	})
}

// TestRouteWhileConnecting waits for the attempt, and then switches the
// tunnel that it made.
func TestRouteWhileConnecting(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := newEnv(t)
		g := &gate{}
		g.close()
		e.res.OnLookup = func(ctx context.Context, _ string) error { return g.pass(ctx) }
		e.begin()
		c := e.route(otherRoute)
		c.want("")
		g.open()
		c.want("ROUTE_CHANGED")
		e.wantTarget(otherEndpoint, 1)
		e.wantHandshakes(1)
		e.wantWrites(1)
		e.wantStatus("up", "demo", otherRoute, "")
		e.wantOneInterface()
		e.finish()
	})
}

// TestRouteWhenTheDaemonEnds has a route command that waits for an attempt.
func TestRouteWhenTheDaemonEnds(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := newEnv(t)
		g := &gate{}
		g.close()
		e.res.OnLookup = func(ctx context.Context, _ string) error { return g.pass(ctx) }
		e.begin()
		c := e.route(otherRoute)
		e.finish()
		c.wantAbort("INTERNAL_ERROR")
		if got := e.storedRoute(); got != firstRoute {
			t.Errorf("stored %q", got)
		}
	})
}

// TestStoredRouteGone starts on the first route when the stored one is not
// one of the device, and leaves state.json as it is.
func TestStoredRouteGone(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := connected(t, onRoute("旧线路"))
		e.wantStatus("up", "demo", firstRoute, "")
		e.route("旧线路").want("COMMAND_REJECTED")
		if got := e.storedRoute(); got != "旧线路" {
			t.Errorf("stored %q", got)
		}
		e.finish() // which checks that nothing was written
	})
}

// TestRouteAfterRestart connects on the route that was switched to.
func TestRouteAfterRestart(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := connected(t)
		e.route(otherRoute).want("ROUTE_CHANGED")
		e.wantWrites(1)
		e.finish()
		e.begin()
		e.ended = false
		e.wantStatus("up", "demo", otherRoute, "")
		if got := e.configs[len(e.configs)-1].Endpoint; got != otherEndpoint {
			t.Errorf("endpoint %v", got)
		}
		e.finish()
	})
}

// ---- looking the host up again ----

// TestRefreshWithoutHandshake looks the host up every 180 s while there is
// no handshake.
func TestRefreshWithoutHandshake(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := connected(t)
		e.wantLog(begun...)
		e.res.Hosts[hubHost] = []netip.Addr{movedAddr}
		before := e.counts()
		e.pass(resolveAge - time.Second)
		e.wantCounts(before, counts{})
		e.pass(time.Second)
		e.wantCounts(before, counts{lookups: 1})
		e.wantTarget(movedEndpoint, 1)
		e.wantLog("endpoint_changed stale_handshake")

		// The same address, and then a failure.
		e.pass(resolveAge - time.Second)
		e.wantCounts(before, counts{lookups: 1})
		e.pass(time.Second)
		e.wantCounts(before, counts{lookups: 2})
		e.wantTarget(movedEndpoint, 1)
		e.wantHandshakes(0)
		e.res.Err = errInjected
		e.pass(resolveAge)
		e.wantCounts(before, counts{lookups: 3})
		e.wantLog("endpoint_refresh_failed resolve")
		e.pass(resolveAge - time.Second)
		e.wantCounts(before, counts{lookups: 3})
		e.pass(time.Second)
		e.wantCounts(before, counts{lookups: 4})
		e.wantTarget(movedEndpoint, 1)
		e.wantHandshakes(0)
		e.wantStatus("up", "demo", firstRoute, "")
		e.wantOneInterface()
		e.wantWrites(0)
		e.finish()
	})
}

// TestRefreshWithOldHandshake has a handshake that gets old.
func TestRefreshWithOldHandshake(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := connected(t, func(e *env) { e.handshake = e.clock.Now() })
		before := e.counts()
		e.pass(resolveAge)
		e.wantCounts(before, counts{}) // the handshake is 180 s old, which counts
		e.pass(watchInterval)
		e.wantCounts(before, counts{lookups: 1})
		e.wantTarget(firstEndpoint, 0)
		e.finish()
	})
}

// TestNoRefreshWithHandshakes has a handshake every 100 s.
func TestNoRefreshWithHandshakes(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := connected(t, func(e *env) { e.handshake = e.clock.Now() })
		before := e.counts()
		for range 10 {
			e.pass(100 * time.Second)
			e.last().set(e.clock.Now(), nil)
		}
		e.wantCounts(before, counts{})
		e.finish()
	})
}

// TestNoRefreshOfAnAddress has a route whose host is an address: it is
// never looked up, and the handshake is not read for it. A wake or a change
// of the network starts a handshake all the same.
func TestNoRefreshOfAnAddress(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := connected(t, onRoute(otherRoute), func(e *env) { e.handshake = e.clock.Now() })
		e.pass(pollInterval)
		n := e.last().readCount()
		for i, kind := range []port.NetEventKind{port.Wake, port.NetworkChanged} {
			e.ev.Emit(port.NetEvent{Kind: kind})
			e.wantHandshakes(i + 1)
		}
		e.pass(10 * time.Minute)
		e.wantHandshakes(2)
		e.wantTarget(otherEndpoint, 0)
		if got := e.last().readCount(); got != n {
			t.Errorf("%d reads", got-n)
		}
		e.wantCounts(counts{}, counts{opens: 1, reads: 4})
		e.finish()
	})
}

// TestRefreshOnNetEvent starts a handshake and looks the host up at once,
// whenever the system wakes or changes the network.
func TestRefreshOnNetEvent(t *testing.T) {
	t.Run("wake", func(t *testing.T) { bubble(t, func(t *testing.T) { refreshOn(t, port.Wake, "wake") }) })
	t.Run("network", func(t *testing.T) {
		bubble(t, func(t *testing.T) { refreshOn(t, port.NetworkChanged, "network_changed") })
	})
}

func refreshOn(t *testing.T, sudden port.NetEventKind, reason string) {
	e := connected(t, func(e *env) { e.handshake = e.clock.Now() })
	e.wantLog(append(begun, "first_handshake handshake_at=2026-01-01T00:00:00Z")...)
	before := e.counts()
	for _, kind := range []port.NetEventKind{port.RoutesChanged, port.Sleep} {
		e.ev.Emit(port.NetEvent{Kind: kind})
	}
	e.settle()
	e.wantCounts(before, counts{})
	e.wantHandshakes(0)

	// The handshake does not wait for the lookup.
	g := &gate{}
	g.close()
	e.res.OnLookup = func(ctx context.Context, _ string) error { return g.pass(ctx) }

	e.res.Hosts[hubHost] = []netip.Addr{movedAddr}
	e.ev.Emit(port.NetEvent{Kind: sudden})
	e.wantHandshakes(1)
	e.wantTarget(firstEndpoint, 0)
	g.open()
	e.wantHandshakes(2) // with the new address
	e.wantCounts(before, counts{lookups: 1})
	e.wantTarget(movedEndpoint, 1)
	e.wantLog("endpoint_changed " + reason)

	e.ev.Emit(port.NetEvent{Kind: sudden})
	e.settle()
	e.wantCounts(before, counts{lookups: 2})
	e.wantTarget(movedEndpoint, 1)
	e.wantHandshakes(3)

	e.res.Hosts = nil
	e.ev.Emit(port.NetEvent{Kind: sudden})
	e.settle()
	e.wantCounts(before, counts{lookups: 3})
	e.wantLog("endpoint_refresh_failed resolve cause=dns_not_found")
	e.wantHandshakes(4)

	e.do("down", "OK")
	e.ev.Emit(port.NetEvent{Kind: sudden})
	e.settle()
	e.wantCounts(before, counts{lookups: 3, resets: 1})
	e.wantStatus("down", "demo", "", "")
	e.finish()
}

// TestNetEventDuringRefresh has the network change while the lookup after a
// wake hangs, as when a lid opens: the next handshake does not wait for it.
func TestNetEventDuringRefresh(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := connected(t, func(e *env) { e.handshake = e.clock.Now() })
		e.wantLog(append(begun, "first_handshake handshake_at=2026-01-01T00:00:00Z")...)
		before := e.counts()
		g := &gate{}
		g.close()
		e.res.OnLookup = func(ctx context.Context, _ string) error { return g.pass(ctx) }
		e.ev.Emit(port.NetEvent{Kind: port.Wake})
		e.wantHandshakes(1)
		e.pass(3 * time.Second)
		e.res.Hosts[hubHost] = []netip.Addr{movedAddr}
		e.ev.Emit(port.NetEvent{Kind: port.NetworkChanged})
		e.wantHandshakes(2) // without time passing
		e.wantTarget(firstEndpoint, 0)
		e.wantCounts(before, counts{lookups: 2})
		g.open()
		e.wantHandshakes(3)
		e.wantTarget(movedEndpoint, 1)
		e.wantLog("endpoint_changed network_changed")
		e.wantOneInterface()
		e.finish()
	})
}

// TestNetEventDuringSwitch looks the host of a switch up anew when the
// network changes meanwhile, and keeps the route before alive until then.
func TestNetEventDuringSwitch(t *testing.T) {
	for _, kind := range []port.NetEventKind{port.Wake, port.NetworkChanged} {
		for _, works := range []bool{true, false} { // the lookup on the new network
			t.Run(fmt.Sprintf("%s, works %v", kind, works), func(t *testing.T) {
				bubble(t, func(t *testing.T) {
					e := connected(t, onRoute(otherRoute))
					g := &gate{}
					g.close()
					e.res.OnLookup = func(ctx context.Context, _ string) error { return g.pass(ctx) }
					c := e.route(firstRoute)
					e.pass(time.Second)
					e.ev.Emit(port.NetEvent{Kind: kind})
					// Without time passing: a handshake over the route before,
					// while the new lookup runs.
					e.wantHandshakes(1)
					e.wantTarget(otherEndpoint, 0)
					c.want("")
					if works {
						g.open()
						c.want("ROUTE_CHANGED")
						e.wantHandshakes(2)
						e.wantTarget(firstEndpoint, 1)
						e.wantWrites(1)
					} else {
						e.pass(resolveTimeout)
						c.want("ROUTE_APPLY_FAILED")
						e.wantTarget(otherEndpoint, 0)
						g.open()
					}
					want := map[bool]string{true: firstRoute, false: otherRoute}[works]
					if got := e.storedRoute(); got != want {
						t.Errorf("stored %q", got)
					}
					e.wantOneInterface()
					e.finish()
				})
			})
		}
	}
}

// TestNetEventBeforeSwitch has the network change while a refresh runs and a
// switch waits for it: the handshake that is due does not wait for the lookup
// of the switch.
func TestNetEventBeforeSwitch(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := connected(t)
		g := &gate{}
		g.close()
		e.res.OnLookup = func(ctx context.Context, _ string) error { return g.pass(ctx) }
		e.ev.Emit(port.NetEvent{Kind: port.Wake})
		e.wantHandshakes(1)
		c := e.route(firstRoute)
		c.want("")
		e.ev.Emit(port.NetEvent{Kind: port.NetworkChanged})
		e.wantHandshakes(2) // without time passing
		g.open()
		c.want("ROUTE_CHANGED")
		e.finish()
	})
}

// TestWithoutEvents goes on without them.
func TestWithoutEvents(t *testing.T) {
	t.Run("subscribe fails", func(t *testing.T) {
		bubble(t, func(t *testing.T) {
			e := newEnv(t)
			e.ev.Err = fs.ErrPermission
			e.begin()
			e.wantTunnel("up")
			e.wantLog("daemon_started", "net_events_failed cause=permission_denied", "tunnel_up")
			e.finish()
		})
	})
	t.Run("none", func(t *testing.T) {
		bubble(t, func(t *testing.T) {
			e := newEnv(t)
			e.deps.NetEvents = nil
			e.begin()
			e.wantTunnel("up")
			e.finish()
		})
	})
}
