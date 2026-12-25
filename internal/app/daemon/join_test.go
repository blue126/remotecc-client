package daemon

import (
	"context"
	"encoding/json"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/blue126/remotecc-client/internal/core/bundle"
	"github.com/blue126/remotecc-client/internal/core/control"
	"github.com/blue126/remotecc-client/internal/core/state"
	"github.com/blue126/remotecc-client/internal/core/tunnel"
	"github.com/blue126/remotecc-client/internal/port"
)

const (
	fast       = bundle.RouteAccelerated
	direct     = bundle.RouteDirect
	directHost = "direct.example.com" // when 普通 is not an address
	tick       = pollInterval / 2     // the step of run
)

// joinRig is a daemon whose device has 加速, at a host that is a name, and
// 普通, at an address, with a Hub that answers handshakes on the routes that
// are open. The WireGuard device sends an initiation again after 5 s, and
// starts a handshake by itself when the last one is 120 s old.
type joinRig struct {
	*env
	began time.Time

	mu    sync.Mutex
	open  map[string]bool // by route
	delay time.Duration   // of an answer
	dials []joinDial
	// sent is when the latest initiation went out, which is unanswered.
	sent time.Time
}

// joinDial is a handshake that the daemon asked for.
type joinDial struct {
	route string
	at    time.Duration // since the rig began
}

func (n *joinRig) routeOf(l *testLink) string {
	to, _ := l.target()
	switch to {
	case firstEndpoint, movedEndpoint:
		return fast
	case otherEndpoint:
		return direct
	}
	n.t.Errorf("endpoint %v", to)
	return ""
}

func newJoin(t *testing.T, open ...string) *joinRig {
	t.Helper()
	n := &joinRig{env: newEnv(t), open: map[string]bool{}}
	n.devices([]bundle.Endpoint{{Name: direct, Host: otherHost}, {Name: fast, Host: hubHost}}, fast)
	n.began = n.clock.Now()
	n.set(true, open...)
	n.newLink = func(l *testLink) {
		n.initiate(l)
		l.onHandshake = func() {
			n.mu.Lock()
			n.dials = append(n.dials, joinDial{n.routeOf(l), n.clock.Now().Sub(n.began)})
			n.mu.Unlock()
			n.initiate(l)
		}
	}
	return n
}

// devices installs a device with these routes, on route.
func (n *joinRig) devices(list []bundle.Endpoint, route string) {
	n.install(func(b *bundle.Bundle, st *state.State) { b.Root.Endpoints, st.Route = list, route })
}

func (n *joinRig) set(open bool, routes ...string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, r := range routes {
		n.open[r] = open
	}
}

func (n *joinRig) initiate(l *testLink) {
	n.mu.Lock()
	n.sent = n.clock.Now()
	n.mu.Unlock()
	n.answer(l)
}

// answer completes the handshake that is under way, if the route is open.
func (n *joinRig) answer(l *testLink) {
	route := n.routeOf(l)
	n.mu.Lock()
	defer n.mu.Unlock()
	now := n.clock.Now()
	if n.sent.IsZero() || !n.open[route] || now.Sub(n.sent) < n.delay {
		return
	}
	n.sent = time.Time{}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.responses++
	l.handshake = now
}

// run lets time pass for the daemon, WireGuard and the Hub.
func (n *joinRig) run(d time.Duration) {
	n.t.Helper()
	for ; d > 0; d -= tick {
		n.settle()
		n.clock.Advance(tick)
		n.settle()
		if len(n.links) == 0 {
			continue
		}
		l := n.last()
		n.mu.Lock()
		sent, now := n.sent, n.clock.Now()
		n.mu.Unlock()
		l.mu.Lock()
		old := now.Sub(l.handshake) >= 120*time.Second
		l.mu.Unlock()
		if !sent.IsZero() && now.Sub(sent) >= 5*time.Second || sent.IsZero() && old {
			n.initiate(l)
		} else {
			n.answer(l)
		}
		n.settle()
	}
}

// until runs until at since the rig began.
func (n *joinRig) until(at time.Duration) { n.t.Helper(); n.run(at - n.clock.Now().Sub(n.began)) }

func (n *joinRig) since() time.Duration { return n.clock.Now().Sub(n.began) }

// times are the seconds at which the daemon dialled route, from from on.
func (n *joinRig) times(route string, from time.Duration) []float64 {
	n.settle()
	n.mu.Lock()
	defer n.mu.Unlock()
	var out []float64
	for _, d := range n.dials {
		if d.route == route && d.at >= from {
			out = append(out, (d.at - from).Seconds())
		}
	}
	return out
}

func (n *joinRig) wantTimes(route string, from time.Duration, want ...float64) {
	n.t.Helper()
	if got := n.times(route, from); !slices.Equal(got, want) {
		n.t.Errorf("%s dialled at %v, want %v", route, got, want)
	}
}

func (n *joinRig) data() control.StatusData {
	n.t.Helper()
	var s control.StatusData
	if err := json.Unmarshal([]byte(n.status()), &s); err != nil {
		n.t.Fatal(err)
	}
	return s
}

// wantJoin checks the status, "" for a route is null, and that the route in
// use is that of the endpoint, unless a probe runs.
func (n *joinRig) wantJoin(route, active string, join control.AccelJoin) {
	n.t.Helper()
	s := n.data()
	text := func(p *string) string {
		if p == nil {
			return ""
		}
		return *p
	}
	if text(s.Route) != route || text(s.RouteActive) != active || s.AccelJoin != join {
		n.t.Errorf("at %v: route %q, active %q, %s, want %q, %q, %s", n.since(), text(s.Route), text(s.RouteActive), s.AccelJoin, route, active, join)
	}
	if active == "" {
		return
	}
	n.mu.Lock()
	probing := len(n.dials) > 0 && n.dials[len(n.dials)-1].route == fast && active == direct
	n.mu.Unlock()
	if active == "慢" { // at the host of 加速
		active = fast
	}
	if got := n.routeOf(n.last()); got != active && !probing {
		n.t.Errorf("at %v: the endpoint is that of %s, want %s", n.since(), got, active)
	}
}

// logged counts the lines of the log that start with prefix.
func (n *joinRig) logged(prefix string) int {
	n.settle()
	c := 0
	for _, l := range n.log.lines() {
		if strings.HasPrefix(l, prefix) {
			c++
		}
	}
	return c
}

func (n *joinRig) wantLogged(prefix string, want int) {
	n.t.Helper()
	if got := n.logged(prefix); got != want {
		n.t.Errorf("%d lines %q, want %d", got, prefix, want)
	}
}

// fellBack starts a daemon that has just fallen back, at 6 s.
func fellBack(t *testing.T, open ...string) *joinRig {
	t.Helper()
	n := newJoin(t, open...)
	n.begin()
	n.until(joinTimeout)
	n.wantJoin(fast, direct, control.AccelJoinJoining)
	return n
}

// hang makes lookups of host wait until the gate opens or their time is up.
func (n *joinRig) hang(host string) *gate {
	g := &gate{}
	g.close()
	n.res.OnLookup = func(ctx context.Context, h string) error {
		if h == host {
			return g.pass(ctx)
		}
		return nil
	}
	return g
}

// ---- falling back ----

// TestJoinFallsBack starts on 加速, and 普通 is used after 6 s, in place and
// with 加速 still selected; also after a restart.
func TestJoinFallsBack(t *testing.T) {
	bubble(t, func(t *testing.T) {
		n := newJoin(t, direct)
		n.begin()
		n.wantJoin(fast, fast, control.AccelJoinJoining)
		n.until(joinTimeout - tick)
		n.wantJoin(fast, fast, control.AccelJoinJoining)
		n.wantHandshakes(0)
		n.run(tick)
		n.wantJoin(fast, direct, control.AccelJoinJoining)
		n.wantTarget(otherEndpoint, 1)
		n.wantHandshakes(1)
		n.wantOneInterface()
		// In either order: the handshake is answered at once.
		n.wantLogged("route_fallback no_handshake", 1)
		n.wantLogged("first_handshake handshake_at=2026-01-01T00:00:06Z", 1)
		n.run(time.Second)
		if s := n.data(); s.LastHandshake == nil || *s.LastHandshake != "2026-01-01T00:00:06Z" {
			t.Errorf("handshake %v", s.LastHandshake)
		}
		n.do("up", "OK") // a handshake on 普通 counts

		n.finish()
		if got := n.storedRoute(); got != fast {
			t.Errorf("stored %q", got)
		}
		n.begin()
		n.ended = false
		n.wantJoin(fast, fast, control.AccelJoinJoining)
		n.run(joinTimeout)
		n.wantJoin(fast, direct, control.AccelJoinJoining)
		n.finish()
		n.wantWrites(0)
	})
}

// TestJoinInTime has the handshake on 加速 at once, and, when WireGuard sends
// the initiation again, after 5 s and just before 6 s.
func TestJoinInTime(t *testing.T) {
	for _, at := range []time.Duration{0, 5 * time.Second, joinTimeout - tick} {
		t.Run(at.String(), func(t *testing.T) {
			bubble(t, func(t *testing.T) {
				n := newJoin(t, direct)
				n.set(at == 0, fast)
				n.delay = max(at-5*time.Second, 0)
				n.begin()
				n.until(5*time.Second - tick)
				n.set(true, fast)
				n.until(joinTimeout)
				n.wantJoin(fast, fast, control.AccelJoinJoined)
				n.run(5 * time.Minute)
				n.wantJoin(fast, fast, control.AccelJoinJoined)
				n.wantTarget(firstEndpoint, 0)
				n.wantHandshakes(0)
				n.wantLogged("route_joined", 1)
				n.wantLogged("route_fallback", 0)
				n.finish()
			})
		})
	}
}

// TestJoinOnCommand switches from 普通 to 加速.
func TestJoinOnCommand(t *testing.T) {
	bubble(t, func(t *testing.T) {
		n := newJoin(t, direct)
		n.devices([]bundle.Endpoint{{Name: direct, Host: otherHost}, {Name: fast, Host: hubHost}}, direct)
		n.begin()
		n.wantJoin(direct, direct, control.AccelJoinNone)
		n.until(10 * time.Second)
		n.route(fast).want("ROUTE_CHANGED")
		n.wantWrites(1)
		n.wantJoin(fast, fast, control.AccelJoinJoining)
		n.run(joinTimeout - tick)
		n.wantJoin(fast, fast, control.AccelJoinJoining)
		n.run(tick)
		n.wantJoin(fast, direct, control.AccelJoinJoining)
		n.wantTarget(otherEndpoint, 2)
		n.wantOneInterface()
		n.finish()
	})
}

// TestJoinStalled has a handshake on 加速 that gets 180 s old, each time the
// network goes away: 加速 is dialled once, and then 普通.
func TestJoinStalled(t *testing.T) {
	bubble(t, func(t *testing.T) {
		n := newJoin(t, fast, direct)
		n.begin()
		for range 2 {
			n.run(10 * time.Minute) // WireGuard keeps the handshake recent
			n.wantJoin(fast, fast, control.AccelJoinJoined)
			dialled := len(n.times(fast, 0))
			n.set(false, fast)
			last := n.last().handshake
			n.run(last.Add(handshakeAge).Sub(n.clock.Now()) - tick)
			if got := len(n.times(fast, 0)); got != dialled {
				t.Errorf("%d dials before the handshake is old", got-dialled)
			}
			n.wantJoin(fast, fast, control.AccelJoinJoined)
			n.run(2 * time.Second)
			if got := len(n.times(fast, 0)); got != dialled+1 {
				t.Errorf("%d dials after 2 s", got-dialled)
			}
			n.wantJoin(fast, fast, control.AccelJoinJoining)
			n.run(joinTimeout)
			n.wantJoin(fast, direct, control.AccelJoinJoining)
			n.set(true, fast)
			n.run(7 * time.Second)
			n.wantJoin(fast, fast, control.AccelJoinJoined)
		}
		n.wantLogged("route_fallback no_handshake", 2)
		n.wantLogged("route_joined", 3)
		n.wantOneInterface()
		n.finish()
	})
}

// TestJoinAfterSleep has the wall clock jump, as when the system slept.
func TestJoinAfterSleep(t *testing.T) {
	bubble(t, func(t *testing.T) {
		n := newJoin(t, fast, direct)
		n.begin()
		n.run(10 * time.Second)
		n.set(false, fast)
		n.last().set(n.clock.Now().Add(-time.Hour), nil)
		// The daemon knows of a handshake 10 s ago; the hour has passed for
		// it once the clock says so.
		n.clock.Advance(time.Hour)
		at := n.since()
		n.run(2 * time.Second)
		if got := n.times(fast, at); len(got) != 1 {
			t.Errorf("加速 dialled at %v", got)
		}
		n.run(joinTimeout)
		n.wantJoin(fast, direct, control.AccelJoinJoining)
		n.finish()
	})
}

// TestJoinSlowUp has an Up that takes 3 s. The time for the handshake runs
// from its end, and a handshake that completed before that counts.
func TestJoinSlowUp(t *testing.T) {
	const slow = 3 * time.Second
	// start has Up wait before it starts the handshake, or after.
	start := func(t *testing.T, before bool, open ...string) *joinRig {
		n := newJoin(t, open...)
		initiate := n.newLink
		n.newLink = func(l *testLink) {
			if !before {
				initiate(l)
			}
			<-n.clock.NewTimer(slow).C()
			if before {
				initiate(l)
			}
		}
		return n
	}
	t.Run("sent again", func(t *testing.T) {
		bubble(t, func(t *testing.T) {
			n := start(t, true, direct)
			n.begin()
			n.until(slow + 5*time.Second - tick)
			n.wantJoin(fast, fast, control.AccelJoinJoining)
			n.set(true, fast)
			n.until(slow + joinTimeout)
			n.wantJoin(fast, fast, control.AccelJoinJoined)
			n.wantHandshakes(0)
			n.finish()
		})
	})
	t.Run("no answer", func(t *testing.T) {
		bubble(t, func(t *testing.T) {
			n := start(t, true, direct)
			n.begin()
			n.until(slow + joinTimeout - tick)
			n.wantJoin(fast, fast, control.AccelJoinJoining)
			n.run(tick)
			n.wantJoin(fast, direct, control.AccelJoinJoining)
			n.finish()
		})
	})
	t.Run("answered before the end", func(t *testing.T) {
		bubble(t, func(t *testing.T) {
			n := start(t, false, fast)
			n.begin()
			n.until(slow + time.Second)
			n.wantJoin(fast, fast, control.AccelJoinJoined)
			n.run(joinTimeout)
			n.wantJoin(fast, fast, control.AccelJoinJoined)
			n.wantHandshakes(0)
			n.finish()
		})
	})
	t.Run("普通 answered before the end", func(t *testing.T) {
		bubble(t, func(t *testing.T) {
			n := start(t, false, direct)
			n.res.Hosts = nil
			n.begin()
			n.until(slow + 2*directRetry)
			n.wantJoin(fast, direct, control.AccelJoinJoining)
			n.wantHandshakes(0)
			n.finish()
		})
	})
}

// TestJoinWithoutBothRoutes never falls back.
func TestJoinWithoutBothRoutes(t *testing.T) {
	each(t, map[string]struct {
		list  []bundle.Endpoint
		route string
	}{
		"only 加速":    {[]bundle.Endpoint{{Name: fast, Host: hubHost}}, fast},
		"without 普通": {[]bundle.Endpoint{{Name: fast, Host: hubHost}, {Name: "备用", Host: otherHost}}, fast},
		"without 加速": {[]bundle.Endpoint{{Name: direct, Host: otherHost}, {Name: "备用", Host: hubHost}}, "备用"},
		"on 普通":      {[]bundle.Endpoint{{Name: direct, Host: otherHost}, {Name: fast, Host: hubHost}}, direct},
	}, func(t *testing.T, tc struct {
		list  []bundle.Endpoint
		route string
	}) {
		n := newJoin(t)
		n.devices(tc.list, tc.route)
		n.begin()
		n.run(5 * time.Minute)
		s := n.data()
		if *s.Route != tc.route || *s.RouteActive != tc.route || s.AccelJoin != control.AccelJoinNone {
			t.Errorf("%q, %q, %s", *s.Route, *s.RouteActive, s.AccelJoin)
		}
		if _, sets := n.last().target(); sets != 0 {
			t.Errorf("%d changes", sets)
		}
		n.wantHandshakes(0)
		n.finish()
	})
}

// ---- lookups ----

// TestJoinResolveFails has no address of 加速, at the start and on a
// command: 普通 is used within 6 s.
func TestJoinResolveFails(t *testing.T) {
	type lookup struct {
		edit func(*joinRig)
		wait time.Duration
		log  string
	}
	for name, l := range map[string]lookup{
		"not found": {func(n *joinRig) { n.res.Hosts = nil }, 0, "route_fallback resolve cause=dns_not_found"},
		"hangs":     {func(n *joinRig) { n.hang(hubHost) }, joinTimeout, "route_fallback resolve cause=dns_timeout"},
	} {
		t.Run("start, "+name, func(t *testing.T) {
			bubble(t, func(t *testing.T) {
				n := newJoin(t, direct)
				l.edit(n)
				n.begin()
				n.run(l.wait)
				n.wantJoin(fast, direct, control.AccelJoinJoining)
				n.wantTarget(otherEndpoint, 0)
				n.wantLogged(l.log, 1)
				n.finish()
			})
		})
		t.Run("command, "+name, func(t *testing.T) {
			bubble(t, func(t *testing.T) {
				n := newJoin(t, direct)
				n.devices([]bundle.Endpoint{{Name: direct, Host: otherHost}, {Name: fast, Host: hubHost}}, direct)
				n.begin()
				l.edit(n)
				c := n.route(fast)
				n.run(l.wait)
				c.want("ROUTE_CHANGED")
				n.wantWrites(1)
				if got := n.storedRoute(); got != fast {
					t.Errorf("stored %q", got)
				}
				n.wantJoin(fast, direct, control.AccelJoinJoining)
				n.wantLogged(l.log, 1)
				n.finish()
			})
		})
	}
}

// TestJoinResolvesNeither has names for both hosts, and no address.
func TestJoinResolvesNeither(t *testing.T) {
	list := []bundle.Endpoint{{Name: direct, Host: directHost}, {Name: fast, Host: hubHost}, {Name: "备用", Host: otherHost}}
	bubble(t, func(t *testing.T) {
		n := newJoin(t, direct)
		n.devices(list, fast)
		n.res.Hosts = nil
		n.begin()
		n.wantTunnel("connecting")
		n.wantJoin("", "", control.AccelJoinNone)
		n.wantLogged("connect_failed resolve", 1)
		n.finish()
	})
	bubble(t, func(t *testing.T) {
		n := newJoin(t, direct)
		n.devices(list, "备用")
		n.res.Hosts = nil
		n.begin()
		n.route(fast).want("ROUTE_APPLY_FAILED")
		n.wantWrites(0)
		s := n.data()
		if *s.Route != "备用" || s.AccelJoin != control.AccelJoinNone {
			t.Errorf("%+v", s)
		}
		n.finish()
	})
	// The tunnel uses the address of 普通: that does.
	bubble(t, func(t *testing.T) {
		n := newJoin(t, direct)
		n.devices(list, direct)
		n.res.Hosts = map[string][]netip.Addr{directHost: {netip.MustParseAddr(otherHost)}}
		n.begin()
		n.res.Hosts = nil
		n.route(fast).want("ROUTE_CHANGED")
		n.wantWrites(1)
		n.wantJoin(fast, direct, control.AccelJoinJoining)
		n.finish()
	})
}

// TestJoinDirectIsAName has 普通 at a name, which is looked up while 加速 has
// its time.
func TestJoinDirectIsAName(t *testing.T) {
	list := []bundle.Endpoint{{Name: direct, Host: directHost}, {Name: fast, Host: hubHost}}
	hosts := map[string][]netip.Addr{directHost: {netip.MustParseAddr(otherHost)}, hubHost: {hubAddr}}
	t.Run("in time", func(t *testing.T) {
		bubble(t, func(t *testing.T) {
			n := newJoin(t, direct)
			n.devices(list, fast)
			n.res.Hosts = hosts
			n.begin()
			n.until(joinTimeout)
			n.wantJoin(fast, direct, control.AccelJoinJoining)
			n.finish()
		})
	})
	t.Run("late", func(t *testing.T) {
		bubble(t, func(t *testing.T) {
			n := newJoin(t, direct)
			n.devices(list, fast)
			n.res.Hosts = hosts
			g := n.hang(directHost)
			n.begin()
			n.until(joinTimeout + 2*time.Second)
			n.wantJoin(fast, fast, control.AccelJoinJoining)
			g.open()
			n.wantJoin(fast, direct, control.AccelJoinJoining)
			n.finish()
		})
	})
	t.Run("加速 hangs", func(t *testing.T) {
		bubble(t, func(t *testing.T) {
			n := newJoin(t, direct)
			n.devices(list, fast)
			n.res.Hosts = hosts
			n.hang(hubHost)
			n.begin()
			n.until(joinTimeout)
			n.wantJoin(fast, direct, control.AccelJoinJoining)
			n.finish()
		})
	})
}

// wantDense checks that route was dialled at least every 5 s from from to
// now.
func (n *joinRig) wantDense(route string, from time.Duration) {
	n.t.Helper()
	last := 0.0
	for _, at := range append(n.times(route, from), (n.since() - from).Seconds()) {
		if at-last > 5 {
			n.t.Errorf("%s not dialled from %v to %v s", route, last, at)
		}
		last = at
	}
}

// TestJoinResolveHangsWhileDown has neither an address of 加速 nor a network:
// 普通 is dialled every 5 s all the same, and 加速 as soon as its address is
// there.
func TestJoinResolveHangsWhileDown(t *testing.T) {
	bubble(t, func(t *testing.T) {
		n := newJoin(t)
		g := n.hang(hubHost)
		n.begin()
		n.until(joinTimeout)
		n.run(8 * time.Minute)
		n.wantDense(direct, joinTimeout)
		n.wantTimes(fast, 0)
		n.wantJoin(fast, direct, control.AccelJoinJoining)
		n.set(true, fast, direct)
		n.run(10 * time.Second) // 普通 is back
		g.open()
		n.run(6 * time.Second)
		n.wantJoin(fast, fast, control.AccelJoinJoined)
		n.finish()
	})
}

// TestJoinAddressMoves has another address of the host of 加速 after a wake.
// The first handshake does not wait for the lookup.
func TestJoinAddressMoves(t *testing.T) {
	bubble(t, func(t *testing.T) {
		n := newJoin(t, fast, direct)
		n.begin()
		n.run(10 * time.Second)
		n.res.Hosts[hubHost] = []netip.Addr{movedAddr}
		g := n.hang(hubHost)
		n.ev.Emit(port.NetEvent{Kind: port.Wake})
		n.settle()
		n.wantTarget(firstEndpoint, 0)
		n.wantHandshakes(1)
		g.open()
		n.run(time.Second)
		n.wantTarget(movedEndpoint, 1)
		n.wantHandshakes(2)
		n.wantLogged("endpoint_changed wake", 1)
		n.run(time.Second)
		n.wantJoin(fast, fast, control.AccelJoinJoined)

		// It cannot be changed: the old one stays, and is not tried again.
		n.last().setErr = tunnel.ErrEndpoint
		n.res.Hosts[hubHost] = []netip.Addr{hubAddr}
		n.ev.Emit(port.NetEvent{Kind: port.Wake})
		n.run(10 * time.Second)
		n.wantTarget(movedEndpoint, 2)
		n.wantJoin(fast, fast, control.AccelJoinJoined)
		n.finish()
	})
}

// TestJoinKeepsAddress has another address of the host of 加速 from a lookup
// that is made for a probe, or for a stalled handshake, while the one in use
// answers: that stays.
func TestJoinKeepsAddress(t *testing.T) {
	t.Run("probe", func(t *testing.T) {
		bubble(t, func(t *testing.T) {
			n := fellBack(t, direct)
			n.until(16 * time.Second)
			n.res.Hosts[hubHost] = []netip.Addr{movedAddr}
			n.set(true, fast)
			n.until(18 * time.Second)
			n.wantJoin(fast, fast, control.AccelJoinJoined)
			n.run(10 * time.Minute)
			n.wantJoin(fast, fast, control.AccelJoinJoined)
			n.wantTimes(fast, 0, 12, 17)
			if to, _ := n.last().target(); to != firstEndpoint {
				t.Errorf("endpoint %v", to)
			}
			n.finish()
		})
	})
	t.Run("probe, answered later", func(t *testing.T) {
		bubble(t, func(t *testing.T) {
			n := fellBack(t, direct)
			n.until(16 * time.Second)
			n.res.Hosts[hubHost] = []netip.Addr{movedAddr}
			g := n.hang(hubHost)
			n.set(true, fast)
			n.until(18 * time.Second)
			n.wantJoin(fast, fast, control.AccelJoinJoined)
			g.open()
			n.run(time.Minute)
			n.wantJoin(fast, fast, control.AccelJoinJoined)
			n.wantTimes(fast, 0, 12, 17)
			n.finish()
		})
	})
	t.Run("stall", func(t *testing.T) {
		bubble(t, func(t *testing.T) {
			n := newJoin(t, fast)
			n.begin()
			n.set(false, fast)
			n.res.Hosts[hubHost] = []netip.Addr{movedAddr}
			n.until(handshakeAge + time.Second)
			n.wantJoin(fast, fast, control.AccelJoinJoining)
			n.set(true, fast)
			n.run(time.Minute)
			n.wantJoin(fast, fast, control.AccelJoinJoined)
			n.wantTarget(firstEndpoint, 0)
			n.wantTimes(fast, 0, handshakeAge.Seconds())
			n.finish()
		})
	})
}

// TestJoinWatchesDirect has 普通 at a name, whose address moves while no
// handshake completes.
func TestJoinWatchesDirect(t *testing.T) {
	bubble(t, func(t *testing.T) {
		n := newJoin(t)
		n.devices([]bundle.Endpoint{{Name: direct, Host: directHost}, {Name: fast, Host: hubHost}}, fast)
		n.res.Hosts[directHost] = []netip.Addr{netip.MustParseAddr("203.0.113.77")}
		n.newLink = nil
		n.begin()
		n.pass(joinTimeout)
		if to, _ := n.last().target(); to.Addr().String() != "203.0.113.77" {
			t.Errorf("endpoint %v", to)
		}
		n.res.Hosts[directHost] = []netip.Addr{netip.MustParseAddr(otherHost)}
		n.pass(resolveAge + 2*watchInterval)
		n.wantJoin(fast, direct, control.AccelJoinJoining)
		n.wantLogged("endpoint_changed stale_handshake", 1)
		n.finish()
	})
}

// ---- probes ----

// TestJoinProbes counts them while nothing answers, and while 普通 does.
func TestJoinProbes(t *testing.T) {
	bubble(t, func(t *testing.T) {
		n := fellBack(t)
		n.run(95 * time.Second)
		n.wantTimes(fast, joinTimeout, 5, 10, 15, 20, 25, 30, 60, 90)
		n.wantDense(direct, joinTimeout)
		n.wantLogged("route_", 1)
		n.finish()
	})
	bubble(t, func(t *testing.T) {
		n := fellBack(t, direct)
		n.run(95 * time.Second)
		// From the first handshake over 普通, seen 1 s after the fallback.
		n.wantTimes(fast, joinTimeout+time.Second, 5, 10, 15, 20, 25, 30, 60, 90)
		// 普通 is dialled when the fallback begins and after each probe.
		n.wantTimes(direct, joinTimeout, 0, 7, 12, 17, 22, 27, 32, 62, 92)
		n.wantOneInterface()
		n.finish()
	})
}

// TestJoinProbeSucceeds stays on 加速 with the first probe that it answers.
// Until that has its result, the status shows 普通.
func TestJoinProbeSucceeds(t *testing.T) {
	bubble(t, func(t *testing.T) {
		n := fellBack(t, direct)
		n.until(16 * time.Second)
		n.wantJoin(fast, direct, control.AccelJoinJoining)
		n.set(true, fast)
		n.until(17*time.Second + tick) // the probe runs, and has its answer
		if s := n.data(); *s.RouteActive != direct || s.AccelJoin != control.AccelJoinJoining || n.routeOf(n.last()) != fast {
			t.Errorf("active %q, %s, endpoint of %s", *s.RouteActive, s.AccelJoin, n.routeOf(n.last()))
		}
		n.until(18 * time.Second)
		n.wantJoin(fast, fast, control.AccelJoinJoined)
		n.run(10 * time.Minute)
		n.wantJoin(fast, fast, control.AccelJoinJoined)
		n.wantTimes(fast, 0, 12, 17)
		n.wantTimes(direct, 0, 6, 13)
		n.wantLogged("route_joined", 1)
		n.finish()
	})
}

// TestJoinIgnoresOtherHandshakes has handshakes that complete around a probe
// and are no answer to it: one over 普通 that the daemon has not seen before
// the probe begins, and those that the Hub starts.
func TestJoinIgnoresOtherHandshakes(t *testing.T) {
	for name, tc := range map[string]struct {
		at        time.Duration // since the fallback
		responses uint64
	}{
		"普通, just before":  {5 * time.Second, 1},
		"Hub, just before": {5 * time.Second, 0},
		"Hub, during":      {5*time.Second + tick, 0},
		"Hub, at the end":  {6 * time.Second, 0},
	} {
		t.Run(name, func(t *testing.T) {
			bubble(t, func(t *testing.T) {
				n := fellBack(t)
				l := n.last()
				complete := func() {
					l.mu.Lock()
					defer l.mu.Unlock()
					l.handshake = n.clock.Now()
					l.responses += tc.responses
				}
				n.run(tc.at - tick)
				if tc.at == 5*time.Second || tc.at == 6*time.Second {
					// Just before the daemon looks.
					n.clock.Advance(tick - time.Nanosecond)
					n.settle()
					complete()
					n.clock.Advance(time.Nanosecond)
				} else {
					n.run(tick)
					complete()
				}
				for range 6 {
					n.run(tick)
					if s := n.data(); *s.RouteActive != direct || s.AccelJoin != control.AccelJoinJoining {
						t.Errorf("at %v: %q, %s", n.since(), *s.RouteActive, s.AccelJoin)
					}
				}
				n.wantLogged("route_joined", 0)
				n.wantJoin(fast, direct, control.AccelJoinJoining)
				n.finish()
			})
		})
	}
}

// TestJoinNetworkBack has no network for a while during the fallback. 普通
// is dialled within 5 s once it is back, and the probes come every 5 s again.
func TestJoinNetworkBack(t *testing.T) {
	for _, gone := range []time.Duration{5 * time.Minute, 15 * time.Minute} {
		t.Run(gone.String(), func(t *testing.T) {
			bubble(t, func(t *testing.T) {
				n := fellBack(t, direct)
				n.run(time.Minute)
				n.set(false, direct)
				from := n.since()
				n.run(gone)
				n.wantDense(direct, from)
				want := control.AccelJoinJoining
				if gone > joinLimit {
					want = control.AccelJoinFailed
				}
				n.wantJoin(fast, direct, want)

				n.set(true, direct)
				back := n.since()
				n.run(5 * time.Second)
				if got := n.times(direct, back); len(got) == 0 {
					t.Error("普通 not dialled within 5 s")
				}
				n.run(time.Second)
				n.wantJoin(fast, direct, control.AccelJoinJoining)
				back = n.since()
				n.run(20 * time.Second)
				got := n.times(fast, back)
				if len(got) < 4 {
					t.Errorf("加速 dialled at %v", got)
				}
				for i := 1; i < len(got); i++ {
					if got[i]-got[i-1] != 5 {
						t.Errorf("加速 dialled at %v", got)
						break
					}
				}
				n.finish()
			})
		})
	}
}

// TestJoinShortGap has a gap of the network that is shorter than 180 s: the
// quick phase does not begin again.
func TestJoinShortGap(t *testing.T) {
	bubble(t, func(t *testing.T) {
		n := fellBack(t, direct)
		n.run(time.Minute)
		n.set(false, direct)
		n.run(2 * time.Minute)
		n.set(true, direct)
		from := n.since()
		n.run(time.Minute)
		if got := n.times(fast, from); len(got) != 2 {
			t.Errorf("加速 dialled at %v", got)
		}
		n.finish()
	})
}

// TestJoinFails goes twice through 10 minutes of joining and 10 of failed,
// with a probe every 30 s also then.
func TestJoinFails(t *testing.T) {
	bubble(t, func(t *testing.T) {
		n := fellBack(t, direct)
		n.run(time.Second) // the handshake over 普通 is seen
		begin := n.since()
		for round := range 2 {
			n.until(begin + joinLimit - tick)
			n.wantJoin(fast, direct, control.AccelJoinJoining)
			n.run(tick)
			n.wantLogged("route_join_failed", round+1)
			if s := n.data(); s.AccelJoin != control.AccelJoinFailed {
				t.Errorf("%s", s.AccelJoin)
			}
			n.run(failedTime - tick)
			n.wantJoin(fast, direct, control.AccelJoinFailed)
			n.wantTimes(fast, begin+joinLimit, seconds(0, 30, 600)...)
			n.run(tick)
			n.wantJoin(fast, direct, control.AccelJoinJoining)
			begin = n.since()
			n.run(12 * time.Second)
			n.wantTimes(fast, begin, 5, 10)
		}
		n.finish()
	})
	// And 加速 may answer while it is failed.
	bubble(t, func(t *testing.T) {
		n := fellBack(t, direct)
		n.run(joinLimit + 10*time.Second)
		n.wantJoin(fast, direct, control.AccelJoinFailed)
		n.set(true, fast)
		n.run(slowProbe)
		n.wantJoin(fast, fast, control.AccelJoinJoined)
		n.finish()
	})
}

// seconds are the numbers from from in steps, below to.
func seconds(from, step, to float64) []float64 {
	var out []float64
	for ; from < to; from += step {
		out = append(out, from)
	}
	return out
}

// TestJoinOnNetEvent has a wake, or a change of the network, during the
// fallback, joining or failed: a handshake over 普通 at once, and the quick
// phase from its beginning.
func TestJoinOnNetEvent(t *testing.T) {
	for _, kind := range []port.NetEventKind{port.NetworkChanged, port.Wake} {
		for _, after := range []time.Duration{95 * time.Second, joinLimit + 45*time.Second} {
			t.Run(string(kind)+" "+after.String(), func(t *testing.T) {
				bubble(t, func(t *testing.T) {
					n := fellBack(t, direct)
					n.run(after)
					at := n.since()
					n.ev.Emit(port.NetEvent{Kind: port.Sleep})
					n.ev.Emit(port.NetEvent{Kind: port.RoutesChanged})
					n.wantTimes(direct, at)
					n.ev.Emit(port.NetEvent{Kind: kind})
					n.wantTimes(direct, at, 0)
					n.wantJoin(fast, direct, control.AccelJoinJoining)
					n.run(12 * time.Second)
					n.wantTimes(fast, at, 5, 10)
					n.wantTimes(direct, at, 0, 6, 11) // and after the probes
					n.wantOneInterface()
					n.finish()
				})
			})
		}
	}
}

// TestJoinNetworkChanged has a wake, or a change of the network, while 加速 is
// joined and its handshake recent: 加速 is dialled at once, and stays if it
// answers. If not, 普通 follows after 6 s.
func TestJoinNetworkChanged(t *testing.T) {
	for _, kind := range []port.NetEventKind{port.NetworkChanged, port.Wake} {
		t.Run(string(kind), func(t *testing.T) {
			bubble(t, func(t *testing.T) {
				n := newJoin(t, fast, direct)
				n.begin()
				n.run(20 * time.Second)
				at := n.since()
				n.ev.Emit(port.NetEvent{Kind: kind})
				n.wantTimes(fast, at, 0)
				n.run(2 * time.Second)
				n.wantJoin(fast, fast, control.AccelJoinJoined)
				n.run(time.Minute)
				n.wantTimes(fast, at, 0)
				n.wantTimes(direct, 0)

				// The new network is not registered.
				n.set(false, fast)
				at = n.since()
				n.ev.Emit(port.NetEvent{Kind: kind})
				n.wantTimes(fast, at, 0)
				n.wantJoin(fast, fast, control.AccelJoinJoining)
				n.run(joinTimeout - tick)
				n.wantJoin(fast, fast, control.AccelJoinJoining)
				n.run(tick)
				n.wantJoin(fast, direct, control.AccelJoinJoining)
				n.wantTimes(direct, at, joinTimeout.Seconds())
				n.do("up", "OK")
				n.wantOneInterface()
				n.finish()
			})
		})
	}
}

// TestJoinNetworkChangedWhileDialling has the change in the 6 s for 加速,
// whose time runs anew.
func TestJoinNetworkChangedWhileDialling(t *testing.T) {
	bubble(t, func(t *testing.T) {
		n := newJoin(t, direct)
		n.begin()
		n.until(4 * time.Second)
		n.ev.Emit(port.NetEvent{Kind: port.NetworkChanged})
		n.wantTimes(fast, 0, 4)
		n.until(4*time.Second + joinTimeout - tick)
		n.wantJoin(fast, fast, control.AccelJoinJoining)
		n.run(tick)
		n.wantJoin(fast, direct, control.AccelJoinJoining)
		n.finish()
	})
}

// TestJoinNetworkChangedDuringProbe has the change while a probe holds the
// slot: 普通 is dialled right after it.
func TestJoinNetworkChangedDuringProbe(t *testing.T) {
	bubble(t, func(t *testing.T) {
		n := fellBack(t, direct)
		n.until(12*time.Second + tick)
		if got := n.routeOf(n.last()); got != fast {
			t.Fatalf("no probe runs, on %s", got)
		}
		at := n.since()
		n.ev.Emit(port.NetEvent{Kind: port.NetworkChanged})
		n.run(2 * time.Second)
		if got := n.times(direct, at); len(got) == 0 || got[len(got)-1] > 1.5 {
			t.Errorf("普通 dialled at %v", got)
		}
		n.wantJoin(fast, direct, control.AccelJoinJoining)
		n.run(4 * time.Second)
		n.wantTimes(fast, at, 5) // of the new quick phase
		n.finish()
	})
}

// TestJoinNetworkChangedDuringSwitch has the change after a route command
// has dialled, and before it ends.
func TestJoinNetworkChangedDuringSwitch(t *testing.T) {
	for _, to := range []string{fast, direct} {
		t.Run(to, func(t *testing.T) {
			bubble(t, func(t *testing.T) {
				n := newJoin(t, fast, direct)
				if to == fast {
					n.devices([]bundle.Endpoint{{Name: direct, Host: otherHost}, {Name: fast, Host: hubHost}}, direct)
				}
				n.begin()
				n.until(10 * time.Second)
				g := &gate{}
				g.close()
				l := n.last()
				dialled := l.onHandshake
				l.onHandshake = func() { dialled(); _ = g.pass(n.ctx) }
				c := n.route(to)
				n.wantTimes(to, 0, 10)
				n.run(time.Second)
				n.ev.Emit(port.NetEvent{Kind: port.NetworkChanged})
				n.settle()
				c.want("")
				g.open()
				c.want("ROUTE_CHANGED")
				n.wantWrites(1)
				n.run(time.Second)
				if got := n.times(to, 11*time.Second); len(got) != 1 {
					t.Errorf("dialled again at %v", got)
				}
				n.finish()
			})
		})
	}
}

// ---- commands and lost devices ----

// TestJoinYields has a command or a lost device while a probe runs, and
// while an operation waits for the slot.
func TestJoinYields(t *testing.T) {
	during := map[string]func(*joinRig) func(){
		"probe": func(n *joinRig) func() {
			n.until(12*time.Second + tick)
			if got := n.routeOf(n.last()); got != fast {
				n.t.Errorf("no probe runs, on %s", got)
			}
			return func() {}
		},
		"queued": func(n *joinRig) func() {
			// A command that looks its host up holds the slot.
			n.until(10 * time.Second)
			g := n.hang(hubHost)
			first := n.route("慢")
			n.until(13 * time.Second)
			return func() {
				g.open()
				first.code() // refused after down
			}
		},
	}
	for when, begin := range during {
		// In the end, stored is the route in state.json, after so many
		// writes, all of them by commands. What was queued behind 慢 ran
		// after it.
		run := func(name, stored string, writes int, f func(t *testing.T, n *joinRig, release func())) {
			t.Run(when+", "+name, func(t *testing.T) {
				bubble(t, func(t *testing.T) {
					n := newJoin(t, direct)
					list := []bundle.Endpoint{{Name: direct, Host: otherHost}, {Name: fast, Host: hubHost}}
					if when == "queued" {
						list = append(list, bundle.Endpoint{Name: "慢", Host: hubHost})
					}
					n.devices(list, fast)
					n.begin()
					n.until(joinTimeout)
					f(t, n, begin(n))
					n.settle()
					n.wantWrites(writes)
					if got := n.storedRoute(); got != stored {
						t.Errorf("stored %q, want %q", got, stored)
					}
					n.finish()
				})
			})
		}
		slow := 0 // the write of 慢
		if when == "queued" {
			slow = 1
		}
		run("route 普通", direct, slow+1, func(t *testing.T, n *joinRig, release func()) {
			c := n.route(direct)
			release()
			c.want("ROUTE_CHANGED")
			n.wantJoin(direct, direct, control.AccelJoinNone)
			at := n.since()
			n.run(2 * time.Minute)
			n.wantJoin(direct, direct, control.AccelJoinNone)
			n.wantTimes(fast, at+tick)
		})
		run("route 加速", fast, 2*slow, func(t *testing.T, n *joinRig, release func()) {
			c := n.route(fast)
			release()
			c.want("ROUTE_CHANGED")
			n.wantJoin(fast, fast, control.AccelJoinJoining)
			n.run(joinTimeout - tick)
			n.wantJoin(fast, fast, control.AccelJoinJoining)
			n.run(tick)
			n.wantJoin(fast, direct, control.AccelJoinJoining)
		})
		run("down and up", fast, 0, func(t *testing.T, n *joinRig, release func()) {
			d := n.send("down")
			release()
			d.want("OK")
			n.wantJoin("", "", control.AccelJoinNone)
			n.send("up")
			if len(n.links) != 2 {
				t.Fatalf("%d tunnels", len(n.links))
			}
			n.wantJoin(fast, fast, control.AccelJoinJoining)
			n.wantTarget(firstEndpoint, 0)
			n.run(joinTimeout)
			n.wantJoin(fast, direct, control.AccelJoinJoining)
			n.wantTarget(otherEndpoint, 1)
		})
		// 慢 is accepted all the same, and the new tunnel takes it: it has no
		// fallback.
		lost := fast
		if when == "queued" {
			lost = "慢"
		}
		run("lost", lost, slow, func(t *testing.T, n *joinRig, release func()) {
			n.lose()
			release()
			n.run(retryDelay)
			if len(n.links) != 2 {
				t.Fatalf("%d tunnels", len(n.links))
			}
			if lost != fast {
				n.wantJoin(lost, lost, control.AccelJoinNone)
				n.run(joinTimeout)
				n.wantJoin(lost, lost, control.AccelJoinNone)
				n.wantTarget(firstEndpoint, 0)
				return
			}
			n.wantJoin(fast, fast, control.AccelJoinJoining)
			n.wantTarget(firstEndpoint, 0)
			n.run(joinTimeout)
			n.wantJoin(fast, direct, control.AccelJoinJoining)
			n.wantTarget(otherEndpoint, 1)
		})
	}
}

// TestJoinLeavesWithoutLookup has 普通 at a name, whose lookups hang once its
// address is known: route 普通 does not wait for one, neither while 加速 has
// its time nor during the fallback.
func TestJoinLeavesWithoutLookup(t *testing.T) {
	for _, at := range []time.Duration{2 * time.Second, joinTimeout + 2*time.Second} {
		t.Run(at.String(), func(t *testing.T) {
			bubble(t, func(t *testing.T) {
				n := newJoin(t, direct)
				n.devices([]bundle.Endpoint{{Name: direct, Host: directHost}, {Name: fast, Host: hubHost}}, fast)
				n.res.Hosts[directHost] = []netip.Addr{netip.MustParseAddr(otherHost)}
				n.begin()
				n.hang(directHost)
				n.until(at)
				n.route(direct).want("ROUTE_CHANGED")
				n.wantWrites(1)
				if got := n.storedRoute(); got != direct {
					t.Errorf("stored %q", got)
				}
				n.wantJoin(direct, direct, control.AccelJoinNone)
				n.finish()
			})
		})
	}
}

// TestJoinAfterRefusal has commands that are refused during a probe: the
// endpoint is that of 普通 at once, a handshake follows with the next beat,
// and the probes go on.
func TestJoinAfterRefusal(t *testing.T) {
	bubble(t, func(t *testing.T) {
		n := fellBack(t, direct)
		n.until(12*time.Second + tick)
		n.route("主线路").want("COMMAND_REJECTED")
		n.wantJoin(fast, direct, control.AccelJoinJoining)
		n.wantTimes(direct, 7*time.Second) // none yet
		n.run(time.Second)
		if got := n.times(direct, 7*time.Second); len(got) != 1 {
			t.Errorf("普通 dialled at %v", got)
		}
		n.wantJoin(fast, direct, control.AccelJoinJoining)
		n.set(true, fast)
		n.until(18 * time.Second)
		n.wantJoin(fast, fast, control.AccelJoinJoined)
		n.finish()
	})
}

// ---- endpoints that cannot be changed ----

// TestJoinEndpointFails has a device that refuses an endpoint once: the
// change to 普通 at the start, one to 加速 for a probe, and the one back.
func TestJoinEndpointFails(t *testing.T) {
	bubble(t, func(t *testing.T) {
		n := newJoin(t, direct)
		n.begin()
		l := n.last()
		n.until(joinTimeout - tick)
		l.setErr = tunnel.ErrEndpoint
		n.run(tick)
		n.wantJoin(fast, fast, control.AccelJoinJoining)
		n.wantLogged("route_endpoint_failed apply", 1)
		l.setErr = nil
		n.run(quickProbe - tick)
		n.wantJoin(fast, fast, control.AccelJoinJoining) // not before
		n.run(tick)
		n.wantJoin(fast, direct, control.AccelJoinJoining)
		n.wantLogged("route_fallback", 1)
		n.finish()
	})
	bubble(t, func(t *testing.T) {
		n := fellBack(t, direct)
		l := n.last()
		n.until(12*time.Second - tick)
		l.setErr = tunnel.ErrEndpoint
		n.run(tick)
		l.setErr = nil
		n.wantJoin(fast, direct, control.AccelJoinJoining)
		n.set(true, fast)
		n.until(17*time.Second - tick)
		n.wantJoin(fast, direct, control.AccelJoinJoining)
		n.until(18 * time.Second)
		n.wantJoin(fast, fast, control.AccelJoinJoined)
		n.finish()
	})
	for _, answers := range []bool{false, true} {
		bubble(t, func(t *testing.T) {
			n := fellBack(t, direct)
			l := n.last()
			n.until(12*time.Second + tick)
			l.setErr = tunnel.ErrEndpoint
			n.run(tick)
			l.setErr = nil
			n.wantJoin(fast, fast, control.AccelJoinJoining)
			if answers {
				// WireGuard sends the initiation again, and 加速 answers.
				n.delay = 2 * time.Second
				n.set(true, fast)
				n.run(3 * time.Second)
				n.wantJoin(fast, fast, control.AccelJoinJoined)
			} else {
				n.until(17 * time.Second)
				n.wantJoin(fast, direct, control.AccelJoinJoining)
			}
			n.finish()
		})
	}
}

// ---- concurrency ----

// TestJoinWithCommands sends commands at any time, from three clients at
// once, and then sees the last one obeyed.
func TestJoinWithCommands(t *testing.T) {
	for seed := range uint64(8) {
		bubble(t, func(t *testing.T) {
			r := rand.New(rand.NewPCG(seed, 7))
			n := newJoin(t, direct)
			n.begin()
			type sent struct {
				*call
				route string // "" for down and up
			}
			var calls []sent // without an answer yet
			stored, writes := fast, 0
			// answered takes the calls out that have an answer. Routes are
			// answered in the order in which they were sent.
			answered := func() {
				calls = slices.DeleteFunc(calls, func(c sent) bool {
					code := c.code()
					if code == "ROUTE_CHANGED" && c.route != stored {
						stored = c.route
						writes++
					}
					return code != ""
				})
			}
			check := func() {
				t.Helper()
				if slices.ContainsFunc(calls, func(c sent) bool { return c.route != "" }) {
					return
				}
				if got := n.storedRoute(); got != stored {
					t.Errorf("seed %d: stored %q, want %q", seed, got, stored)
				}
				n.wantWrites(writes)
				writes = 0
			}
			for range 40 {
				n.run(time.Duration(r.IntN(30)) * tick)
				n.set(r.IntN(4) == 0, fast)
				n.set(r.IntN(4) != 0, direct)
				for range 1 + r.IntN(3) {
					switch r.IntN(6) {
					case 0:
						calls = append(calls, sent{n.send("down"), ""})
						calls = append(calls, sent{n.send("up"), ""})
					case 1:
						calls = append(calls, sent{n.route("主线路"), "主线路"})
					case 2, 3:
						calls = append(calls, sent{n.route(fast), fast})
					case 4:
						calls = append(calls, sent{n.route(direct), direct})
					case 5:
						kinds := []port.NetEventKind{port.Wake, port.NetworkChanged, port.RoutesChanged}
						n.ev.Emit(port.NetEvent{Kind: kinds[r.IntN(len(kinds))]})
					}
				}
				n.run(tick)
				answered()
				if len(calls) > 3 { // each up waits for a handshake
					n.do("down", "OK")
					n.run(joinTimeout)
					answered()
					calls = append(calls, sent{n.send("up"), ""})
				}
				check()
				s := n.data()
				if s.Route != nil && *s.Route == direct && (*s.RouteActive != direct || s.AccelJoin != control.AccelJoinNone) {
					t.Errorf("seed %d: 普通 is selected: %q, %s", seed, *s.RouteActive, s.AccelJoin)
				}
			}
			n.set(false, fast)
			n.set(true, direct)
			n.do("down", "OK")
			n.send("up")
			calls = append(calls, sent{n.route(fast), fast})
			answered()
			check()
			if stored != fast {
				t.Errorf("seed %d: route 加速 has no effect", seed)
			}
			n.run(joinTimeout + 12*time.Second) // and two probes
			n.wantJoin(fast, direct, control.AccelJoinJoining)
			n.set(true, fast)
			n.run(8 * time.Second)
			n.wantJoin(fast, fast, control.AccelJoinJoined)
			n.wantWrites(0)
			n.route(direct).want("ROUTE_CHANGED")
			n.run(time.Minute)
			n.wantJoin(direct, direct, control.AccelJoinNone)
			n.wantWrites(1)
			n.finish()
		})
	}
}

// TestJoinProbeAfter has the times of the probes, also after missed ones.
func TestJoinProbeAfter(t *testing.T) {
	began := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for now, want := range map[float64]float64{0: 5, 4.9: 5, 5: 10, 17: 20, 25: 30, 29.9: 30, 30: 60, 59: 60, 60: 90, 605: 630} {
		at := began.Add(time.Duration(now * float64(time.Second)))
		if got := probeAfter(began, at).Sub(began).Seconds(); got != want {
			t.Errorf("after %v s: %v, want %v", now, got, want)
		}
	}
}
