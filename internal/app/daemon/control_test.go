package daemon

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/blue126/remotecc-client/internal/core/bundle"
	"github.com/blue126/remotecc-client/internal/core/control"
	"github.com/blue126/remotecc-client/internal/core/state"
	"github.com/blue126/remotecc-client/internal/core/tunnel"
	"github.com/blue126/remotecc-client/test/e2e/fakehub"
)

// ---- up ----

func TestUpConnects(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := disconnected(t)
		before := e.counts()
		c := e.send("up")
		c.want("")
		e.last().set(e.clock.Now(), nil)
		e.pass(pollInterval)
		c.want("OK")
		e.wantCounts(before, counts{opens: 1, lookups: 1, reads: 3})
		e.do("down", "OK")

		// The handshake is there with the tunnel.
		e.handshake = e.clock.Now()
		e.do("up", "OK")
		e.finish()
	})
}

// TestUpWithHandshake is connected already.
func TestUpWithHandshake(t *testing.T) {
	for name, tc := range map[string]struct {
		age  time.Duration
		want string
	}{
		"new":               {0, "OK"},
		"180 s":             {180 * time.Second, "OK"},
		"in the future":     {-time.Hour, "OK"},
		"more than 180 s":   {180*time.Second + time.Nanosecond, ""},
		"181 s":             {181 * time.Second, ""},
		"almost 180 s more": {181*time.Second - 1, ""},
	} {
		t.Run(name, func(t *testing.T) {
			bubble(t, func(t *testing.T) {
				e := connected(t)
				e.last().set(e.clock.Now().Add(-tc.age), nil)
				before := e.counts()
				c := e.send("up")
				c.want(tc.want)
				if tc.want == "" {
					e.pass(3 * time.Second)
					c.want("")
					e.last().set(e.clock.Now(), nil)
					e.pass(pollInterval)
					c.want("OK")
				}
				e.wantCounts(before, counts{})
				e.finish()
			})
		})
	}
}

// TestUpAgain asks again once the handshake is too old.
func TestUpAgain(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := connected(t)
		e.last().set(e.clock.Now(), nil)
		e.do("up", "OK")
		e.pass(180 * time.Second)
		e.do("up", "OK")
		e.pass(time.Nanosecond)
		c := e.send("up")
		c.want("")
		e.last().set(e.clock.Now(), nil)
		e.pass(pollInterval)
		c.want("OK")
		if len(e.tuns) != 1 {
			t.Errorf("%d interfaces", len(e.tuns))
		}
		e.finish()
	})
}

func TestUpWithoutHandshake(t *testing.T) {
	for name, err := range map[string]error{"none": nil, "not readable": tunnel.ErrStats} {
		t.Run(name, func(t *testing.T) {
			bubble(t, func(t *testing.T) {
				e := disconnected(t)
				before := e.counts()
				c := e.send("up")
				e.last().set(e.clock.Now(), err)
				if err == nil {
					e.last().set(time.Time{}, nil)
				}
				e.pass(upBudget - time.Nanosecond)
				c.want("")
				if n := e.last().readCount(); n != 120 { // with the tunnel and every second
					t.Errorf("%d reads", n)
				}
				e.pass(time.Nanosecond)
				c.want("NO_RECENT_HANDSHAKE")
				e.wantTunnel("up")
				// The log waits for the first handshake.
				n := e.last().readCount()
				e.pass(10 * time.Second)
				if got := e.last().readCount() - n; got != 10 {
					t.Errorf("%d reads after the command", got)
				}
				e.last().set(e.clock.Now(), nil)
				e.pass(pollInterval)
				n = e.last().readCount()
				e.pass(10 * time.Second)
				if e.last().readCount() != n {
					t.Error("still polls")
				}
				e.wantCounts(before, counts{opens: 1, lookups: 1, reads: 3})
				e.finish()
			})
		})
	}
}

// TestUpStatsRecover reads nothing for a while.
func TestUpStatsRecover(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := connected(t)
		e.last().set(e.clock.Now(), tunnel.ErrStats)
		c := e.send("up")
		e.pass(30 * time.Second)
		c.want("")
		e.last().set(e.clock.Now(), nil)
		e.pass(pollInterval)
		c.want("OK")
		e.finish()
	})
}

// TestUpLastRead has a handshake after the last poll, at the very deadline.
func TestUpLastRead(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := connected(t)
		first := e.send("up")
		e.pass(pollInterval / 2)
		second := e.send("up") // polled with the first one
		e.pass(upBudget - pollInterval/2)
		first.want("NO_RECENT_HANDSHAKE")
		n := e.last().readCount()
		e.pass(pollInterval/2 - time.Nanosecond)
		second.want("")
		e.last().set(e.clock.Now().Add(time.Nanosecond), nil)
		e.pass(time.Nanosecond)
		second.want("OK")
		if got := e.last().readCount(); got != n+1 {
			t.Errorf("%d reads", got-n)
		}
		e.finish()
	})
}

// TestUpLastReadLate loses the instance, or the generation, while the last
// read is running.
func TestUpLastReadLate(t *testing.T) {
	each(t, map[string]struct {
		event func(*env)
		want  string
	}{
		"nothing": {func(*env) {}, "NO_RECENT_HANDSHAKE"},
		"lost":    {func(e *env) { e.lose() }, "TUNNEL_DOWN"},
		"down":    {func(e *env) { e.do("down", "OK") }, "TUNNEL_DOWN"},
		"another up reads first": {func(e *env) {
			e.last().set(e.clock.Now(), nil)
			e.do("up", "OK")
		}, "OK"},
	}, func(t *testing.T, tc struct {
		event func(*env)
		want  string
	}) {
		var g gate
		e := connected(t, func(e *env) {
			e.newLink = func(l *testLink) { l.onStat = func() { _ = g.pass(e.ctx) } }
		})
		c := e.send("up")
		e.pass(upBudget - time.Second)
		g.close()
		e.pass(time.Second)
		if g.waiting() == 0 {
			t.Fatal("no last read")
		}
		c.want("")
		if tc.want == "OK" { // only the reads that are running are held
			old := &gate{}
			e.last().onStat = func() { _ = old.pass(e.ctx) }
		}
		tc.event(e)
		if tc.want != "NO_RECENT_HANDSHAKE" {
			c.want(tc.want)
		}
		g.open()
		c.want(tc.want)
		e.finish()
	})
}

// TestUpWhileStuck cannot even connect within the time.
func TestUpWhileStuck(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := disconnected(t)
		var g gate
		g.close()
		e.onOpen = func() { _ = g.pass(e.ctx) }
		c := e.send("up")
		e.pass(upBudget - time.Second)
		c.want("")
		e.pass(time.Second)
		c.want("TUNNEL_DOWN")
		g.open()
		e.settle()
		e.wantTunnel("up") // that is still the target
		e.finish()
	})
}

// TestUpFailsAtTheDeadline has an attempt that fails, with another code, when
// the time is up.
func TestUpFailsAtTheDeadline(t *testing.T) {
	for name, tc := range map[string]struct {
		at   time.Duration
		want string
	}{"before": {upBudget - time.Second, "INTERNAL_ERROR"}, "at": {upBudget, "TUNNEL_DOWN"}} {
		t.Run(name, func(t *testing.T) {
			bubble(t, func(t *testing.T) {
				e := disconnected(t)
				var g gate
				g.close()
				e.afterUp = func() error { _ = g.pass(e.ctx); return tunnel.ErrConfig }
				c := e.send("up")
				e.pass(tc.at - time.Second)
				c.want("")
				e.clock.Advance(time.Second) // both are due now
				g.open()
				c.want(tc.want)
				e.finish()
			})
		})
	}
}

// TestUpBudget counts the resolution.
func TestUpBudget(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := disconnected(t)
		var g gate
		g.close()
		e.res.OnLookup = func(ctx context.Context, _ string) error { return g.pass(ctx) }
		c := e.send("up")
		e.pass(9 * time.Second)
		g.open()
		e.settle()
		e.wantTunnel("up")
		e.pass(upBudget - 9*time.Second - time.Nanosecond)
		c.want("")
		e.pass(time.Nanosecond)
		c.want("NO_RECENT_HANDSHAKE")
		e.finish()
	})
}

// TestUpBudgetFitsTheClient ties the wait of up to the client: up answers
// at its deadline, after at most one more read of the handshake, well
// before control.SendCommand stops waiting for the answer, so that a slow
// up that succeeds is not taken for a daemon that did not answer.
func TestUpBudgetFitsTheClient(t *testing.T) {
	if upBudget+pollInterval >= control.CommandTimeout {
		t.Errorf("upBudget %v + pollInterval %v, control.CommandTimeout %v", upBudget, pollInterval, control.CommandTimeout)
	}
}

func TestTwoUps(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := disconnected(t)
		before := e.counts()
		first := e.send("up")
		e.pass(30 * time.Second)
		second := e.send("up")
		e.pass(upBudget - 30*time.Second)
		first.want("NO_RECENT_HANDSHAKE")
		second.want("")
		e.pass(30 * time.Second)
		second.want("NO_RECENT_HANDSHAKE")
		e.wantCounts(before, counts{opens: 1, lookups: 1, reads: 3})
		e.finish()
	})
}

// TestUpJoins shares the attempt that is under way.
func TestUpJoins(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := newEnv(t)
		var g gate
		g.close()
		e.res.OnLookup = func(ctx context.Context, _ string) error { return g.pass(ctx) }
		e.begin()
		first, second := e.send("up"), e.send("up")
		e.handshake = e.clock.Now()
		g.open()
		first.want("OK")
		second.want("OK")
		e.wantCounts(counts{}, counts{opens: 1, lookups: 1, reads: 4})
		e.finish()
	})
}

// ---- while up waits ----

func TestDeviceLostWhileUpWaits(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := connected(t)
		c := e.send("up")
		e.lose()
		e.wantStatus("connecting", "demo", "", "")
		if e.nc.Resets != 1 || e.open != 0 {
			t.Errorf("%d resets, %d interfaces", e.nc.Resets, e.open)
		}
		e.pass(retryDelay - time.Nanosecond)
		e.wantTunnel("connecting")
		e.pass(time.Nanosecond)
		e.wantTunnel("up")
		c.want("")
		e.last().set(e.clock.Now(), nil)
		e.pass(pollInterval)
		c.want("OK")
		e.finish()
	})
}

func TestDeviceLostNoHandshakeAfterwards(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := connected(t)
		c := e.send("up")
		e.pass(60 * time.Second)
		e.lose()
		e.pass(60*time.Second - time.Nanosecond)
		c.want("")
		e.pass(time.Nanosecond)
		c.want("NO_RECENT_HANDSHAKE")
		e.finish()
	})
}

// TestReconnectFails has one up that waits for a handshake, and one that
// joins the attempt to reconnect.
func TestReconnectFails(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := connected(t)
		var g gate
		var fails error
		e.res.OnLookup = func(ctx context.Context, _ string) error { return errors.Join(g.pass(ctx), fails) }
		first := e.send("up")
		e.lose()
		g.close()
		e.pass(retryDelay)
		second := e.send("up")
		second.want("")
		fails = errInjected
		g.open()
		second.want("TUNNEL_DOWN")
		first.want("")

		// One that starts the attempt itself, in the middle of a pause.
		e.pass(time.Second)
		before := e.counts()
		e.do("up", "TUNNEL_DOWN")
		e.wantCounts(before, counts{lookups: 1, reads: 3})
		first.want("")

		// The pause starts again with that.
		fails = nil
		e.pass(retryDelay - time.Nanosecond)
		e.wantTunnel("connecting")
		e.handshake = e.clock.Now()
		e.pass(time.Nanosecond)
		first.want("OK")
		e.finish()
	})
}

func TestUpWhileTheLostDeviceIsClosed(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := connected(t)
		var g gate
		e.nc.OnReset = func(string) error { return g.pass(e.ctx) }
		g.close()
		e.lose()
		e.wantTunnel("connecting")
		e.handshake = e.clock.Now()
		c := e.send("up")
		c.want("")
		if len(e.tuns) != 1 {
			t.Error("did not wait for the cleanup")
		}
		g.open()
		c.want("OK") // at once, and not 5 s later
		e.finish()
	})
}

func TestDownWhileUpWaits(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := connected(t)
		old := e.send("up")
		e.do("down", "OK")
		old.want("TUNNEL_DOWN")
		e.handshake = e.clock.Now()
		e.do("up", "OK")
		old.want("TUNNEL_DOWN")
		e.finish()
	})
}

// TestDownThenUp registers the new target during the cleanup.
func TestDownThenUp(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := connected(t)
		var g gate
		e.nc.OnReset = func(string) error { return g.pass(e.ctx) }
		g.close()
		old := e.send("up")
		down := e.send("down")
		old.want("TUNNEL_DOWN")
		e.wantStatus("down", "demo", "", "")
		e.handshake = e.clock.Now()
		next := e.send("up")
		e.wantStatus("connecting", "demo", "", "")
		next.want("")
		down.want("")
		if len(e.tuns) != 1 {
			t.Error("did not wait for the cleanup")
		}
		g.open()
		down.want("OK")
		next.want("OK")
		e.finish()
	})
}

// TestDownUpDown accepts an up between two downs that share a cleanup.
func TestDownUpDown(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := connected(t)
		var g gate
		e.nc.OnReset = func(string) error { return g.pass(e.ctx) }
		g.close()
		first := e.send("down")
		up := e.send("up")
		second := e.send("down")
		up.want("TUNNEL_DOWN")
		g.open()
		first.want("OK")
		second.want("OK")
		e.pass(time.Minute)
		e.wantStatus("down", "demo", "", "")
		e.wantCounts(counts{}, counts{opens: 1, lookups: 1, reads: 4, resets: 1})
		e.finish()
	})
}

// ---- codes ----

// failure is a way for an attempt to fail.
type failure struct {
	setUp func(*env)
	undo  func(*env)
	code  string
	opens int // interfaces that were opened
}

func failures() map[string]failure {
	file := func(code string, f func(*env)) failure {
		return failure{f, func(e *env) { e.install(nil) }, code, 0}
	}
	hosts := func(host string) func(*env) {
		return func(e *env) {
			e.install(func(b *bundle.Bundle, _ *state.State) { b.Root.Endpoints[0].Host = host })
		}
	}
	addrs := func(list ...string) failure {
		return failure{func(e *env) {
			var all []netip.Addr
			for _, a := range list {
				all = append(all, netip.MustParseAddr(a))
			}
			e.res.Hosts[hubHost] = all
		}, func(e *env) { e.res.Hosts[hubHost] = []netip.Addr{hubAddr} }, "TUNNEL_DOWN", 0}
	}
	result := func(code string, err error) failure {
		return failure{func(e *env) { e.afterUp = func() error { return err } }, func(e *env) { e.afterUp = nil }, code, 1}
	}
	device := func(f func(*fakehub.TUN)) failure {
		return failure{func(e *env) { e.editTUN = f }, func(e *env) { e.editTUN = nil }, "TUNNEL_DOWN", 1}
	}
	bind := func(method string) failure {
		return failure{func(e *env) { e.bindFails = method }, func(e *env) { e.bindFails = "" }, "TUNNEL_DOWN", 1}
	}
	open := func(err error) failure {
		return failure{func(e *env) { e.openErr = err }, func(e *env) { e.openErr = nil }, "TUNNEL_DOWN", 0}
	}
	all := map[string]failure{
		"key is of another device": file("INTERNAL_ERROR", func(e *env) { e.put(e.files.WGKey, string(fakehub.NewKey(e.t).File())) }),
		"Hub key is the own key": file("INTERNAL_ERROR", func(e *env) {
			b64 := base64.StdEncoding.EncodeToString
			data := strings.Replace(e.written(e.files.Device), b64(e.hub.Public[:]), b64(e.key.Public[:]), 1)
			e.put(e.files.Device, data)
		}),
		"refused configuration": result("INTERNAL_ERROR", fmt.Errorf("%w: x", tunnel.ErrConfig)),
		"host is the gateway":   file("INTERNAL_ERROR", hosts(fakehub.Gateway.String())),
		"host is the device":    file("INTERNAL_ERROR", hosts(fakehub.DeviceAddress.String())),

		"resolution fails": {func(e *env) { e.res.Err = errInjected }, func(e *env) { e.res.Err = nil }, "TUNNEL_DOWN", 0},
		// The step counts, and not what the error says.
		"resolution fails, misleading": {func(e *env) { e.res.Err = tunnel.ErrConfig }, func(e *env) { e.res.Err = nil }, "TUNNEL_DOWN", 0},
		"no address":                   addrs(),
		"IPv6 only":                    addrs("2001:db8::1"),
		"inner addresses only":         addrs(fakehub.Gateway.String(), "::ffff:"+fakehub.DeviceAddress.String()),
		"no interface":                 open(errInjected),
		"no interface, misleading":     open(fmt.Errorf("%w: %w", tunnel.ErrConfig, state.ErrCorrupt)),
		"interface name":               device(func(d *fakehub.TUN) { d.NameErr = errInjected }),
		"configure":                    {func(e *env) { e.nc.ConfigureErr = errInjected }, func(e *env) { e.nc.ConfigureErr = nil }, "TUNNEL_DOWN", 1},
		"MTU":                          device(func(d *fakehub.TUN) { d.InterfaceMTU++ }),
		"setup":                        bind("ParseEndpoint"),
		"start":                        bind("Open"),
		"device lost":                  result("TUNNEL_DOWN", tunnel.ErrDeviceLost),
		"leftovers": {func(e *env) {
			// Like a failed Configure before whose Reset failed as well.
			e.nc.ConfigureErr, e.nc.ResetErr = errInjected, errInjected
			e.do("up", "TUNNEL_DOWN")
			e.nc.ConfigureErr = nil
			e.do("down", "INTERNAL_ERROR")
		}, func(e *env) { e.nc.ResetErr = nil }, "TUNNEL_DOWN", 0},
	}
	for name, get := range map[string]func(*env) (path string, remove, corrupt func()){
		"device": func(e *env) (string, func(), func()) {
			return e.files.Device.Path, func() { e.remove(e.files.Device) }, func() { e.put(e.files.Device, "{}") }
		},
		"state": func(e *env) (string, func(), func()) {
			return e.files.State.Path, func() { e.remove(e.files.State) }, func() { e.put(e.files.State, "{}") }
		},
		"key": func(e *env) (string, func(), func()) {
			return e.files.WGKey.Path, func() { e.remove(e.files.WGKey) }, func() { e.put(e.files.WGKey, "x\n") }
		},
	} {
		all[name+" missing"] = file("INTERNAL_ERROR", func(e *env) { _, remove, _ := get(e); remove() })
		all[name+" corrupt"] = file("INTERNAL_ERROR", func(e *env) { _, _, corrupt := get(e); corrupt() })
		all[name+" not readable"] = failure{
			func(e *env) { p, _, _ := get(e); e.fs.FailRead(p, fs.ErrPermission) },
			func(e *env) { p, _, _ := get(e); e.fs.FailRead(p, nil) }, "INTERNAL_ERROR", 0,
		}
	}
	return all
}

// TestFailureCodes lets an up join an attempt that fails. The only retry, 5 s
// later, succeeds.
func TestFailureCodes(t *testing.T) {
	each(t, failures(), func(t *testing.T, f failure) {
		e := disconnected(t)
		f.setUp(e)
		before := e.counts()
		e.do("up", f.code)
		if n := e.counts().opens - before.opens; n != f.opens || e.open != 0 {
			t.Errorf("%d interfaces opened, %d left", n, e.open)
		}
		e.wantTunnel("connecting")
		e.pass(4 * time.Second)
		f.undo(e)
		before = e.counts()
		e.pass(time.Second - time.Nanosecond)
		e.wantCounts(before, counts{})
		e.handshake = e.clock.Now()
		e.pass(time.Nanosecond)
		if n := e.counts().opens - before.opens; n != 1 {
			t.Errorf("%d interfaces", n)
		}
		e.do("up", "OK")
		e.pass(time.Minute)
		if n := e.counts().opens - before.opens; n != 1 {
			t.Errorf("%d interfaces a minute later", n)
		}
		e.finish()
	})
}

// TestRetries goes on as long as it fails.
func TestRetries(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := newEnv(t)
		e.res.Err = errInjected
		e.begin()
		for i := range 5 {
			if n := len(e.res.Lookups()); n != i+1 {
				t.Errorf("%d lookups after %d pauses", n, i)
			}
			e.pass(retryDelay)
		}
		e.finish()
	})
}

// ---- addresses ----

func TestAddress(t *testing.T) {
	gateway, device := fakehub.Gateway.String(), fakehub.DeviceAddress.String()
	each(t, map[string]struct {
		route   string
		hosts   []string // what the first host resolves to
		want    string
		name    string
		lookups int
	}{
		"first usable": {firstRoute, []string{"2001:db8::1", "::ffff:" + gateway, device, "203.0.113.7", "203.0.113.8"}, "203.0.113.7", firstRoute, 1},
		"v4-mapped":    {firstRoute, []string{"::ffff:203.0.113.7"}, "203.0.113.7", firstRoute, 1},
		"IPv4 host":    {otherRoute, nil, otherHost, otherRoute, 0},
		"no route":     {"gone", []string{"203.0.113.7"}, "203.0.113.7", firstRoute, 1},
	}, func(t *testing.T, tc struct {
		route   string
		hosts   []string
		want    string
		name    string
		lookups int
	}) {
		e := newEnv(t)
		e.install(func(_ *bundle.Bundle, st *state.State) { st.Route = tc.route })
		e.res.Hosts = map[string][]netip.Addr{}
		for _, h := range tc.hosts {
			e.res.Hosts[hubHost] = append(e.res.Hosts[hubHost], netip.MustParseAddr(h))
		}
		e.begin()
		e.wantStatus("up", "demo", tc.name, "")
		cfg := e.configs[0]
		if cfg.Endpoint != netip.AddrPortFrom(netip.MustParseAddr(tc.want), bundle.WireGuardPort) || len(e.res.Lookups()) != tc.lookups {
			t.Errorf("endpoint %v after %d lookups", cfg.Endpoint, len(e.res.Lookups()))
		}
		if cfg.Gateway != fakehub.Gateway || cfg.DeviceAddress != fakehub.DeviceAddress || cfg.HubPublicKey != e.hub.Public ||
			cfg.MTU != 1280 || string(cfg.WGKeyFile.Reveal()) != string(e.key.File()) {
			t.Errorf("configuration %+v", cfg)
		}
		e.finish()
	})
}

// TestInterfaceParameters has an MTU that is not the default one, and no Bind
// in Deps.
func TestInterfaceParameters(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := newEnv(t)
		e.install(func(b *bundle.Bundle, _ *state.State) { b.Root.MTU = 1420 })
		e.deps.Bind = nil
		e.begin()
		e.wantTunnel("up")
		if cfg := e.configs[0]; cfg.MTU != 1420 || e.tuns[0].InterfaceMTU != 1420 || cfg.Bind != nil {
			t.Errorf("MTU %d, interface %d, bind %v", cfg.MTU, e.tuns[0].InterfaceMTU, cfg.Bind)
		}
		e.finish()
	})
}

func TestResolveTimeout(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := disconnected(t)
		var g gate
		var cancelled bool
		g.close()
		e.res.OnLookup = func(ctx context.Context, _ string) error {
			err := g.pass(ctx)
			cancelled = ctx.Err() != nil
			return err
		}
		before := e.counts()
		c := e.send("up")
		e.pass(10*time.Second - time.Nanosecond)
		c.want("")
		e.pass(time.Nanosecond)
		c.want("TUNNEL_DOWN")
		e.wantCounts(before, counts{lookups: 1, reads: 3})
		if !cancelled {
			t.Error("the resolution was not cancelled")
		}
		e.finish()
	})
}

// lateResolver answers although it was cancelled.
type lateResolver struct{ g *gate }

func (r lateResolver) LookupIP(ctx context.Context, _ string) ([]netip.Addr, error) {
	_ = r.g.pass(context.WithoutCancel(ctx))
	return []netip.Addr{hubAddr}, nil
}

func TestLateResolverResult(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := newEnv(t)
		g := &gate{}
		g.close()
		e.deps.Resolver = lateResolver{g}
		e.begin()
		c := e.send("up")
		e.pass(10 * time.Second)
		g.open()
		c.want("TUNNEL_DOWN")
		e.wantCounts(counts{}, counts{reads: 4})
		e.finish()
	})
}

// ---- down ----

func TestDown(t *testing.T) {
	each(t, map[string]struct {
		before func(*env)
		want   counts
	}{
		"connected": {func(e *env) { e.begin(); e.wantTunnel("up") }, counts{resets: 1}},
		"disconnected": {func(e *env) {
			e.begin()
			e.do("down", "OK")
		}, counts{}},
		"resolving": {func(e *env) {
			g := &gate{}
			g.close()
			e.res.OnLookup = func(ctx context.Context, _ string) error { return g.pass(ctx) }
			e.begin()
		}, counts{}},
		"backing off": {func(e *env) {
			e.res.Err = errInjected
			e.begin()
			e.res.Err = nil
		}, counts{}},
	}, func(t *testing.T, tc struct {
		before func(*env)
		want   counts
	}) {
		e := newEnv(t)
		tc.before(e)
		before, open := e.counts(), e.open
		e.do("down", "OK")
		if e.open != 0 {
			t.Errorf("%d interfaces", e.open)
		}
		e.pass(time.Minute)
		e.wantCounts(before, tc.want)
		if open == 1 && e.tuns[0].Closes() != 1 {
			t.Errorf("closed %d times", e.tuns[0].Closes())
		}
		e.wantStatus("down", "demo", "", "")
		e.finish()
	})
}

func TestTwoDowns(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := connected(t)
		var g gate
		e.nc.OnReset = func(string) error { return g.pass(e.ctx) }
		g.close()
		first, second := e.send("down"), e.send("down")
		first.want("")
		second.want("")
		g.open()
		first.want("OK")
		second.want("OK")
		if e.nc.Resets != 1 {
			t.Errorf("%d resets", e.nc.Resets)
		}
		e.finish()
	})
}

// TestUpAndDownAtOnce ends in what the later one wanted. An up that was first
// may have had its result, the handshake, before the down.
func TestUpAndDownAtOnce(t *testing.T) {
	for range 50 {
		bubble(t, func(t *testing.T) {
			e := connected(t, func(e *env) { e.handshake = e.clock.Now() })
			up, down := e.dial(employee), e.dial(employee)
			outUp, outDown := up.send(`{"id":"1","cmd":"up"}`), down.send(`{"id":"1","cmd":"down"}`)
			a, b := (&call{e: e, client: up, out: outUp}).code(), (&call{e: e, client: down, out: outDown}).code()
			e.pass(time.Minute)
			got := e.status()
			switch {
			case b != "OK":
				t.Errorf("down: %s", b)
			case len(e.tuns) == 2: // up was the later one
				if a != "OK" || !strings.Contains(got, `"tunnel":"up"`) {
					t.Errorf("up: %s, status %s", a, got)
				}
			default: // down was
				if a != "OK" && a != "TUNNEL_DOWN" || !strings.Contains(got, `"tunnel":"down"`) || e.open != 0 {
					t.Errorf("up: %s, status %s, %d interfaces", a, got, e.open)
				}
			}
			e.finish()
		})
	}
}

// ---- interleavings ----

func TestDownDuringAnAttempt(t *testing.T) {
	each(t, map[string]struct {
		edit func(*env, *gate)
		late func(*env) // before the attempt goes on
		code string
	}{
		"resolved": {
			func(e *env, g *gate) { e.deps.Resolver = lateResolver{g} },
			func(*env) {}, "OK",
		},
		"opened": {
			func(e *env, g *gate) { e.onOpen = func() { _ = g.pass(e.ctx) } },
			func(*env) {}, "OK",
		},
		"opened, Configure and Reset fail": {
			func(e *env, g *gate) { e.onOpen = func() { _ = g.pass(e.ctx) } },
			func(e *env) { e.nc.ConfigureErr, e.nc.ResetErr = errInjected, errInjected }, "INTERNAL_ERROR",
		},
		"up": {
			func(e *env, g *gate) { e.afterUp = func() error { return g.pass(e.ctx) } },
			func(*env) {}, "OK",
		},
		"up, Close fails": {
			func(e *env, g *gate) { e.afterUp = func() error { return g.pass(e.ctx) } },
			func(e *env) { e.nc.ResetErr = errInjected }, "INTERNAL_ERROR",
		},
	}, func(t *testing.T, tc struct {
		edit func(*env, *gate)
		late func(*env)
		code string
	}) {
		e := newEnv(t)
		e.handshake = e.clock.Now()
		var g gate
		g.close()
		tc.edit(e, &g)
		e.begin()
		if g.waiting() != 1 {
			t.Fatal("the step was not reached")
		}
		old := e.send("up")
		down := e.send("down")
		old.want("TUNNEL_DOWN")
		down.want("")
		tc.late(e)
		g.open()
		down.want(tc.code)
		if e.open != 0 {
			t.Errorf("%d interfaces", e.open)
		}
		before := e.counts()
		e.pass(time.Minute)
		e.wantCounts(before, counts{})
		e.wantStatus("down", "demo", "", "")
		old.want("TUNNEL_DOWN")
		e.nc.ConfigureErr, e.nc.ResetErr = nil, nil
		e.do("up", "OK")
		e.finish()
	})
}

// TestDownThenUpDuringAnAttempt waits for the old attempt, and then connects.
func TestDownThenUpDuringAnAttempt(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := newEnv(t)
		e.handshake = e.clock.Now()
		var g gate
		g.close()
		e.onOpen = func() { _ = g.pass(e.ctx) }
		e.begin()
		down, up := e.send("down"), e.send("up")
		down.want("")
		up.want("")
		g.open()
		down.want("OK")
		up.want("OK")
		e.wantTunnel("up")
		e.finish()
	})
}

// TestDownBeforeTheInterface comes while the last file is read. The address
// is known without any resolution that could notice.
func TestDownBeforeTheInterface(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := newEnv(t)
		e.install(func(_ *bundle.Bundle, st *state.State) { st.Route = otherRoute })
		var g gate
		g.close()
		e.deps.FS = gatedFS{e.fs, e.files.WGKey.Path, &g}
		e.begin()
		down := e.send("down")
		down.want("")
		g.open()
		down.want("OK")
		e.wantCounts(counts{}, counts{reads: 4})
		e.finish()
	})
}

// TestOldHandshake has a read of a good handshake return when the instance is
// another one.
func TestOldHandshake(t *testing.T) {
	each(t, map[string]struct {
		event func(*env) *call // returns a second up
		first string
	}{
		"lost":     {func(e *env) *call { e.lose(); e.pass(retryDelay); return nil }, ""},
		"down, up": {func(e *env) *call { e.do("down", "OK"); return e.send("up") }, "TUNNEL_DOWN"},
	}, func(t *testing.T, tc struct {
		event func(*env) *call
		first string
	}) {
		var g gate
		e := connected(t, func(e *env) {
			e.handshake = e.clock.Now()
			e.newLink = func(l *testLink) { l.onStat = func() { _ = g.pass(e.ctx) } }
		})
		e.handshake, e.newLink = time.Time{}, nil
		g.close()
		first := e.send("up")
		if g.waiting() != 1 {
			t.Fatal("does not read")
		}
		second := tc.event(e)
		e.wantTunnel("up")
		g.open()
		first.want(tc.first)
		if second != nil {
			second.want("")
		}
		e.last().set(e.clock.Now(), nil)
		e.pass(pollInterval)
		if tc.first == "" {
			first.want("OK")
		}
		if second != nil {
			second.want("OK")
		}
		e.finish()
	})
}

// TestDownWhenTheRetryIsDue sends a down while a retry starts.
func TestDownWhenTheRetryIsDue(t *testing.T) {
	for range 50 {
		bubble(t, func(t *testing.T) {
			e := newEnv(t)
			e.openErr = errInjected
			e.begin()
			e.openErr = nil
			cl := e.dial(employee)
			e.pass(retryDelay - time.Second)
			e.clock.Advance(time.Second)
			c := &call{e: e, client: cl, out: cl.send(`{"id":"1","cmd":"down"}`)}
			c.want("OK")
			if e.open != 0 || len(e.nc.Interfaces) != 0 {
				t.Errorf("%d interfaces, %v", e.open, e.nc.Interfaces)
			}
			before := e.counts()
			e.pass(time.Minute)
			e.wantCounts(before, counts{})
			e.finish()
		})
	}
}

// TestOldDevice gets the notice of an old device when there is a new one.
func TestOldDevice(t *testing.T) {
	bubble(t, func(t *testing.T) {
		late := make(chan struct{})
		e := connected(t, func(e *env) { e.newLink = func(l *testLink) { l.done = late } })
		e.newLink = nil
		e.do("down", "OK")
		e.handshake = e.clock.Now()
		e.do("up", "OK")
		before := e.counts()
		close(late)
		e.pass(time.Minute)
		e.wantCounts(before, counts{})
		e.wantTunnel("up")
		e.finish()
	})
}

// TestDeviceLostUnnoticed loses the device, of which nobody was told yet:
// what is asked then does not see it any more.
func TestDeviceLostUnnoticed(t *testing.T) {
	for _, cmd := range []string{"up", "down", "status"} {
		t.Run(cmd, func(t *testing.T) {
			bubble(t, func(t *testing.T) {
				for range 20 {
					e := connected(t, func(e *env) { e.handshake = e.clock.Now() })
					cl := e.dial(employee)
					e.tuns[0].Fail(errInjected)
					out := cl.send(`{"id":"1","cmd":"` + cmd + `"}`)
					e.settle()
					if cmd != "up" && len(out) == 0 {
						t.Error("no answer")
					}
					// An up that came before the loss waits for the next
					// instance, and one that came after it for its attempt.
					e.pass(retryDelay)
					if s := <-out; !strings.Contains(s, `"code":"OK"`) {
						t.Errorf("answer %s", s)
					}
					_ = cl.conn.Close()
					want := "up"
					if cmd == "down" {
						want = "down"
					}
					e.wantTunnel(want)
					e.finish()
				}
			})
		})
	}
}

// ---- leftovers ----

// TestLeftovers leaves something in different ways, and then tries to get
// rid of it.
func TestLeftovers(t *testing.T) {
	ways := map[string]func(*env){
		"failed attempt": func(e *env) {
			e.do("down", "OK")
			e.nc.ConfigureErr, e.nc.ResetErr = errInjected, errInjected
			e.do("up", "TUNNEL_DOWN")
			e.nc.ConfigureErr = nil
		},
		"down": func(e *env) {
			e.nc.ResetErr = errInjected
			e.do("down", "INTERNAL_ERROR")
			e.wantTunnel("down")
		},
		"device lost": func(e *env) {
			e.nc.ResetErr = errInjected
			e.lose()
			e.wantTunnel("connecting")
		},
	}
	each(t, ways, func(t *testing.T, leave func(*env)) {
		e := connected(t)
		leave(e)
		if e.open != 0 {
			t.Errorf("%d interfaces", e.open)
		}
		failed := counts{resets: 1} // and no file is read

		before := e.counts()
		e.do("up", "TUNNEL_DOWN")
		e.wantCounts(before, failed)
		before = e.counts()
		e.pass(retryDelay)
		e.wantCounts(before, failed)
		before = e.counts()
		e.do("down", "INTERNAL_ERROR")
		e.wantCounts(before, failed)
		e.pass(time.Minute)
		e.wantCounts(before, failed)

		e.nc.ResetErr = nil
		before = e.counts()
		e.do("down", "OK")
		e.wantCounts(before, counts{resets: 1})
		before = e.counts()
		e.do("down", "OK")
		e.wantCounts(before, counts{})
		e.handshake = e.clock.Now()
		e.do("up", "OK")
		e.finish()
	})
	for name, way := range ways {
		t.Run(name+", then up", func(t *testing.T) {
			bubble(t, func(t *testing.T) {
				e := connected(t)
				way(e)
				e.nc.ResetErr = nil
				e.handshake = e.clock.Now()
				before := e.counts()
				e.do("up", "OK")
				e.wantCounts(before, counts{opens: 1, lookups: 1, reads: 3, resets: 1})
				e.finish()
			})
		})
	}
}

// TestTakenName cleans up after someone else has got the name.
func TestTakenName(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := connected(t)
		e.nc.ResetErr = errInjected
		e.do("down", "INTERNAL_ERROR")
		e.nc.ResetErr = nil
		other := e.nc.Interfaces["utun0"]
		other.MTU = 1
		e.nc.Interfaces["utun0"] = other
		e.nc.Taken = map[string]bool{"utun0": true}
		e.do("down", "OK")
		if e.nc.Interfaces["utun0"] != other {
			t.Error("changed what is not ours")
		}
		delete(e.nc.Interfaces, "utun0")
		e.finish()
	})
}

// ---- status ----

func TestStatus(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := newEnv(t)
		var g gate
		g.close()
		e.res.OnLookup = func(ctx context.Context, _ string) error { return g.pass(ctx) }
		e.begin()
		e.wantStatus("connecting", "demo", "", "") // resolving
		e.res.Err = errInjected
		g.open()
		e.settle()
		e.wantStatus("connecting", "demo", "", "") // backing off
		e.res.Err = nil
		e.put(e.files.Device, "{}")
		e.pass(retryDelay)
		e.wantStatus("connecting", "", "", "") // the device file is corrupt
		e.install(nil)
		e.pass(retryDelay)
		e.wantStatus("up", "demo", firstRoute, "")

		e.last().set(time.Date(2026, 1, 1, 8, 0, 0, 999, time.FixedZone("x", 8*3600)), nil)
		e.wantStatus("up", "demo", firstRoute, "2026-01-01T00:00:00Z")
		e.last().set(time.Date(2026, 1, 1, 8, 0, 0, 999, time.UTC), tunnel.ErrStats)
		e.wantStatus("up", "demo", firstRoute, "")

		// Only a new instance knows of new files.
		before := e.counts()
		e.install(func(b *bundle.Bundle, st *state.State) {
			b.DeviceID, st.Route, st.AutoCheck = "demo2", otherRoute, false
		})
		e.wantStatus("up", "demo", firstRoute, "")
		e.wantCounts(before, counts{})
		e.do("down", "OK")
		e.wantStatus("down", "demo", "", "")
		e.handshake = e.clock.Now()
		e.do("up", "OK")
		// auto_check is read at start alone: the daemon is its only writer
		// at run time, and install stops it first.
		want := statusText("up", "demo2", otherRoute, e.clock.Now().Format(time.RFC3339))
		if got := e.status(); got != want {
			t.Errorf("status %s", got)
		}
		e.finish()
	})
}

// TestStatusBeforeTheFirstAttempt asks before anything but state.json was
// read.
func TestStatusBeforeTheFirstAttempt(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := newEnv(t)
		var g gate
		g.close()
		e.install(func(_ *bundle.Bundle, st *state.State) { st.AutoCheck = false })
		want := func(text string) {
			t.Helper()
			text = strings.Replace(text, `"auto_check":true`, `"auto_check":false`, 1)
			if got := e.status(); got != text {
				t.Errorf("status %s, want %s", got, text)
			}
		}
		e.deps.FS = gatedFS{e.fs, e.files.Device.Path, &g}
		e.begin()
		want(statusText("connecting", "", "", ""))
		g.open()
		e.settle()
		want(statusText("up", "demo", firstRoute, ""))
		e.finish()
	})
}

// TestStatusEndsWithItsContext does not wait for a read that is stuck.
func TestStatusEndsWithItsContext(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := newEnv(t)
		var g gate
		e.newLink = func(l *testLink) { l.onStat = func() { _ = g.pass(e.ctx) } }
		store, err := state.New(e.fs, e.deps.Roots)
		if err != nil {
			t.Fatal(err)
		}
		c := newController(e.ctx, e.deps, newLogger(e.deps.Log, e.clock), e.up, store, e.files.WGKey.Path, true)
		c.start()
		e.settle()
		g.close()
		ctx, cancel := context.WithCancel(e.ctx)
		result := make(chan control.Result, 1)
		go func() {
			res, _ := c.status(ctx, control.NoArgs{})
			result <- res
		}()
		e.settle()
		if g.waiting() != 1 || len(result) != 0 {
			t.Error("does not read")
		}
		cancel()
		e.settle()
		select {
		case res := <-result:
			data, ok := res.Data.(control.StatusData)
			if res.Code != "OK" || !ok || data.Tunnel != control.TunnelStateUp || data.LastHandshake != nil {
				t.Errorf("%+v", res)
			}
		default:
			t.Error("still waits")
		}
		g.open()
		c.stop()
		if !c.close() {
			t.Error("not clean")
		}
	})
}

// TestStatusDuringChanges holds the read of the state of an instance until
// that has been replaced.
func TestStatusDuringChanges(t *testing.T) {
	newer := func(e *env) {
		e.install(func(b *bundle.Bundle, st *state.State) { b.DeviceID, st.Route = "demo2", otherRoute })
	}
	each(t, map[string]struct {
		event func(*env)
		want  string
	}{
		"none": {func(*env) {}, statusText("up", "demo", firstRoute, "2026-01-01T00:00:00Z")},
		"down": {func(e *env) { e.do("down", "OK") }, statusText("down", "demo", "", "")},
		"down, up": {func(e *env) {
			newer(e)
			e.do("down", "OK")
			e.send("up")
		}, statusText("up", "demo2", otherRoute, "")},
		"lost": {func(e *env) { e.lose() }, statusText("connecting", "demo", "", "")},
		"lost, new": {func(e *env) {
			newer(e)
			e.lose()
			e.pass(retryDelay)
		}, statusText("up", "demo2", otherRoute, "")},
	}, func(t *testing.T, tc struct {
		event func(*env)
		want  string
	}) {
		var g gate
		e := connected(t, func(e *env) {
			e.handshake = e.clock.Now()
			e.newLink = func(l *testLink) { l.onStat = func() { _ = g.pass(e.ctx) } }
		})
		e.newLink = nil
		e.handshake = time.Time{}
		g.close()
		cl := e.dial(employee)
		out := cl.send(`{"id":"1","cmd":"status"}`)
		e.settle()
		if g.waiting() != 1 || len(out) != 0 {
			t.Fatal("does not read")
		}
		tc.event(e)
		g.open()
		e.settle()
		select {
		case s := <-out:
			if s != `{"id":"1","code":"OK","data":`+tc.want+`,"next":null}` {
				t.Errorf("answer %s, want %s", s, tc.want)
			}
		default:
			t.Error("no answer")
		}
		e.finish()
	})
}

// ---- the real tunnel ----

// TestRealTunnel makes attempts with tunnel.Up, outside a bubble, in which
// the WireGuard library cannot run.
func TestRealTunnel(t *testing.T) {
	newController := func(t *testing.T, e *env) *controller {
		t.Helper()
		store, err := state.New(e.fs, e.deps.Roots)
		if err != nil {
			t.Fatal(err)
		}
		return newController(e.ctx, e.deps, newLogger(e.deps.Log, e.clock), realUp, store, e.files.WGKey.Path, true)
	}
	cases := failures()
	for _, name := range []string{"interface name", "configure", "MTU", "setup", "start", "key is of another device", "host is the gateway"} {
		t.Run(name, func(t *testing.T) {
			f, ok := cases[name]
			if !ok {
				t.Fatal("no such case")
			}
			e := newEnv(t)
			f.setUp(e)
			c := newController(t, e)
			if o := c.build(c.gen); o.link != nil || string(o.fault.code) != f.code || o.left != nil {
				t.Errorf("%+v, want %s", o, f.code)
			}
			if len(e.tuns) != f.opens || e.open != 0 || len(e.nc.Interfaces) != 0 {
				t.Errorf("%d interfaces, %d open, left %v", len(e.tuns), e.open, e.nc.Interfaces)
			}
		})
	}
	t.Run("cleanup fails", func(t *testing.T) {
		e := newEnv(t)
		e.nc.ConfigureErr, e.nc.ResetErr = errInjected, errInjected
		c := newController(t, e)
		if o := c.build(c.gen); o.link != nil || o.fault.code != "TUNNEL_DOWN" || o.left == nil || o.left.Interface != "utun0" {
			t.Errorf("%+v", o)
		}
	})
	t.Run("success", func(t *testing.T) {
		e := newEnv(t)
		c := newController(t, e)
		o := c.build(c.gen)
		if o.link == nil || o.device.id != "demo" || o.target.dest.route != firstRoute {
			t.Fatalf("%+v", o)
		}
		if s, err := o.link.Stats(); err != nil || !s.LastHandshake.IsZero() || isClosed(o.link.Done()) {
			t.Errorf("%+v, %v", s, err)
		}
		if err := o.link.Close(); err != nil || !isClosed(o.link.Done()) || e.open != 0 || e.nc.Resets != 1 {
			t.Errorf("Close: %v", err)
		}
	})
}

func TestEndpoint(t *testing.T) {
	d := state.Device{Endpoints: []bundle.Endpoint{{Name: "a"}, {Name: "b"}}}
	for route, want := range map[string]string{"a": "a", "b": "b", "": "a", "c": "a"} {
		if got := endpoint(d, route).Name; got != want {
			t.Errorf("%q: %q", route, got)
		}
	}
	if !slices.Equal(d.Endpoints, []bundle.Endpoint{{Name: "a"}, {Name: "b"}}) {
		t.Error("changed")
	}
}
