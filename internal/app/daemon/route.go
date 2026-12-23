package daemon

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"

	"github.com/blue126/remotecc-client/internal/core/bundle"
	"github.com/blue126/remotecc-client/internal/core/codes"
	"github.com/blue126/remotecc-client/internal/core/tunnel"
	"github.com/blue126/remotecc-client/internal/port"
)

// Route operations. They take the slot of the operations, so that an
// attempt that is running ends first, and one that is pending reads the
// route that the operation leaves. None of them touches the interface, its
// addresses or routes: they change the endpoint of the tunnel in place, and
// a switch then starts a handshake.

// apply runs ch as the operation. inst and g were the current instance and
// generation when it started. The code is that of a route command, and
// empty for a refresh.
func (c *controller) apply(ch *change, inst *instance, g *generation) codes.Code {
	switch {
	case ch.done == nil:
		c.refresh(ch.inst, g, ch.why)
		return ""
	case inst == nil:
		return c.selectRoute(ch.route)
	}
	return c.switchRoute(inst, g, ch.route)
}

// switchRoute changes the route of inst, which is up: it looks the host up,
// records the route, and then changes the endpoint. If the last step fails,
// the record is put back. Persisting before applying keeps the rollback to
// a write of a file. The end of g, by down, cancels the lookup. Once the
// endpoint has changed, it starts a handshake there, so that a route that
// works shows a new handshake soon; if that fails, the route has changed
// all the same.
//
// While 加速 has no address, the switch to it goes to 普通 instead, if there
// is one, and the join of the instance goes on from there.
func (c *controller) switchRoute(inst *instance, g *generation, route string) codes.Code {
	e, ok := find(inst.endpoints, route)
	if !ok {
		return codes.CommandRejected
	}
	refuse := func(reason string, cs cause) codes.Code {
		c.log.failed(slog.LevelWarn, msgRouteFailed, reason, cs)
		return codes.RouteApplyFailed
	}
	var (
		known destination // of 普通, if there is an address
		old   *join
	)
	c.update(func() {
		known, old = inst.dest, inst.join
		if old != nil && old.direct.endpoint.IsValid() {
			known = old.direct.destination
		}
	})
	var (
		t   target
		bad fault
	)
	if old != nil && e.Name == bundle.RouteDirect && known.route == e.Name {
		t.dest = known // the way out of a join does not wait for a lookup
	} else {
		t, bad = c.aimAt(g.ctx, inst.endpoints, e, known, inst.gateway, inst.local)
	}
	switch {
	case bad.code == "":
	case bad.reason == "": // down, or the end of the daemon
		return codes.RouteApplyFailed
	default:
		return refuse(bad.reason, bad.cause)
	}
	st, err := c.store.State() // for the value to put back
	if err != nil {
		return refuse(fileReason("state", err), causeOf(err))
	}
	if err := c.store.SetRoute(e.Name); err != nil {
		return refuse(reasonPersist, causeOf(err))
	}
	if old != nil {
		// What it reads from here on is not of its dial.
		c.update(func() { old.acting = true })
		defer c.update(func() { old.acting = false })
	}
	if err := inst.link.SetEndpoint(t.dest.endpoint); err != nil {
		c.log.failed(slog.LevelWarn, msgRouteFailed, reasonApply, causeOf(err))
		if err := c.store.SetRoute(st.Route); err != nil {
			c.log.failed(slog.LevelError, msgRouteRestoreFailed, "", causeOf(err))
		}
		return codes.RouteApplyFailed
	}
	d, err := c.handshake(inst.link)
	c.log.change(msgRouteChanged, "")
	c.update(func() {
		inst.route, inst.dest = e.Name, t.dest
		if inst == c.inst {
			c.joinBy(inst, t, d)
		}
	})
	if err != nil {
		reason := reasonSend
		if errors.Is(err, tunnel.ErrClosed) {
			reason = reasonClosed
		}
		c.log.failed(slog.LevelWarn, msgRouteHandshakeFailed, reason, causeOf(err))
	}
	return codes.RouteChanged
}

// selectRoute records the route while there is no tunnel. The names are
// those of the device file as it is now. If the tunnel is meant to be
// connected, the next attempt starts at once, and uses the route.
func (c *controller) selectRoute(route string) codes.Code {
	dev, err := c.store.Device()
	if err != nil {
		c.log.failed(slog.LevelWarn, msgRouteFailed, fileReason("device", err), causeOf(err))
		return codes.InternalError
	}
	if _, ok := find(dev.Endpoints, route); !ok {
		return codes.CommandRejected
	}
	if err := c.store.SetRoute(route); err != nil {
		c.log.failed(slog.LevelWarn, msgRouteFailed, reasonPersist, causeOf(err))
		return codes.RouteApplyFailed
	}
	c.update(func() {
		if c.connect && c.inst == nil {
			c.request()
		}
	})
	c.log.change(msgRouteChanged, "")
	return codes.RouteChanged
}

// refresh looks the host of the route of inst up again, and changes the
// endpoint if its address has changed. why is the reason for the log.
func (c *controller) refresh(inst *instance, g *generation, why string) {
	dest := inst.dest
	addr, bad := c.address(g.ctx, dest.host, inst.gateway, inst.local, resolveTimeout)
	if bad.code != "" {
		if bad.reason != "" {
			c.log.failed(slog.LevelWarn, msgRefreshFailed, bad.reason, bad.cause)
		}
		return
	}
	next := netip.AddrPortFrom(addr, bundle.WireGuardPort)
	if next == dest.endpoint {
		return
	}
	if err := inst.link.SetEndpoint(next); err != nil {
		c.log.failed(slog.LevelWarn, msgRefreshFailed, reasonApply, causeOf(err))
		return
	}
	c.update(func() { inst.dest.endpoint = next })
	c.log.change(msgEndpointChanged, why)
}

// ---- called with mu held ----

// check is the watch: when the host of the route of the current instance
// was looked up long enough ago, and the handshake is old too, it reads the
// handshake, and if that is still old, queues a refresh.
func (c *controller) check() {
	inst := c.inst
	if inst == nil || inst.checking || inst.refresh || !c.stale(inst) {
		return
	}
	if j := inst.join; j != nil {
		c.lookUp(inst, j.inUse(inst), reasonStale) // it reads the handshake itself
		return
	}
	inst.checking = true
	c.tasks.Go(func() {
		s, err := inst.link.Stats()
		c.update(func() {
			inst.checking = false
			if err != nil {
				return
			}
			c.greet(inst, s)
			if inst == c.inst && c.stale(inst) {
				c.queueRefresh(inst, reasonStale)
			}
		})
	})
}

// stale reports whether the host of the route of inst is due to be looked
// up again, as far as the latest handshake seen tells.
func (c *controller) stale(inst *instance) bool {
	now := c.deps.Clock.Now()
	return !literal(inst.dest.host) && now.Sub(inst.dest.resolved) >= resolveAge && !recent(now, inst.handshake)
}

// queueRefresh queues a refresh of the endpoint of inst, unless one is
// queued already, or its host is an address.
func (c *controller) queueRefresh(inst *instance, why string) {
	if inst.join != nil || inst.refresh || literal(inst.dest.host) {
		return
	}
	inst.refresh = true
	c.changes = append(c.changes, &change{inst: inst, why: why})
}

// noticed handles an event of the network. Only a wake does something
// here: the host of the route is looked up now.
func (c *controller) noticed(e port.NetEvent) {
	inst := c.inst
	switch {
	case inst == nil || e.Kind != port.Wake:
	case inst.join != nil:
		c.woken(inst)
	default:
		c.queueRefresh(inst, reasonWake)
	}
}

// ---- events ----

// follow subscribes to the events of the network, if there are any, until
// ctx is done. Without them the daemon goes on.
func (c *controller) follow(ctx context.Context) {
	if c.deps.NetEvents == nil {
		return
	}
	events, err := c.deps.NetEvents.Subscribe(ctx)
	if err != nil {
		c.log.failed(slog.LevelWarn, msgNetEvents, "", causeOf(err))
		return
	}
	c.tasks.Go(func() {
		for e := range events {
			c.update(func() { c.noticed(e) })
		}
	})
}
