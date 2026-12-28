package daemon

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"slices"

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
// A wake or a change of the network ends the lookup too, which then starts
// again; each lookup comes after the handshake that such an event makes due on
// the present route. If the tunnel goes down during the lookup, as for a route
// conflict, the switch closes it and only records the route, as without one.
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
		for again := true; again; {
			ctx, cancel := context.WithCancel(g.ctx)
			if c.looking(inst, cancel) {
				c.greetNetwork(inst)
				t, bad = c.aimAt(ctx, inst.endpoints, e, known, inst.gateway, inst.local)
			}
			again = bad.code != "" && ctx.Err() != nil
			cancel()
			if g.ctx.Err() != nil {
				return codes.RouteApplyFailed // down, or the end of the daemon
			}
			if !c.looked(inst) {
				c.cleanUp(context.Background(), true) // the addresses go before the answer
				return c.selectRoute(route)
			}
		}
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
	c.update(func() { inst.rehandshake = false })
	d, err := c.handshake(inst.link)
	c.log.change(msgRouteChanged, "")
	c.update(func() {
		inst.route, inst.dest = e.Name, t.dest
		if inst != c.inst {
			return
		}
		c.joinBy(inst, t, d)
		if inst.rehandshake { // the network changed since; a join sees it by itself
			c.queueRefresh(inst, reasonNetwork)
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
// endpoint if its address has changed. why is the reason for the log. After
// a wake or a change of the network it first starts a handshake, for which
// the lookup need not work yet, and another one with a new address. The
// next such event ends the lookup, and has queued another refresh.
func (c *controller) refresh(inst *instance, g *generation, why string) {
	dest, again := inst.dest, false
	ctx, cancel := context.WithCancel(g.ctx)
	defer cancel()
	if !c.looking(inst, cancel) {
		return
	}
	defer c.looked(inst)
	c.update(func() { again, inst.rehandshake = inst.rehandshake, false })
	if again {
		_, _ = c.handshake(inst.link)
	}
	if literal(dest.host) {
		return
	}
	addr, bad := c.address(ctx, dest.host, inst.gateway, inst.local, resolveTimeout)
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
	if again || sudden(why) { // the event may have come just before this began
		_, _ = c.handshake(inst.link)
	}
}

// looking records that the operation that runs looks a host up for inst, and
// that cancel ends that. It reports whether inst is still the current
// instance.
func (c *controller) looking(inst *instance, cancel context.CancelFunc) (current bool) {
	c.update(func() {
		if current = inst == c.inst; current {
			inst.endLookup = cancel
		}
	})
	return current
}

// looked ends what looking began, and reports the same.
func (c *controller) looked(inst *instance) (current bool) {
	c.update(func() { inst.endLookup, current = nil, inst == c.inst })
	return current
}

// greetNetwork starts the handshake that is due after a wake or a change of
// the network, on the present route, unless a join sees to that.
func (c *controller) greetNetwork(inst *instance) {
	due := false
	c.update(func() {
		if inst.join == nil {
			due, inst.rehandshake = inst.rehandshake, false
		}
	})
	if due {
		_, _ = c.handshake(inst.link)
	}
}

// ---- called with mu held ----

// stopLookup ends the lookup of the operation that runs, if there is one.
func (i *instance) stopLookup() {
	if i.endLookup != nil {
		i.endLookup()
	}
}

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
// queued already, or its host is an address and no handshake is due.
func (c *controller) queueRefresh(inst *instance, why string) {
	if inst.join != nil || inst.refresh || literal(inst.dest.host) && !inst.rehandshake {
		return
	}
	inst.refresh = true
	c.changes = append(c.changes, &change{inst: inst, why: why})
}

// noticed handles an event of the network.
func (c *controller) noticed(e port.NetEvent) {
	switch e.Kind {
	case port.RoutesChanged:
		c.checkRoutes()
	case port.NetworkChanged:
		c.moved(reasonNetwork)
	case port.Wake:
		c.moved(reasonWake)
	}
}

// moved handles a wake or a change of the network, as why says: a handshake
// starts now, and the host of the route is looked up.
func (c *controller) moved(why string) {
	c.upsets++
	inst := c.inst
	if inst == nil {
		return
	}
	inst.rehandshake = true
	inst.stopLookup() // it began on the network before
	if inst.join != nil {
		c.rejoin(inst, why)
		return
	}
	c.queueRefresh(inst, why)
}

// sudden reports whether why is the reason of a lookup by moved.
func sudden(why string) bool { return why == reasonWake || why == reasonNetwork }

// checkRoutes looks whether another interface occupies the addresses of the
// tunnel by now, and gives them up then. If that cannot be read, the tunnel
// stays, and it looks again later.
func (c *controller) checkRoutes() {
	inst := c.inst
	switch {
	case inst == nil:
		return
	case inst.checkingRoutes:
		inst.checkRoutesAgain = true
		return
	}
	inst.recheck.stop()
	inst.checkingRoutes, inst.checkRoutesAgain = true, false
	c.tasks.Go(func() {
		taken, err := c.deps.NetConfig.Conflict(inst.ifname, inst.local, inst.gateway)
		if err != nil {
			c.log.failed(slog.LevelWarn, msgRouteCheckFailed, "", causeOf(err))
		}
		c.update(func() {
			inst.checkingRoutes = false
			switch {
			case inst != c.inst:
			case err == nil && taken:
				c.giveWay()
			case inst.checkRoutesAgain:
				c.checkRoutes()
			case err != nil:
				inst.recheck = c.after(retryDelay, c.checkRoutes)
			}
		})
	})
}

// giveWay takes the tunnel down since another interface occupies its
// addresses. The attempts that follow find out when that is over.
func (c *controller) giveWay() {
	c.retire(reasonConflict)
	c.problem = codes.RouteConflict
	for _, w := range slices.Clone(c.waiters) {
		if !w.patient {
			c.commit(w, codes.RouteConflict)
		}
	}
	c.retryLater()
}

// ---- events ----

// follow subscribes to the events of the network, if there are any, until
// ctx is done. Without them the daemon goes on; it subscribes again every
// resubscribeDelay then, and does itself what missed events would have done.
func (c *controller) follow(ctx context.Context) {
	if c.deps.NetEvents == nil {
		return
	}
	subscribe := func() <-chan port.NetEvent {
		events, err := c.deps.NetEvents.Subscribe(ctx)
		if err != nil {
			c.log.failed(slog.LevelWarn, msgNetEvents, "", causeOf(err))
			return nil
		}
		return events
	}
	events := subscribe()
	c.tasks.Go(func() {
		for {
			if events != nil {
				for e := range events {
					c.update(func() { c.noticed(e) })
				}
				if ctx.Err() == nil {
					c.log.failed(slog.LevelWarn, msgNetEvents, reasonClosed, cause{})
				}
			}
			timer := c.deps.Clock.NewTimer(resubscribeDelay)
			select {
			case <-timer.C():
			case <-ctx.Done():
				timer.Stop()
				return
			}
			events = subscribe()
			c.update(func() {
				if events != nil { // they begin with the network as it is now
					c.moved(reasonNetwork)
				}
				c.checkRoutes()
			})
		}
	})
}
