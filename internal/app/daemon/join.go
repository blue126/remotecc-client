package daemon

import (
	"context"
	"log/slog"
	"net/netip"
	"time"

	"github.com/blue126/remotecc-client/internal/core/bundle"
	"github.com/blue126/remotecc-client/internal/core/control"
	"github.com/blue126/remotecc-client/internal/core/tunnel"
)

// Joining 加速. The Hub answers there only to a network that it has
// registered, and it sees a network only by a handshake over 普通. So while
// 加速 is selected and does not answer, the tunnel runs over 普通, and the
// daemon probes 加速 until a handshake there completes.
//
// The state hangs on the instance (instance.join), and a route command, a
// down or a lost device drops or replaces it. Time passes in beats, which
// read the state of the tunnel and queue at most one route operation at a
// time (advance). An operation carries the join it is for, looks again at
// the state before it does anything, and is void when the join is not that
// of the current instance any more. Lookups run beside the operations.

const (
	// joinTimeout is how long 加速 has for a handshake, or for a lookup of
	// its host, before 普通 is used. WireGuard sends an initiation again
	// after 5 s.
	joinTimeout = 6 * time.Second
	// probeTime is how long a probe waits for a handshake.
	probeTime = time.Second
	// Probes come every quickProbe in the first quickPhase, and then every
	// slowProbe.
	quickProbe = 5 * time.Second
	quickPhase = 30 * time.Second
	slowProbe  = 30 * time.Second
	// joinLimit is how long probing goes on before it counts as failed, and
	// failedTime how long that lasts before it starts anew.
	joinLimit  = 10 * time.Minute
	failedTime = 10 * time.Minute
	// directRetry runs from a handshake started over 普通 to the next one
	// while none completes. With a probe in between, which takes probeTime,
	// they are at most 5 s apart.
	directRetry = 4 * time.Second
	// beatInterval is the longest time between two beats.
	beatInterval = time.Second
)

// join is how far an instance is with 加速. It is behind the mu of the
// controller. The route in use is that of instance.dest.
type join struct {
	// ctx ends with the join; lookups run under it.
	ctx    context.Context
	cancel context.CancelFunc

	fast, direct leg

	// phase is joining, joined or failed.
	phase control.AccelJoin
	// fallback: 普通 is to carry the traffic. It does, unless the endpoint
	// could not be changed; then the route in use is still 加速.
	fallback bool
	// dial is the latest handshake started on the route in use, apart from
	// probes. It is replaced, never changed.
	dial *dial
	// seen is the latest handshake on 加速 once joined, or on 普通 since the
	// fallback began, zero before the first.
	seen time.Time

	// Of the fallback: when the quick phase began, when it failed, and the
	// next time to probe, or to try again to change the endpoint. eager:
	// that time has passed without an address, and one is awaited.
	began, failed, next time.Time
	eager               bool

	reading bool          // a beat reads the state of the tunnel
	queued  bool          // an operation is queued or running
	acting  bool          // an operation changes the endpoint or the handshake
	looking bool          // a lookup is running
	stop    chan struct{} // closed to interrupt the probe that runs; nil without one

	beat   *timer
	beatAt time.Time // when it fires
}

// leg is one of the two routes of a join. Its endpoint is the latest one
// known, and not valid before the first; that in use is in instance.dest.
type leg struct {
	destination
	wanted bool   // a lookup is due
	why    string // of the latest lookup, for the log
}

// dial is a handshake that was started.
type dial struct {
	// from is the earliest time at which a handshake may be its result, and
	// at when the time for it began. They differ for the first one of a
	// tunnel alone.
	from, at time.Time
	// baseline is the number of responses it started from.
	baseline uint64
	// sent is false for a change of the endpoint without a handshake.
	sent bool
}

// answered reports whether s shows a response to d. The number of responses
// tells, and not the time alone: a handshake that the Hub started moves that
// too.
func (d *dial) answered(s tunnel.Stats) bool {
	return d.sent && s.Responses > d.baseline && !s.LastHandshake.Before(d.from)
}

// step is what an operation of a join does.
type step int

const (
	stepNone   step = iota
	stepProbe       // try 加速, and go back to 普通 if it does not answer
	stepDirect      // change from 加速 to 普通
	stepRedial      // a new handshake on the route in use, at its latest address
)

// target is what a tunnel, or a switch of its route, dials.
type target struct {
	dest destination
	// paired: the route is 加速 and there is 普通 to fall back to. These are
	// both; the endpoint of the one that is not dialled may not be known.
	paired       bool
	fast, direct destination
	// fell has a code when dest is 普通 since 加速 has no address, and says
	// why.
	fell fault
}

// pairOf returns 加速 and 普通 if route is 加速 and list has both.
func pairOf(list []bundle.Endpoint, route string) (fast, direct bundle.Endpoint, ok bool) {
	if route != bundle.RouteAccelerated {
		return fast, direct, false
	}
	fast, okFast := find(list, bundle.RouteAccelerated)
	direct, okDirect := find(list, bundle.RouteDirect)
	return fast, direct, okFast && okDirect
}

// aimAt finds the address to dial for the route e of list. When e is 加速
// and has no address within joinTimeout, and there is 普通 with one, that is
// the target. known does for 普通 without a lookup, if it is a destination of
// that route. The fault is that of e.
func (c *controller) aimAt(ctx context.Context, list []bundle.Endpoint, e bundle.Endpoint, known destination, gateway, local netip.Addr) (target, fault) {
	fast, direct, ok := pairOf(list, e.Name)
	if !ok {
		dest, bad := c.locate(ctx, e, gateway, local, resolveTimeout)
		return target{dest: dest}, bad
	}
	t := target{paired: true, direct: destination{route: direct.Name, host: direct.Host}}
	// Both hosts are looked up at the same time, so that 普通 is ready when
	// the time for 加速 is up.
	var found chan destination
	switch {
	case known.route == direct.Name:
		t.direct = known
	case literal(direct.Host):
		t.direct, _ = c.locate(ctx, direct, gateway, local, joinTimeout)
	default:
		found = make(chan destination, 1)
		limited, cancel := context.WithCancel(ctx)
		defer cancel()
		c.tasks.Go(func() {
			dest, _ := c.locate(limited, direct, gateway, local, joinTimeout)
			found <- dest
		})
	}
	var bad fault
	t.fast, bad = c.locate(ctx, fast, gateway, local, joinTimeout)
	if bad.code == "" {
		select {
		case t.direct = <-found:
		default: // the join looks it up
		}
		t.dest = t.fast
		return t, fault{}
	}
	if bad.reason == "" {
		return target{}, bad
	}
	if found != nil {
		t.direct = <-found
	}
	switch {
	case ctx.Err() != nil:
		return target{}, unwanted
	case !t.direct.endpoint.IsValid():
		return target{}, bad
	}
	t.dest, t.fell = t.direct, bad
	return t, fault{}
}

// locate finds the destination of e within limit. With a fault it has no
// endpoint.
func (c *controller) locate(ctx context.Context, e bundle.Endpoint, gateway, local netip.Addr, limit time.Duration) (destination, fault) {
	dest := destination{route: e.Name, host: e.Host}
	addr, bad := c.address(ctx, e.Host, gateway, local, limit)
	if bad.code == "" {
		dest.endpoint = netip.AddrPortFrom(addr, bundle.WireGuardPort)
	}
	if !literal(e.Host) {
		dest.resolved = c.deps.Clock.Now()
	}
	return dest, bad
}

// ---- called with mu held ----

// joinBy gives inst, the current instance, the join for t, which d has
// dialled, in place of the one it has; none when t has no fallback.
func (c *controller) joinBy(inst *instance, t target, d *dial) {
	old := inst.join
	c.leave(inst)
	if !t.paired {
		return
	}
	j := &join{fast: leg{destination: t.fast}, direct: leg{destination: t.direct}, phase: control.AccelJoinJoining, dial: d}
	j.ctx, j.cancel = context.WithCancel(c.gen.ctx)
	if old != nil && !j.fast.endpoint.IsValid() {
		j.fast.endpoint = old.fast.endpoint // the latest one known
	}
	inst.join = j
	if t.fell.code != "" {
		c.fallBack(inst, t.fell.reason, t.fell.cause)
	} else if !j.direct.endpoint.IsValid() {
		c.lookUp(inst, &j.direct, "")
	}
}

// leave ends the join of inst.
func (c *controller) leave(inst *instance) {
	if j := inst.join; j != nil {
		j.cancel()
		j.beat.stop()
		inst.join = nil
	}
}

// commanded reports whether a route command waits for its turn.
func (c *controller) commanded() bool {
	for _, ch := range c.changes {
		if ch.done != nil {
			return true
		}
	}
	return false
}

// yield makes way for a route command: the operation of the join that is
// queued is void, and a probe that runs ends now. If the command is refused,
// the next beat goes on.
func (c *controller) yield() {
	if c.inst == nil || c.inst.join == nil {
		return
	}
	j := c.inst.join
	kept := c.changes[:0:0]
	for _, ch := range c.changes {
		if ch.join == nil {
			kept = append(kept, ch)
		} else {
			ch.join.queued = false
		}
	}
	c.changes = kept
	if j.stop != nil {
		close(j.stop)
		j.stop = nil
	}
}

// schedule sets the timer of the next beat: beatInterval from now, or the
// next deadline if that is sooner. A deadline that has passed does not
// count: what follows from it may have to wait for the slot.
func (c *controller) schedule() {
	if c.inst == nil || c.inst.join == nil {
		return
	}
	j, now := c.inst.join, c.deps.Clock.Now()
	at := now.Add(beatInterval)
	for _, d := range j.deadlines() {
		if d.After(now) && d.Before(at) {
			at = d
		}
	}
	if j.beat.running() && !at.Before(j.beatAt) {
		return
	}
	j.beat.stop()
	j.beatAt = at
	j.beat = c.after(at.Sub(now), c.onBeat)
}

// deadlines are the times at which something may be due.
func (j *join) deadlines() []time.Time {
	switch {
	case j.phase == control.AccelJoinJoined:
		return []time.Time{j.seen.Add(handshakeAge)}
	case !j.fallback:
		return []time.Time{j.dial.at.Add(joinTimeout)}
	}
	list := []time.Time{j.next, j.dial.at.Add(directRetry), j.seen.Add(handshakeAge)}
	if j.phase == control.AccelJoinFailed {
		return append(list, j.failed.Add(failedTime))
	}
	return append(list, j.began.Add(joinLimit))
}

// onBeat looks what is due. It reads the state of the tunnel unless 加速 is
// joined and its handshake recent.
func (c *controller) onBeat() {
	inst := c.inst
	if inst == nil || inst.join == nil {
		return
	}
	j := inst.join
	c.pace(inst)
	if j.reading || j.queued || j.acting || j.phase == control.AccelJoinJoined && c.nextStep(inst) == stepNone {
		return
	}
	j.reading = true
	d := j.dial
	c.tasks.Go(func() {
		s, err := inst.link.Stats()
		c.update(func() {
			j.reading = false
			if inst != c.inst || inst.join != j {
				return
			}
			// What was read during or before another dial says nothing
			// about this one.
			if err == nil && !j.acting && j.dial == d {
				c.observe(inst, s)
			}
			c.consider(inst)
		})
	})
}

// consider queues an operation if something is due.
func (c *controller) consider(inst *instance) {
	j := inst.join
	if j.queued || j.acting || c.commanded() || c.nextStep(inst) == stepNone {
		return
	}
	j.queued = true
	c.changes = append(c.changes, &change{inst: inst, join: j})
}

// observe takes in s, read on the route in use since its dial.
func (c *controller) observe(inst *instance, s tunnel.Stats) {
	c.greet(inst, s)
	j, at := inst.join, s.LastHandshake
	switch {
	case at.IsZero() || !j.dial.sent || at.Before(j.dial.from):
	case j.phase == control.AccelJoinJoined:
		j.seen = at
	case inst.dest.route == j.fast.route:
		if j.dial.answered(s) {
			j.phase, j.fallback, j.eager, j.seen = control.AccelJoinJoined, false, false, at
			// This address works: one that a lookup gave meanwhile is not
			// worth the session, unless a new one is due anyway.
			if !inst.rehandshake {
				j.fast.endpoint = inst.dest.endpoint
			}
			c.log.change(msgRouteJoined, "")
		}
	default:
		// The first handshake over 普通, or one after a gap: the network is
		// there again, and the Hub may register it now.
		back := j.seen.IsZero() || at.Sub(j.seen) > handshakeAge
		j.seen = at
		if back {
			c.restart(j)
		}
	}
}

// restart begins the quick phase of the probes.
func (c *controller) restart(j *join) {
	now := c.deps.Clock.Now()
	j.phase, j.began, j.next = control.AccelJoinJoining, now, now.Add(quickProbe)
}

// fallBack begins the fallback. The reason and the cause are for the log.
func (c *controller) fallBack(inst *instance, reason string, cs cause) {
	j := inst.join
	j.fallback, j.seen = true, time.Time{}
	c.restart(j)
	c.log.unlimited(slog.LevelWarn, msgRouteFallback, reason, cs)
	if !j.fast.endpoint.IsValid() {
		c.lookUp(inst, &j.fast, reasonProbe)
	}
}

// probeAfter is the first time to probe after now, in a quick phase that
// began then. The times do not depend on when the earlier probes ran.
func probeAfter(began, now time.Time) time.Time {
	every := quickProbe
	if now.Sub(began) >= quickPhase {
		every = slowProbe
	}
	return began.Add((now.Sub(began)/every + 1) * every)
}

// pace does what follows from the time alone during a fallback: probing has
// failed, or starts anew, and an address that is missing when it is needed
// is looked up.
func (c *controller) pace(inst *instance) {
	j, now := inst.join, c.deps.Clock.Now()
	if !j.fallback {
		return
	}
	switch {
	case j.phase == control.AccelJoinFailed && now.Sub(j.failed) >= failedTime:
		c.restart(j)
	case j.phase == control.AccelJoinJoining && now.Sub(j.began) >= joinLimit:
		j.phase, j.failed = control.AccelJoinFailed, now
		c.log.unlimited(slog.LevelWarn, msgRouteJoinFailed, "", cause{})
	}
	to := &j.fast
	if inst.dest.route == j.fast.route {
		to = &j.direct
	}
	if !now.Before(j.next) && !to.endpoint.IsValid() {
		j.eager, j.next = true, probeAfter(j.began, now)
		c.lookUp(inst, to, reasonProbe)
	}
}

// nextStep is what is due now. A handshake after a wake or a change of the
// network comes first. A probe comes before a handshake over 普通:
// the Hub drops an initiation within 50 ms of the one before it.
func (c *controller) nextStep(inst *instance) step {
	j, now := inst.join, c.deps.Clock.Now()
	due := j.eager || !now.Before(j.next)
	old := now.Sub(j.seen) >= handshakeAge
	switch {
	case inst.rehandshake:
		return stepRedial
	case j.phase == control.AccelJoinJoined:
		if old || j.fast.moved(inst.dest) {
			return stepRedial
		}
	case !j.fallback:
		if now.Sub(j.dial.at) >= joinTimeout {
			return stepDirect
		}
	case inst.dest.route == j.fast.route:
		if due && j.direct.endpoint.IsValid() {
			return stepDirect
		}
	case due && j.fast.endpoint.IsValid():
		return stepProbe
	case !j.dial.sent, j.direct.moved(inst.dest):
		return stepRedial
	case j.seen.Before(j.dial.from): // no handshake since
		if now.Sub(j.dial.at) >= directRetry {
			return stepRedial
		}
	case old:
		return stepRedial
	}
	return stepNone
}

// moved reports whether the latest address of l is not the one in use.
func (l *leg) moved(inUse destination) bool {
	return l.endpoint.IsValid() && l.endpoint != inUse.endpoint
}

// lookUp has the host of l, a leg of the join of inst, looked up, after the
// lookup that is running. why is the reason for the log.
func (c *controller) lookUp(inst *instance, l *leg, why string) {
	if literal(l.host) {
		return
	}
	if !l.wanted || !sudden(l.why) { // a wake that waits stays one
		l.why = why
	}
	l.wanted = true
	c.lookUpNext(inst)
}

// lookUpNext starts a lookup that is wanted, that of 普通 first, unless one
// is running. While 加速 is joined, only a wake or a change of the network
// can give it another address.
func (c *controller) lookUpNext(inst *instance) {
	j := inst.join
	l := &j.direct
	if !l.wanted {
		l = &j.fast
	}
	if j.looking || !l.wanted {
		return
	}
	j.looking, l.wanted = true, false
	l.resolved = c.deps.Clock.Now()
	if inst.dest.route == l.route {
		inst.dest.resolved = l.resolved
	}
	host, why := l.host, l.why
	c.tasks.Go(func() {
		addr, bad := c.address(j.ctx, host, inst.gateway, inst.local, joinTimeout)
		c.update(func() {
			j.looking = false
			if inst != c.inst || inst.join != j {
				return
			}
			if bad.code == "" {
				if l == &j.fast && j.phase == control.AccelJoinJoined && !sudden(why) {
					addr = l.endpoint.Addr()
				}
				l.endpoint = netip.AddrPortFrom(addr, bundle.WireGuardPort)
				if sudden(why) && l == j.inUse(inst) && l.moved(inst.dest) {
					inst.rehandshake = true
				}
			} else if bad.reason != "" {
				c.log.failed(slog.LevelWarn, msgRefreshFailed, bad.reason, bad.cause)
			}
			c.lookUpNext(inst)
			c.consider(inst)
		})
	})
}

// inUse is the leg of the route in use.
func (j *join) inUse(inst *instance) *leg {
	if inst.dest.route == j.fast.route {
		return &j.fast
	}
	return &j.direct
}

// rejoin handles a wake or a change of the network, as why says: a new
// handshake on the route in use, whose time runs anew on 加速, and during a
// fallback the quick phase of the probes again.
func (c *controller) rejoin(inst *instance, why string) {
	j := inst.join
	c.lookUp(inst, j.inUse(inst), why)
	if j.fallback {
		c.restart(j)
		c.lookUp(inst, &j.fast, why)
	}
	c.consider(inst)
}

// ---- operations ----

// advance runs the operation ch of a join: it reads the state of the tunnel
// again, and does what is due then, if anything still is.
func (c *controller) advance(ch *change) {
	inst, j := ch.inst, ch.join
	// Nothing else dials meanwhile, so that what is read is of this dial.
	s, err := inst.link.Stats()
	var (
		do    step
		to    destination
		inUse destination
		why   string
		old   bool
		again bool
		stop  chan struct{}
	)
	c.update(func() {
		if inst != c.inst || inst.join != j {
			return
		}
		if err == nil {
			c.observe(inst, s)
		}
		c.pace(inst)
		if c.commanded() {
			return
		}
		do, inUse = c.nextStep(inst), inst.dest
		switch do {
		case stepNone:
			return
		case stepProbe:
			to, stop = j.fast.destination, make(chan struct{})
			j.stop = stop
			c.lookUp(inst, &j.fast, reasonProbe) // for the next one
		case stepDirect:
			to = j.direct.destination
		case stepRedial:
			l := j.inUse(inst)
			to, why = l.destination, l.why
			again, inst.rehandshake = inst.rehandshake, false
			old = !again && !l.moved(inUse)
		}
		j.acting = true
		if do != stepRedial {
			j.eager = false
			if j.fallback {
				j.next = probeAfter(j.began, c.deps.Clock.Now())
			}
		}
	})
	switch do {
	case stepProbe:
		c.probe(inst, j, to, inUse, stop)
	case stepDirect:
		c.goDirect(inst, j, to)
	case stepRedial:
		c.redial(inst, j, to, inUse, old, again, why)
	}
}

// commitJoin runs f, in an update, if j is still the join of the current
// instance.
func (c *controller) commitJoin(inst *instance, j *join, f func()) {
	c.update(func() {
		if inst == c.inst && inst.join == j {
			f()
		}
	})
}

// handshake starts a handshake with the endpoint of l. That it could not be
// sent is in the log by an event of WireGuard, which tries again by itself.
func (c *controller) handshake(l link) (*dial, error) {
	at := c.deps.Clock.Now()
	baseline, err := l.Handshake()
	return &dial{from: at, at: at, baseline: baseline, sent: true}, err
}

// setEndpoint changes the endpoint of inst for its join.
func (c *controller) setEndpoint(inst *instance, to destination) bool {
	err := inst.link.SetEndpoint(to.endpoint)
	if err != nil {
		c.log.failed(slog.LevelWarn, msgRouteEndpointFailed, reasonApply, causeOf(err))
	}
	return err == nil
}

// probe tries 加速 at to for probeTime, and goes back to inUse, which is
// 普通, unless a handshake that it started completes. The status shows 普通
// until then.
func (c *controller) probe(inst *instance, j *join, to, inUse destination, stop chan struct{}) {
	if !c.setEndpoint(inst, to) {
		c.commitJoin(inst, j, func() { j.stop = nil })
		return
	}
	d, _ := c.handshake(inst.link)
	timer := c.deps.Clock.NewTimer(probeTime)
	defer timer.Stop()
	select {
	case <-timer.C():
	case <-stop:
	case <-inst.retired:
	}
	if isClosed(inst.retired) {
		return
	}
	interrupted := isClosed(stop)
	if !interrupted {
		if s, err := inst.link.Stats(); err == nil && d.answered(s) {
			c.commitJoin(inst, j, func() {
				inst.dest, j.dial, j.stop = to, d, nil
				c.observe(inst, s)
			})
			return
		}
	}
	if !c.setEndpoint(inst, inUse) {
		// 加速 may still answer, and that counts.
		c.commitJoin(inst, j, func() { inst.dest, j.dial, j.stop = to, d, nil })
		return
	}
	if interrupted {
		// The command that interrupted may start a handshake now. If it does
		// not, the next beat does.
		now := c.deps.Clock.Now()
		d = &dial{from: now, at: now}
	} else {
		d, _ = c.handshake(inst.link)
	}
	c.commitJoin(inst, j, func() { j.dial, j.stop = d, nil })
}

// goDirect changes from 加速 to 普通 at to, and begins the fallback unless it
// is one already. If the endpoint cannot be changed, or is not known, the
// fallback begins all the same, and tries again.
func (c *controller) goDirect(inst *instance, j *join, to destination) {
	known := to.endpoint.IsValid()
	var d *dial
	if known && c.setEndpoint(inst, to) {
		d, _ = c.handshake(inst.link)
	}
	c.commitJoin(inst, j, func() {
		if d != nil {
			inst.dest, j.dial = to, d
		}
		if !j.fallback {
			c.fallBack(inst, reasonNoHandshake, cause{})
		}
		if !known {
			j.eager = true
			c.lookUp(inst, &j.direct, reasonProbe)
		}
	})
}

// redial starts a new handshake on the route in use, at to, which is another
// address than that in use unless old is set: the handshake is too old, or
// did not complete. again: it is due after a wake or a change of the
// network, whether the address can be changed or not. On 加速 the time for it
// runs anew.
func (c *controller) redial(inst *instance, j *join, to, inUse destination, old, again bool, why string) {
	if to.endpoint != inUse.endpoint && !c.setEndpoint(inst, to) {
		// Not again before the next lookup.
		c.commitJoin(inst, j, func() { j.inUse(inst).endpoint = inUse.endpoint })
		if !again {
			return
		}
		to.endpoint = inUse.endpoint
	}
	d, _ := c.handshake(inst.link)
	c.commitJoin(inst, j, func() {
		if to.endpoint != inUse.endpoint {
			c.log.change(msgEndpointChanged, why)
		}
		inst.dest, j.dial = to, d
		if j.fallback {
			return
		}
		j.phase = control.AccelJoinJoining
		c.lookUp(inst, &j.direct, reasonProbe)
		if old {
			c.lookUp(inst, &j.fast, reasonStale)
		}
	})
}
