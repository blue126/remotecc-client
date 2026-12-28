package daemon

import (
	"context"
	"log/slog"
	"net/netip"
	"slices"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/tun"

	"github.com/blue126/remotecc-client/internal/core/bundle"
	"github.com/blue126/remotecc-client/internal/core/codes"
	"github.com/blue126/remotecc-client/internal/core/state"
	"github.com/blue126/remotecc-client/internal/core/tunnel"
	"github.com/blue126/remotecc-client/internal/core/update"
	"github.com/blue126/remotecc-client/internal/port"
)

const (
	// upBudget is how long up waits for a handshake.
	upBudget = 120 * time.Second
	// handshakeAge is how old a handshake may be to count.
	handshakeAge = 180 * time.Second
	// pollInterval is how often the handshake is read while up waits, and until
	// there is a first one.
	pollInterval = time.Second
	// retryDelay runs from a failure, or from the loss of the device, until
	// the next attempt. [ASSUMPTION]
	retryDelay = 5 * time.Second
	// resolveTimeout limits the resolution of a host.
	resolveTimeout = 10 * time.Second
	// watchInterval is how often the daemon looks whether the host of the
	// route has to be looked up again, while the tunnel is up on a route
	// whose host is a name. [ASSUMPTION]
	watchInterval = 10 * time.Second
	// resolveAge is how old the last lookup of the host has to be, along
	// with the handshake, before the watch looks it up again.
	resolveAge = handshakeAge
	// resubscribeDelay runs from a failure of the events of the network until
	// they are subscribed to again.
	resubscribeDelay = time.Minute
)

// link is the part of tunnel.Tunnel that the daemon uses.
type link interface {
	Stats() (tunnel.Stats, error)
	SetEndpoint(netip.AddrPort) error
	Handshake() (baseline uint64, err error)
	Done() <-chan struct{}
	Close() error
}

// upFunc brings up a tunnel, under the rules of tunnel.Up.
type upFunc func(tunnel.Config, tun.Device, port.NetConfig, port.Clock) (link, error)

func realUp(cfg tunnel.Config, dev tun.Device, nc port.NetConfig, clock port.Clock) (link, error) {
	t, err := tunnel.Up(cfg, dev, nc, clock)
	if err != nil {
		return nil, err // not a nil *Tunnel
	}
	return t, nil
}

// controller keeps the tunnel as it is meant to be.
//
// All of its state is behind mu, and changes in update. What can block runs
// in tasks: at most one operation on the interface at a time (an attempt to
// connect, a cleanup, or the trial run of an update), and reads, timers and
// watchers, which take part only by update. Who waits for a result waits on a
// channel, without mu.
type controller struct {
	ctx     context.Context // of Run
	deps    Deps
	log     *logger
	upFunc  upFunc
	store   *state.Store
	keyPath string

	tasks sync.WaitGroup

	mu      sync.Mutex
	stopped bool // no operation starts any more
	connect bool // what the tunnel is meant to be
	gen     *generation
	inst    *instance // nil without a tunnel

	busy    bool     // an operation is running
	running *attempt // the one that it is, if it is of this generation
	pending *attempt // the next one, waiting for the operation to end
	retry   *timer
	poll    *timer
	watch   *timer // of the host of the route
	waiters []*waiter
	changes []*change   // route operations that wait for the slot, in order
	trial   *trialRun   // the one that waits for the slot, nil without one
	round   *round      // of down, nil without one
	debris  []*leftover // what is left to clean up, of any generation

	// upsets counts what may make a connection work that did not before, or
	// the other way round: wakes, changes of the network, and route commands.
	// Two versions can be compared only while it stays the same.
	upsets int

	// problem is why there is no tunnel although there is to be one, as far
	// as the employee can do something about it: codes.RouteConflict, or
	// empty.
	problem codes.Code

	device    *deviceInfo // as of the last read of the device file
	autoCheck bool        // as read at start, then as set-auto-check wrote it
	stateDir  string      // the employee state directory, as of the last read of the state file

	// autoCheckWrite is held, without mu, by set-auto-check while it writes
	// auto_check to state.json and then sets autoCheck, so that autoCheck
	// ends up as the last write left it in state.json.
	autoCheckWrite sync.Mutex

	updater *update.Updater // nil without updates; set before anything runs
	// updates is the context of the checks for updates, and of installing
	// one. It ends with the daemon, not with the request that asked for one.
	updates context.Context
	// nextCheck is the timer of the next automatic check; not running while
	// they are off.
	nextCheck *timer

	// duty is what the record of an update asks of this version; set before
	// anything runs.
	duty update.Duty
	// end ends ctx, and with it the daemon; set before anything runs.
	// restarting says that it is to be restarted then, and leaving is the
	// timer until end.
	end        context.CancelFunc
	restarting bool
	leaving    *timer
}

// generation is the time between two changes by down, or the end.
type generation struct {
	ctx    context.Context
	cancel context.CancelFunc
}

// attempt is one try to connect.
type attempt struct{ gen *generation }

// instance is a tunnel that was published.
type instance struct {
	link      link
	device    deviceInfo
	endpoints []bundle.Endpoint
	ifname    string // of its interface
	// gateway and local are the inner addresses of the tunnel.
	gateway, local netip.Addr
	// route is the selected route, and dest where the packets go: another
	// route while the tunnel falls back from 加速. Both change in route
	// operations alone, but for dest.resolved.
	route string
	dest  destination
	// join is how far the tunnel is with 加速; nil when that is not the
	// selected route, or there is no 普通 to fall back to.
	join      *join
	handshake time.Time     // the latest one seen, zero before the first
	retired   chan struct{} // closed when it is not the current one any more
	reading   bool          // a poll is running
	greeted   bool          // its first handshake was seen
	checking  bool          // a read of the watch is running
	refresh   bool          // a refresh of its endpoint is queued
	// rehandshake: the computer woke or changed the network, or the address
	// of the Hub changed with that, and no handshake was started since.
	rehandshake bool
	// endLookup ends the lookup of the refresh or switch that runs; nil
	// without one.
	endLookup context.CancelFunc
	// Of the check whether another interface occupies the addresses: it
	// runs, it has to run again, and the timer for another try.
	checkingRoutes, checkRoutesAgain bool
	recheck                          *timer
}

// change is a route operation: a route command, a refresh of the endpoint of
// an instance, or a step of its join.
type change struct {
	// route is the name that the command asks for; empty for the others.
	route string
	// join is the join of inst to go on with, nil for the others.
	join *join
	// inst is the instance to refresh, and why the reason for the log.
	inst *instance
	why  string

	done chan struct{} // closed when code is final; nil without a command
	code codes.Code    // empty when the daemon stopped first
}

// waiter is an up that waits, a trial run or its aftermath, or a duty.
type waiter struct {
	deadline time.Time
	// patient: a failed attempt does not end the wait, as the next one may
	// work. If there is a problem at the deadline, that is the result.
	patient bool
	attempt *attempt   // the one it joined, if any
	failure codes.Code // of that attempt, once it has failed
	due     bool       // the timer of the deadline has fired
	final   bool       // the last read is running

	done chan struct{} // closed when code is final
	code codes.Code
}

// round is one cleanup that any number of downs wait for. clean is valid once
// done is closed.
type round struct {
	done  chan struct{}
	clean bool
}

// leftover is something to clean up.
type leftover struct {
	link   link   // closed again, if there is one
	ifname string // reset otherwise
	fresh  bool   // not tried yet
}

// clean returns the error, and what failed.
func (l *leftover) clean(nc port.NetConfig) (reason string, err error) {
	if l.link != nil {
		return reasonClose, l.link.Close()
	}
	return reasonReset, nc.Reset(l.ifname)
}

func newController(ctx context.Context, deps Deps, log *logger, up upFunc, store *state.Store, keyPath string, autoCheck bool) *controller {
	c := &controller{
		ctx: ctx, deps: deps, log: log, upFunc: up, store: store, keyPath: keyPath,
		connect: true, autoCheck: autoCheck,
	}
	c.gen = c.newGeneration()
	return c
}

func (c *controller) newGeneration() *generation {
	g := &generation{}
	g.ctx, g.cancel = context.WithCancel(c.ctx)
	return g
}

// update changes the state by f, and then does what follows from that.
func (c *controller) update(f func()) {
	c.mu.Lock()
	defer c.mu.Unlock()
	// What has happened already counts, whether its notice was first or not.
	if c.ctx.Err() != nil {
		c.halt()
	}
	if c.inst != nil && isClosed(c.inst.link.Done()) {
		c.lose()
	}
	f()
	c.settle()
	c.pump()
}

// start begins the first attempt to connect.
func (c *controller) start() {
	c.update(func() { c.request() })
}

// stop ends the current generation for good. An operation that is running
// goes on, but no other starts.
func (c *controller) stop() { c.update(c.halt) }

// close waits for all tasks after stop, and cleans up. It reports whether
// nothing is left.
func (c *controller) close() bool {
	c.tasks.Wait()
	c.cleanUp(context.Background(), true) // the tunnel
	return c.cleanUp(context.Background(), false)
}

// ---- called with mu held ----

// halt is stop.
func (c *controller) halt() {
	if c.stopped {
		return
	}
	c.stopped = true
	c.nextCheck.stop()
	c.leaving.stop()
	c.renew(reasonStopping)
	c.gen.cancel()
	for _, ch := range c.changes {
		if ch.done != nil {
			close(ch.done) // without a code
		}
	}
	c.changes = nil
}

// renew begins a generation. What is left of the old one is its operation,
// if one is running, and the duty to clean up. reason is for the log.
func (c *controller) renew(reason string) {
	c.gen.cancel()
	c.gen = c.newGeneration()
	for len(c.waiters) > 0 {
		c.commit(c.waiters[0], codes.TunnelDown)
	}
	c.running, c.pending = nil, nil
	if c.trial != nil {
		c.trial.end(errTrialEnded)
		c.trial = nil
	}
	c.retry.stop()
	c.problem = ""
	c.retire(reason)
}

// aim changes what the tunnel is meant to be.
func (c *controller) aim(connect bool) {
	if c.connect == connect {
		return
	}
	c.connect = connect
	reason := reasonDisconnect
	if connect {
		reason = reasonConnect
	}
	c.log.change(msgTarget, reason)
}

// greet logs the first handshake of inst, also when that is not the current
// instance any more.
func (c *controller) greet(inst *instance, s tunnel.Stats) {
	if s.LastHandshake.After(inst.handshake) {
		inst.handshake = s.LastHandshake
	}
	if inst.greeted || s.LastHandshake.IsZero() {
		return
	}
	inst.greeted = true
	c.log.handshake(s.LastHandshake)
}

// retire hands the instance over to the cleanup. reason is for the log.
func (c *controller) retire(reason string) {
	if c.inst == nil {
		return
	}
	c.log.change(msgTunnelDown, reason)
	close(c.inst.retired)
	c.inst.recheck.stop()
	c.inst.stopLookup() // the cleanup waits for the operation that runs it
	c.leave(c.inst)
	c.debris = append(c.debris, &leftover{link: c.inst.link, fresh: true})
	c.inst = nil
}

// lose is called when the device has shut down by itself.
func (c *controller) lose() {
	c.retire(reasonDeviceLost)
	c.retryLater()
}

func (c *controller) retryLater() {
	c.retry.stop()
	c.retry = c.after(retryDelay, func() { c.request() })
}

// request returns the attempt that is under way, or the next one, which
// starts as soon as it can.
func (c *controller) request() *attempt {
	if c.stopped {
		return nil
	}
	if c.running != nil {
		return c.running
	}
	if c.pending == nil {
		c.retry.stop()
		c.pending = &attempt{gen: c.gen}
	}
	return c.pending
}

// commit gives w its result and forgets it.
func (c *controller) commit(w *waiter, code codes.Code) {
	w.code = code
	close(w.done)
	c.waiters = slices.DeleteFunc(c.waiters, func(x *waiter) bool { return x == w })
}

// settle gives the waiters their results as far as they follow from the
// state, and polls for the others, and for the first handshake. A change of
// the generation and a handshake have done so by themselves, before.
func (c *controller) settle() {
	now := c.deps.Clock.Now()
	polling := false
	for _, w := range slices.Clone(c.waiters) {
		switch {
		case w.due || !now.Before(w.deadline):
			w.due = true
			if c.inst == nil {
				c.commit(w, c.missing(w))
			} else if !w.final {
				w.final = true
				c.lastRead(w)
			}
		case w.failure != "":
			c.commit(w, w.failure)
		default:
			polling = true
		}
	}
	switch {
	case c.inst == nil || !polling && c.inst.greeted:
		c.poll.stop()
	case !c.poll.running():
		c.poll = c.after(pollInterval, func() {
			// Without anyone who waits for more than the last read, this is
			// for the log alone.
			c.read(slices.ContainsFunc(c.waiters, func(w *waiter) bool { return !w.due }))
		})
	}
	switch {
	case c.inst == nil || literal(c.inst.dest.host):
		c.watch.stop()
	case !c.watch.running():
		c.watch = c.after(watchInterval, c.check)
	}
	c.schedule()
}

// read looks for a handshake of the current instance, for all waiters if
// waited.
func (c *controller) read(waited bool) {
	inst := c.inst
	if inst == nil || inst.reading {
		return
	}
	inst.reading = true
	c.stats(inst, waited, func() { inst.reading = false })
}

// lastRead does so for w, whose time is up.
func (c *controller) lastRead(w *waiter) {
	c.stats(c.inst, true, func() {
		if !slices.Contains(c.waiters, w) {
			return
		}
		code := codes.NoRecentHandshake
		if c.inst == nil {
			code = c.missing(w)
		}
		c.commit(w, code)
	})
}

// missing is the result of w when its time is up and there is no tunnel.
func (c *controller) missing(w *waiter) codes.Code {
	if w.patient && c.problem != "" {
		return c.problem
	}
	return codes.TunnelDown
}

// stats reads the state of inst, lets the log and, if waited, the waiters
// have the result, and then calls done. For the waiters, a result that is not
// of the current instance any more does not count. One that could not be read
// counts for nobody.
func (c *controller) stats(inst *instance, waited bool, done func()) {
	c.tasks.Go(func() {
		s, err := inst.link.Stats()
		c.update(func() {
			if err == nil {
				c.greet(inst, s)
			}
			if waited && err == nil && inst == c.inst && recent(c.deps.Clock.Now(), s.LastHandshake) {
				for len(c.waiters) > 0 {
					c.commit(c.waiters[0], codes.OK)
				}
			}
			done()
		})
	})
}

// recent reports whether a handshake counts. One in the future does.
func recent(now, handshake time.Time) bool {
	return !handshake.IsZero() && now.Sub(handshake) <= handshakeAge
}

// pump starts the next operation.
func (c *controller) pump() {
	if c.stopped || c.busy {
		return
	}
	if r := c.round; r != nil {
		if len(c.debris) > 0 {
			c.operate(func() {
				clean := c.cleanUp(context.Background(), false)
				c.update(func() {
					c.busy = false
					c.finish(r, clean)
				})
			})
			return
		}
		c.finish(r, true)
	}
	if t := c.trial; t != nil {
		c.trial = nil
		t.upsets = c.upsets
		c.retire(reasonTrial)
		if c.connect {
			c.request() // begins once the trial run has ended
		}
		c.operate(func() { c.runTrial(t) })
		return
	}
	for len(c.changes) > 0 {
		ch := c.changes[0]
		c.changes = c.changes[1:]
		if j := ch.join; j != nil {
			if ch.inst != c.inst || ch.inst.join != j {
				continue // void
			}
			c.operate(func() {
				c.advance(ch)
				c.update(func() { c.busy, j.queued, j.acting = false, false, false })
			})
			return
		}
		if ch.done != nil {
			c.upsets++
		} else {
			ch.inst.refresh = false
			if ch.inst != c.inst || ch.inst.join != nil {
				continue // not the current one any more, or its join looks it up
			}
			if !literal(ch.inst.dest.host) {
				// The next one counts from here, whatever becomes of this one.
				ch.inst.dest.resolved = c.deps.Clock.Now()
			}
		}
		// Whether the tunnel is up is decided here.
		inst, g := c.inst, c.gen
		c.operate(func() {
			code := c.apply(ch, inst, g)
			c.update(func() {
				c.busy = false
				if ch.done != nil {
					ch.code = code
					close(ch.done)
				}
			})
		})
		return
	}
	if a := c.pending; a != nil {
		c.running, c.pending = a, nil
		c.operate(func() { c.try(a) })
		return
	}
	if slices.ContainsFunc(c.debris, func(l *leftover) bool { return l.fresh }) {
		c.operate(func() {
			c.cleanUp(context.Background(), true)
			c.update(func() { c.busy = false })
		})
	}
}

// operate runs op as the operation. op has to reset busy at its end.
func (c *controller) operate(op func()) {
	c.busy = true
	c.tasks.Go(op)
}

func (c *controller) finish(r *round, clean bool) {
	r.clean = clean
	close(r.done)
	c.round = nil
}

// publish makes l the current instance.
func (c *controller) publish(o outcome) {
	inst := &instance{
		link: o.link, device: o.device, endpoints: o.endpoints, ifname: o.ifname,
		gateway: o.gateway, local: o.local, route: o.route, dest: o.target.dest,
		retired: make(chan struct{}),
	}
	c.inst, c.problem = inst, ""
	c.log.change(msgTunnelUp, "")
	c.joinBy(inst, o.target, o.first)
	if len(c.waiters) > 0 {
		c.read(true)
	}
	c.tasks.Go(func() {
		select {
		case <-inst.link.Done():
			c.update(func() {})
		case <-inst.retired:
		}
	})
}

// ---- operations ----

// try makes the attempt a.
func (c *controller) try(a *attempt) {
	o := c.build(a.gen)
	if f := o.fault; f.reason != "" {
		c.log.failed(slog.LevelWarn, msgConnectFailed, f.reason, f.cause)
	}
	if o.left != nil {
		c.log.cleanup(reasonReset, o.left)
	}
	stale := false
	c.update(func() {
		if o.left != nil {
			c.debris = append(c.debris, &leftover{ifname: o.left.Interface})
		}
		stale = a.gen != c.gen
		if stale && o.link != nil {
			return // it is still this operation that closes the tunnel
		}
		c.busy = false
		switch {
		case stale:
		case o.link != nil:
			c.running = nil
			c.publish(o)
		default:
			c.running = nil
			taken := o.fault.code == codes.RouteConflict
			if taken {
				c.problem = codes.RouteConflict
			}
			for _, w := range c.waiters {
				if !w.patient && (w.attempt == a || taken) {
					w.failure = o.fault.code
				}
			}
			c.retryLater()
		}
	})
	if !stale || o.link == nil {
		return
	}
	err := o.link.Close()
	if err != nil {
		c.log.cleanup(reasonClose, err)
	}
	c.update(func() {
		if err != nil {
			c.debris = append(c.debris, &leftover{link: o.link})
		}
		c.busy = false
	})
}

// cleanUp tries everything that is left once, or only what has not been
// tried yet. It stops early when ctx is done. It reports whether nothing is
// left. Only the operation may call it, or Run after the last one.
func (c *controller) cleanUp(ctx context.Context, freshOnly bool) bool {
	c.mu.Lock()
	list := slices.Clone(c.debris)
	c.mu.Unlock()
	for _, l := range list {
		if freshOnly && !l.fresh {
			continue
		}
		if ctx.Err() != nil {
			return false
		}
		reason, err := l.clean(c.deps.NetConfig)
		if err != nil {
			c.log.cleanup(reason, err)
		}
		c.mu.Lock()
		l.fresh = false
		if err == nil {
			c.debris = slices.DeleteFunc(c.debris, func(x *leftover) bool { return x == l })
		}
		c.mu.Unlock()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.debris) == 0
}

// ---- timers ----

// timer calls a function once. A nil timer is not running.
type timer struct {
	ended bool // it has fired or was stopped; behind mu
	quit  chan struct{}
}

// after runs f, in an update, once d has passed. mu is held.
func (c *controller) after(d time.Duration, f func()) *timer {
	t := &timer{quit: make(chan struct{})}
	pt := c.deps.Clock.NewTimer(d)
	c.tasks.Go(func() {
		select {
		case <-pt.C():
			c.update(func() {
				if !t.ended {
					t.ended = true
					f()
				}
			})
		case <-t.quit:
			pt.Stop()
		}
	})
	return t
}

// stop is called with mu held.
func (t *timer) stop() {
	if t != nil && !t.ended {
		t.ended = true
		close(t.quit)
	}
}

func (t *timer) running() bool { return t != nil && !t.ended }

func isClosed(ch <-chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}
