package daemon

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"time"

	"github.com/blue126/remotecc-client/internal/core/codes"
	"github.com/blue126/remotecc-client/internal/core/control"
	"github.com/blue126/remotecc-client/internal/core/tunnel"
	"github.com/blue126/remotecc-client/internal/port"
)

// errStopping is the answer to what comes too late. Nobody receives it.
var errStopping = errors.New("daemon: stopping")

// up handles control.CmdUp: it wants the tunnel connected, and waits for a
// handshake.
//
// The end of ctx comes with the end of the daemon: a request lives longer
// than up waits.
func (c *controller) up(ctx context.Context, _ control.NoArgs) (control.Result, error) {
	w := &waiter{deadline: c.deps.Clock.Now().Add(upBudget), done: make(chan struct{})}
	timer := c.deps.Clock.NewTimer(upBudget)
	defer timer.Stop()
	c.update(func() {
		c.waiters = append(c.waiters, w)
		switch {
		case c.stopped:
			c.commit(w, codes.TunnelDown)
		case c.inst != nil:
			c.stats(c.inst, true, func() {})
		default:
			c.aim(true)
			w.attempt = c.request()
		}
	})
	return control.Result{Code: c.await(ctx, w, timer)}, nil
}

// await returns the result of w, whose deadline timer is for. When ctx ends
// first, that is TUNNEL_DOWN.
func (c *controller) await(ctx context.Context, w *waiter, timer port.Timer) codes.Code {
	select {
	case <-w.done:
	case <-timer.C():
		c.update(func() { w.due = true })
	case <-ctx.Done():
	}
	select {
	case <-w.done:
	case <-ctx.Done():
		c.update(func() {
			if !isClosed(w.done) {
				c.commit(w, codes.TunnelDown) // the daemon ends
			}
		})
	}
	return w.code
}

// down handles control.CmdDown: it wants the tunnel disconnected, and waits
// until it is.
func (c *controller) down(ctx context.Context, _ control.NoArgs) (control.Result, error) {
	var r *round
	c.update(func() {
		if c.stopped {
			return
		}
		c.aim(false)
		c.renew(reasonDisconnect)
		if c.round == nil {
			c.round = &round{done: make(chan struct{})}
		}
		r = c.round
	})
	if r == nil {
		return control.Result{}, errStopping
	}
	select {
	case <-r.done:
	case <-ctx.Done():
		if !isClosed(r.done) {
			return control.Result{}, ctx.Err()
		}
	}
	code := codes.OK
	if !r.clean {
		code = codes.InternalError
	}
	return control.Result{Code: code}, nil
}

// route handles control.CmdRoute: it selects a route of the current device,
// and changes the endpoint of the tunnel in place if it is up. It waits for
// the operation, which runs after the one that is running, and before what
// the join of 加速 has queued.
func (c *controller) route(ctx context.Context, args control.RouteArgs) (control.Result, error) {
	ch := &change{route: args.Name, done: make(chan struct{})}
	queued := false
	c.update(func() {
		if !c.stopped {
			c.yield()
			c.changes = append(c.changes, ch)
			queued = true
		}
	})
	if !queued {
		return control.Result{}, errStopping
	}
	select {
	case <-ch.done:
	case <-ctx.Done():
		if !isClosed(ch.done) {
			return control.Result{}, ctx.Err()
		}
	}
	if ch.code == "" {
		return control.Result{}, errStopping
	}
	return control.Result{Code: ch.code}, nil
}

// setAutoCheck handles control.CmdSetAutoCheck: it writes the switch to
// state.json, and status reports it from then on. When the write fails,
// both stay as they were. Turned on, the first automatic check is as long
// away as after a start; turned off, a check that runs goes on.
func (c *controller) setAutoCheck(_ context.Context, args control.AutoCheckArgs) (control.Result, error) {
	on := args.State == control.SwitchOn
	c.autoCheckWrite.Lock()
	defer c.autoCheckWrite.Unlock()
	if err := c.store.SetAutoCheck(on); err != nil { // writes nothing when unchanged
		c.log.failed(slog.LevelWarn, msgAutoCheckFailed, fileReason("state", err), causeOf(err))
		return control.Result{Code: codes.InternalError}, nil
	}
	changed := false
	c.update(func() {
		changed = c.autoCheck != on
		c.autoCheck = on
		if changed {
			c.scheduleCheck(firstCheck)
		}
	})
	if changed {
		reason := reasonOff
		if on {
			reason = reasonOn
		}
		c.log.change(msgAutoCheckChanged, reason)
	}
	return control.Result{Code: codes.OK}, nil
}

// status handles control.CmdStatus.
func (c *controller) status(ctx context.Context, _ control.NoArgs) (control.Result, error) {
	result := make(chan control.StatusData, 1)
	c.update(func() {
		inst := c.inst
		if inst == nil {
			result <- c.snapshot()
			return
		}
		c.tasks.Go(func() {
			s, err := inst.link.Stats()
			c.update(func() {
				if err == nil {
					c.greet(inst, s)
				}
				// Nothing of an earlier instance may be in the answer.
				data := c.snapshot()
				if inst == c.inst && err == nil {
					data.LastHandshake = handshakeText(s)
				}
				result <- data
			})
		})
	})
	var data control.StatusData
	select {
	case data = <-result:
	case <-ctx.Done():
		c.update(func() { data = c.snapshot() })
	}
	return control.Result{Code: codes.OK, Data: data}, nil
}

// snapshot is the status without a handshake. mu is held.
func (c *controller) snapshot() control.StatusData {
	data := control.StatusData{
		Version:          c.deps.Version,
		AutoCheck:        c.autoCheck,
		Tunnel:           control.TunnelStateDown,
		EmployeeStateDir: c.stateDir,
		AccelJoin:        control.AccelJoinNone,
	}
	if c.updater != nil {
		if v := c.updater.Pending(); v != "" {
			data.PendingUpdate = &v
		}
		if c.updater.RolledBack() {
			problem := codes.UpdateRolledBack
			data.UpdateProblem = &problem
		}
	}
	if c.problem != "" {
		problem := c.problem
		data.Problem = &problem
	}
	dev := c.device
	switch {
	case c.inst != nil:
		data.Tunnel = control.TunnelStateUp
		route, active := c.inst.route, c.inst.dest.route
		data.Route, data.RouteActive = &route, &active
		if j := c.inst.join; j != nil {
			data.AccelJoin = j.phase
		}
		dev = &c.inst.device
	case c.connect:
		data.Tunnel = control.TunnelStateConnecting
	}
	if dev != nil {
		// Copies: the answer is encoded after mu is released.
		d := *dev
		routes := slices.Clone(d.routes)
		data.DeviceID, data.VMHostname, data.TLSCertificateSHA256, data.DesktopURL = &d.id, &d.vmHostname, &d.leaf, &d.desktopURL
		data.Routes = &routes
	}
	return data
}

func handshakeText(s tunnel.Stats) *string {
	if s.LastHandshake.IsZero() {
		return nil
	}
	text := s.LastHandshake.UTC().Format(time.RFC3339)
	return &text
}
