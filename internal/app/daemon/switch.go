package daemon

import (
	"log/slog"
	"time"

	"github.com/blue126/remotecc-client/internal/core/codes"
	"github.com/blue126/remotecc-client/internal/core/state"
	"github.com/blue126/remotecc-client/internal/core/update"
)

// What follows a switch to another version (AD-8). The new version checks
// that it connects, and otherwise returns to the previous one, which then
// finds out whether the new one was to blame. core/update keeps the record of
// it and changes current; the daemon has the tunnel, and restarts.

const (
	// checkBudget is how long a version has for a handshake after its start:
	// the new one to stay, and the previous one for the new one to be to
	// blame.
	checkBudget = 120 * time.Second
	// restartDelay runs from the end of apply-update until the daemon
	// restarts, so that the answer arrives.
	restartDelay = time.Second
)

// resume begins with what sw, the record of an update, asks of this version.
// Nothing runs yet. It reports whether the daemon has to restart instead of
// connecting, as it has returned to the previous version.
func (c *controller) resume(sw *state.Switch) bool {
	duty, err := c.updater.Resume(sw)
	if err != nil {
		c.log.failed(slog.LevelWarn, msgSwitchRecordFailed, "", causeOf(err))
	}
	if duty != update.DutyReturn {
		c.duty = duty
		return false
	}
	if sw.Phase == state.SwitchTrying {
		c.log.unlimited(slog.LevelWarn, msgSelfCheckFailed, reasonStarts, cause{})
	}
	return c.goBack(false)
}

// goBack returns to the previous version. It reports whether the daemon has
// to restart; otherwise this version stays.
func (c *controller) goBack(upset bool) bool {
	restart, err := c.updater.Return(upset)
	switch {
	case !restart:
		c.log.unlimited(slog.LevelError, msgRollbackFailed, "", causeOf(err))
		return false
	case err != nil:
		c.log.failed(slog.LevelWarn, msgSwitchRecordFailed, "", causeOf(err))
	}
	c.log.unlimited(slog.LevelWarn, msgRolledBack, "", cause{})
	return true
}

// beginDuty waits for a handshake of this version, which started at began,
// and draws the conclusion. It has to come before start. A down ends the wait,
// and so does the end of the daemon, after which the next start has the same
// duty again, unless that was to judge. A change of the network or the route
// counts from the start of the process.
func (c *controller) beginDuty(began time.Time) {
	duty := c.duty
	if duty == update.DutyNone {
		return
	}
	w := &waiter{deadline: began.Add(checkBudget), patient: true, done: make(chan struct{})}
	timer := c.deps.Clock.NewTimer(w.deadline.Sub(c.deps.Clock.Now()))
	var g *generation
	c.update(func() {
		g = c.gen
		c.waiters = append(c.waiters, w)
	})
	c.tasks.Go(func() {
		defer timer.Stop()
		code := c.await(c.ctx, w, timer)
		connected := code == codes.OK
		if connected == (duty == update.DutyJudge) {
			// The new version may be to blame, unless the network changed,
			// which is reported late.
			late := c.deps.Clock.NewTimer(upsetDelay)
			defer late.Stop()
			select {
			case <-late.C():
			case <-g.ctx.Done():
			}
		}
		conflict := code == codes.RouteConflict
		if duty == update.DutyCheck && !connected {
			code = c.look(g) // a handshake may have come since
			connected = code == codes.OK
			conflict = conflict || code == codes.RouteConflict
		}
		var stopped, ended, upset bool
		c.update(func() {
			// Another interface that holds the addresses is the fault of
			// neither version.
			stopped, ended, upset = c.stopped, g != c.gen, c.upsets != 0 || conflict
		})
		switch {
		case stopped:
		case duty == update.DutyJudge:
			c.judge(connected && !ended && !upset)
		default:
			c.conclude(connected, ended, upset)
		}
	})
}

// look returns the result of a wait in g that is over at once: OK if the
// current tunnel has a recent handshake.
func (c *controller) look(g *generation) codes.Code {
	w := &waiter{deadline: c.deps.Clock.Now(), patient: true, done: make(chan struct{})}
	timer := c.deps.Clock.NewTimer(0)
	defer timer.Stop()
	over := false
	c.update(func() {
		if over = c.stopped || g != c.gen; !over {
			c.waiters = append(c.waiters, w)
		}
	})
	if over {
		return codes.TunnelDown
	}
	return c.await(c.ctx, w, timer)
}

// conclude ends the self-check of this version.
func (c *controller) conclude(connected, ended, upset bool) {
	var err error
	switch {
	case connected:
		c.log.change(msgSelfCheckPassed, "")
		err = c.updater.Pass()
	case ended:
		c.log.change(msgSelfCheckEnded, reasonDisconnect)
		err = c.updater.Stay()
	default:
		c.log.unlimited(slog.LevelWarn, msgSelfCheckFailed, reasonNoHandshake, cause{})
		if c.goBack(upset) {
			c.restartIn(0)
		}
	}
	if err != nil {
		c.log.failed(slog.LevelWarn, msgSwitchRecordFailed, "", causeOf(err))
	}
}

// judge ends the judgement of the new version by the previous one.
func (c *controller) judge(guilty bool) {
	if !guilty {
		c.updater.Acquit()
		return
	}
	rejected, err := c.updater.Blame()
	switch {
	case err != nil:
		c.log.failed(slog.LevelWarn, msgRejectFailed, "", causeOf(err))
	case rejected:
		c.log.change(msgUpdateRejected, "")
	default:
		c.log.change(msgUpdateSuspected, "")
	}
}

// restartIn has the daemon end in d, and Run return ErrRestart. If the daemon
// ends before, that is all.
func (c *controller) restartIn(d time.Duration) {
	c.update(func() {
		switch {
		case c.stopped:
			return
		case d > 0:
			c.leaving = c.after(d, c.end)
		default:
			c.end()
		}
		c.restarting = true
	})
}

// restarts reports whether the daemon ends to be restarted.
func (c *controller) restarts() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.restarting
}
