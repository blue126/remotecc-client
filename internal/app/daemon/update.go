package daemon

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/blue126/remotecc-client/internal/core/codes"
	"github.com/blue126/remotecc-client/internal/core/control"
	"github.com/blue126/remotecc-client/internal/core/update"
)

const (
	// firstCheck is how long after the start, or after automatic checks were
	// turned on, the first automatic check for updates is.
	firstCheck = 5 * time.Minute
	// checkInterval is how long after an automatic check the next one is.
	checkInterval = 6 * time.Hour
	// checkStep is the longest that a timer for the next check runs. Timers
	// stand still while the computer sleeps, so the time is compared with
	// the wall clock this often.
	checkStep = 5 * time.Minute
)

// startUpdates looks at what an earlier run downloaded, and begins with the
// automatic checks if they are on. The tunnel waits for neither. ctx has to
// end before close.
func (c *controller) startUpdates(ctx context.Context) {
	if c.updater == nil {
		return
	}
	c.update(func() {
		c.updates = ctx
		c.scheduleCheck(firstCheck)
	})
	c.tasks.Go(func() {
		if err := c.updater.Load(); err != nil {
			c.log.failed(slog.LevelWarn, msgUpdateDiscarded, updateReason(err), causeOf(err))
		}
	})
}

// scheduleCheck sets the next automatic check to be in d, or none while they
// are off. mu is held.
func (c *controller) scheduleCheck(d time.Duration) {
	c.nextCheck.stop()
	if c.updater == nil || c.stopped || !c.autoCheck {
		return
	}
	// Without the monotonic reading, which leaves out sleep.
	c.awaitCheck(c.deps.Clock.Now().Round(0).Add(d), d)
}

// awaitCheck begins the automatic check once the wall clock has reached due,
// which was d away when it was set. mu is held.
func (c *controller) awaitCheck(due time.Time, d time.Duration) {
	left := due.Sub(c.deps.Clock.Now())
	switch {
	case left <= 0:
		// First, so that a slow download does not put off the next one.
		c.scheduleCheck(checkInterval)
		c.beginCheck()
		return
	case left > d: // the clock was set back
		c.scheduleCheck(d)
		return
	}
	c.nextCheck = c.after(min(left, checkStep), func() { c.awaitCheck(due, d) })
}

// beginCheck checks for updates once. The result arrives at the channel.
// While another check is running, that is UPDATE_BUSY at once.
func (c *controller) beginCheck() <-chan codes.Code {
	result := make(chan codes.Code, 1)
	c.tasks.Go(func() { result <- c.runCheck() })
	return result
}

func (c *controller) runCheck() codes.Code {
	before := c.updater.Pending()
	err := c.updater.Check(c.updates)
	if err == nil {
		c.log.info(msgUpdateChecked, "")
		if v := c.updater.Pending(); v != "" && v != before {
			c.log.info(msgUpdateStaged, "")
		}
		return codes.OK
	}
	return c.updateFailed(msgUpdateFailed, err)
}

// updateFailed logs err, of the Updater, as msg, and returns its code.
func (c *controller) updateFailed(msg string, err error) codes.Code {
	code := codes.InternalError
	var e *update.Error
	if errors.As(err, &e) {
		code = e.Code
	}
	if code != codes.UpdateBusy && c.updates.Err() == nil { // else the daemon ends
		c.log.failed(slog.LevelWarn, msg, updateReason(err), resolveCause(err))
	}
	return code
}

// checkUpdate handles control.CmdCheckUpdate: it checks for updates once,
// whether automatic checks are on or not, and waits for the result. When the
// request ends before that, the check goes on, and status shows what comes of
// it.
func (c *controller) checkUpdate(ctx context.Context, _ control.NoArgs) (control.Result, error) {
	return c.answer(ctx, c.beginCheck()), nil
}

// applyUpdate handles control.CmdApplyUpdate: it checks the pending update
// again, has it try to connect in place of this version, and connects again.
// If the new version could connect, it takes the place of this one: the answer
// is OK, and soon after it the daemon restarts.
//
// It waits for the result, for which the employee need not be connected. When
// the request ends before that, it goes on, and the log and status show what
// comes of it.
func (c *controller) applyUpdate(ctx context.Context, _ control.NoArgs) (control.Result, error) {
	// From here on a down ends it, also while the files are checked.
	var g *generation
	c.update(func() { g = c.gen })
	try := func(_ context.Context, program, version string) error { return c.tryUpdate(g, program, version) }
	result := make(chan codes.Code, 1)
	c.tasks.Go(func() {
		if err := c.updater.Apply(c.updates, try); err != nil {
			result <- c.updateFailed(msgApplyFailed, err)
			return
		}
		c.log.change(msgUpdateSwitched, "")
		result <- codes.OK
		c.restartIn(restartDelay)
	})
	return c.answer(ctx, result), nil
}

// answer waits for the result of a task of the Updater, which goes on when
// ctx, that of the request, ends before.
func (c *controller) answer(ctx context.Context, result <-chan codes.Code) control.Result {
	select {
	case code := <-result:
		return control.Result{Code: code}
	case <-ctx.Done():
	}
	select {
	case code := <-result:
		return control.Result{Code: code}
	default:
	}
	if c.ctx.Err() != nil { // the daemon ends, and the task with it
		return control.Result{Code: <-result}
	}
	return control.Result{Code: codes.UpdateBusy}
}
