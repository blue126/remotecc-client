package fake

import (
	"context"
	"sort"
	"sync"
	"time"

	"github.com/blue126/remotecc-client/internal/port"
)

var _ port.Clock = (*Clock)(nil)

// Clock is a manually advanced clock. Use NewClock to create one.
type Clock struct {
	mu     sync.Mutex
	now    time.Time
	timers []*Timer
	added  chan struct{} // closed when a timer is added; nil without waiters
}

// NewClock returns a clock reading start.
func NewClock(start time.Time) *Clock { return &Clock{now: start} }

// Now implements port.Clock.
func (c *Clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

// NewTimer implements port.Clock. A timer with d <= 0 fires immediately.
func (c *Clock) NewTimer(d time.Duration) port.Timer {
	c.mu.Lock()
	defer c.mu.Unlock()
	t := &Timer{clock: c, when: c.now.Add(d), ch: make(chan time.Time, 1)}
	if d <= 0 {
		t.fired = true
		t.ch <- c.now
		return t
	}
	c.timers = append(c.timers, t)
	if c.added != nil {
		close(c.added)
		c.added = nil
	}
	return t
}

// BlockUntil waits until at least n timers are pending, that is neither
// fired nor stopped. It returns the error of ctx if that does not happen
// before ctx is done.
func (c *Clock) BlockUntil(ctx context.Context, n int) error {
	for {
		c.mu.Lock()
		if len(c.timers) >= n {
			c.mu.Unlock()
			return nil
		}
		if c.added == nil {
			c.added = make(chan struct{})
		}
		added := c.added
		c.mu.Unlock()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-added:
		}
	}
}

// Advance moves the clock forward by d and fires every timer that is due,
// in deadline order. Each timer receives its own deadline.
func (c *Clock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
	var due, pending []*Timer
	for _, t := range c.timers {
		if t.when.After(c.now) {
			pending = append(pending, t)
		} else {
			due = append(due, t)
		}
	}
	c.timers = pending
	sort.SliceStable(due, func(i, j int) bool { return due[i].when.Before(due[j].when) })
	for _, t := range due {
		t.fired = true
		t.ch <- t.when
	}
}

// Sleep moves the clock by d, forward or back, while the timers stand still,
// as when the computer sleeps or the clock is set: each pending timer still
// has as long to go as before.
func (c *Clock) Sleep(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
	for _, t := range c.timers {
		t.when = t.when.Add(d)
	}
}

// Timer is the timer type returned by Clock.NewTimer.
type Timer struct {
	clock *Clock
	when  time.Time
	ch    chan time.Time
	fired bool
}

var _ port.Timer = (*Timer)(nil)

// C implements port.Timer.
func (t *Timer) C() <-chan time.Time { return t.ch }

// Stop implements port.Timer.
func (t *Timer) Stop() bool {
	c := t.clock
	c.mu.Lock()
	defer c.mu.Unlock()
	if t.fired {
		// Like time.Timer since Go 1.23: a fire time nobody has received yet
		// is discarded, so no stale value can be read after Stop returns.
		select {
		case <-t.ch:
			return true
		default:
			return false
		}
	}
	for i, p := range c.timers {
		if p == t {
			c.timers = append(c.timers[:i], c.timers[i+1:]...)
			return true
		}
	}
	return false
}
