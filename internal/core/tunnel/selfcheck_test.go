package tunnel

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/blue126/remotecc-client/internal/port/fake"
)

// checkRig is a tunnel on a scripted device. It is used inside a synctest
// bubble: after synctest.Wait the tracking goroutine is in a read that the
// test blocks, waits for a timer, or is gone.
type checkRig struct {
	t     *testing.T
	clock *fake.Clock
	start time.Time
	eng   *stubEngine
	tn    *Tunnel
	nc    *recorder
	// read is the result of the next reads. It runs on the goroutine of
	// the reader.
	read func() (string, error)
}

func newCheckRig(t *testing.T, read func(*checkRig) (string, error)) *checkRig {
	t.Helper()
	r := &checkRig{t: t, start: time.Now(), nc: &recorder{}}
	r.clock = fake.NewClock(r.start)
	r.read = func() (string, error) { return read(r) }
	r.eng = newStubEngine(func() (string, error) { return r.read() })
	var err error
	r.tn, err = up(testConfig(t), newTestTUN(), r.nc, r.clock, r.eng.make)
	if err != nil {
		t.Fatal(err)
	}
	synctest.Wait()
	return r
}

// after is the wall time that long after the start.
func (r *checkRig) after(d time.Duration) time.Time { return r.start.Add(d).Round(0) }

// handshakeAt makes reads return a handshake at that time after the start.
func (r *checkRig) handshakeAt(d time.Duration) (string, error) {
	return peerText(r.after(d), 1, 1), nil
}

// to advances the clock to that time after the start.
func (r *checkRig) to(d time.Duration) {
	r.t.Helper()
	r.clock.Advance(r.start.Add(d).Sub(r.clock.Now()))
	synctest.Wait()
}

// waiting checks that there is no result yet.
func (r *checkRig) waiting() {
	r.t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	result := make(chan error, 1)
	go func() { result <- r.tn.SelfCheck(ctx) }()
	synctest.Wait()
	select {
	case err := <-result:
		r.t.Fatalf("SelfCheck = %v, want it to wait", err)
	default:
	}
	cancel()
	if err := <-result; !errors.Is(err, context.Canceled) {
		r.t.Fatalf("cancelled SelfCheck = %v", err)
	}
}

// result checks the result, that it is there already, and that it stays.
func (r *checkRig) result(want error) {
	r.t.Helper()
	if !isClosed(r.tn.settled) {
		r.t.Fatal("no result")
	}
	for _, change := range []func(){
		func() {},
		func() { r.read = func() (string, error) { return r.handshakeAt(time.Second) } },
		func() { r.read = func() (string, error) { return "", errInjected } },
		func() { r.clock.Advance(time.Hour) },
		func() { r.eng.lose() },
		func() { _ = r.tn.Close() },
	} {
		change()
		synctest.Wait()
		if err := r.tn.SelfCheck(context.Background()); !errors.Is(err, want) || (want == nil) != (err == nil) {
			r.t.Fatalf("SelfCheck = %v, want %v", err, want)
		}
	}
	if !idle(r.clock) {
		r.t.Error("a timer is pending")
	}
}

func noHandshake(*checkRig) (string, error) { return peerText(time.Time{}, 0, 148), nil }

func TestSelfCheckSucceedsAtOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		// A handshake may complete just before the start is taken.
		r := newCheckRig(t, func(r *checkRig) (string, error) { return r.handshakeAt(-time.Millisecond) })
		r.result(nil)
	})
}

func TestSelfCheckPolls(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newCheckRig(t, noHandshake)
		r.to(199 * time.Millisecond)
		r.read = func() (string, error) { return r.handshakeAt(150 * time.Millisecond) }
		r.waiting()
		r.to(200 * time.Millisecond)
		r.result(nil)
	})
}

func TestSelfCheckWindow(t *testing.T) {
	const last = selfCheckWindow - time.Millisecond
	t.Run("never", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			r := newCheckRig(t, noHandshake)
			r.to(last)
			r.waiting()
			r.to(selfCheckWindow)
			r.result(ErrNoHandshake)
		})
	})
	t.Run("in the last millisecond", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			r := newCheckRig(t, noHandshake)
			r.read = func() (string, error) { return r.handshakeAt(last) }
			r.to(last)
			r.result(nil)
		})
	})
	// Only a step of the wall clock can put such a time on a handshake that
	// was seen in time.
	for name, at := range map[string]time.Duration{"at the deadline": selfCheckWindow, "after the deadline": time.Hour} {
		t.Run("seen in time, dated "+name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := newCheckRig(t, noHandshake)
				r.read = func() (string, error) { return r.handshakeAt(at) }
				r.to(selfCheckWindow - time.Millisecond)
				r.result(nil)
			})
		})
	}
	for name, tc := range map[string]struct {
		at   time.Duration
		want error
	}{
		"late read of a handshake in time": {last, nil},
		"handshake at the deadline":        {selfCheckWindow, ErrNoHandshake},
		"handshake after the deadline":     {125 * time.Second, ErrNoHandshake},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := newCheckRig(t, noHandshake)
				r.read = func() (string, error) { return r.handshakeAt(tc.at) }
				r.to(130 * time.Second)
				r.result(tc.want)
			})
		})
	}
}

// TestSelfCheckReadReturns lets a read of a handshake that is dated at the
// deadline return just before the deadline, and at it.
func TestSelfCheckReadReturns(t *testing.T) {
	for _, tc := range []struct {
		returned time.Duration
		success  bool
	}{{selfCheckWindow - time.Nanosecond, true}, {selfCheckWindow, false}} {
		synctest.Test(t, func(t *testing.T) {
			r := newCheckRig(t, noHandshake)
			release := make(chan struct{})
			r.read = func() (string, error) {
				<-release
				return r.handshakeAt(selfCheckWindow)
			}
			r.to(selfCheckWindow - time.Millisecond) // the read starts
			r.to(tc.returned)
			close(release)
			synctest.Wait()
			if tc.success {
				r.result(nil)
				return
			}
			r.waiting()
			r.clock.Advance(time.Millisecond)
			synctest.Wait()
			r.result(ErrNoHandshake)
		})
	}
}

// TestDeadlineIsMonotonic: steps of the wall clock must not move the
// deadline.
func TestDeadlineIsMonotonic(t *testing.T) {
	start := time.Now()
	if start == start.Round(0) {
		t.Fatal("the clock has no monotonic reading")
	}
	cfg := testConfig(t)
	cfg.Bind = newStubBind()
	tn := mustUp(t, cfg, newTestTUN(), &recorder{}, fake.NewClock(start))
	if want := start.Add(selfCheckWindow); tn.deadline != want { // == compares both readings
		t.Errorf("deadline %v, want %v", tn.deadline, want)
	}
}

// TestSelfCheckReadAcrossDeadline starts a read before the deadline that
// returns after it.
func TestSelfCheckReadAcrossDeadline(t *testing.T) {
	for name, tc := range map[string]struct {
		crossing, next func(*checkRig) (string, error)
		want           error
		final          bool // whether the crossing read decides
	}{
		"handshake in time":       {func(r *checkRig) (string, error) { return r.handshakeAt(time.Minute) }, noHandshake, nil, true},
		"none, none":              {noHandshake, noHandshake, ErrNoHandshake, false},
		"none, then one in time":  {noHandshake, func(r *checkRig) (string, error) { return r.handshakeAt(time.Minute) }, nil, false},
		"late one":                {func(r *checkRig) (string, error) { return r.handshakeAt(selfCheckWindow) }, noHandshake, ErrNoHandshake, false},
		"error, then one in time": {func(*checkRig) (string, error) { return "", errInjected }, func(r *checkRig) (string, error) { return r.handshakeAt(time.Minute) }, nil, false},
		"error, error":            {func(*checkRig) (string, error) { return "", errInjected }, func(*checkRig) (string, error) { return "", errInjected }, ErrStats, false},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := newCheckRig(t, noHandshake)
				release := make(chan struct{})
				r.read = func() (string, error) {
					<-release
					return tc.crossing(r)
				}
				r.to(selfCheckWindow - time.Millisecond) // the read starts
				r.to(selfCheckWindow + time.Second)
				r.waiting()
				close(release)
				synctest.Wait()
				if !tc.final {
					r.waiting()
					r.read = func() (string, error) { return tc.next(r) }
					r.clock.Advance(time.Millisecond)
					synctest.Wait()
				}
				r.result(tc.want)
			})
		})
	}
}

func TestSelfCheckReadErrors(t *testing.T) {
	for name, bad := range map[string]func() (string, error){
		"read":  func() (string, error) { return peerText(time.Now(), 1, 1), errInjected },
		"parse": func() (string, error) { return "junk", nil },
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := newCheckRig(t, func(*checkRig) (string, error) { return bad() })
				r.to(selfCheckWindow - time.Millisecond)
				r.waiting()
				r.to(selfCheckWindow)
				r.result(ErrStats)
			})
			synctest.Test(t, func(t *testing.T) {
				r := newCheckRig(t, func(*checkRig) (string, error) { return bad() })
				r.read = func() (string, error) { return noHandshake(r) }
				r.to(selfCheckWindow)
				r.result(ErrNoHandshake)
			})
		})
	}
}

func TestSelfCheckDeviceLost(t *testing.T) {
	t.Run("between reads", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			r := newCheckRig(t, noHandshake)
			r.read = func() (string, error) { return "", nil } // no peer any more
			r.eng.lose()
			synctest.Wait()
			r.result(ErrDeviceLost)
		})
	})
	for name, read := range map[string]func(*checkRig) (string, error){
		"handshake": func(r *checkRig) (string, error) { return r.handshakeAt(time.Second) },
		"none":      noHandshake,
		"error":     func(*checkRig) (string, error) { return "", errInjected },
	} {
		t.Run("during a read with "+name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := newCheckRig(t, noHandshake)
				r.read = func() (string, error) {
					r.eng.lose()
					return read(r)
				}
				r.to(selfCheckWindow)
				r.result(ErrDeviceLost)
			})
		})
	}
}

// TestSelfCheckClose closes the tunnel while a read is in flight whose
// result would be final.
func TestSelfCheckClose(t *testing.T) {
	for name, read := range map[string]func(*checkRig) (string, error){
		"handshake": func(r *checkRig) (string, error) { return r.handshakeAt(time.Second) },
		"none":      noHandshake,
		"error":     func(*checkRig) (string, error) { return "", errInjected },
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := newCheckRig(t, noHandshake)
				release := make(chan struct{})
				r.read = func() (string, error) {
					<-release
					return read(r)
				}
				r.to(selfCheckWindow)
				check := make(chan error, 1)
				go func() { check <- r.tn.SelfCheck(context.Background()) }()
				closed := make(chan error, 1)
				go func() { closed <- r.tn.Close() }()
				synctest.Wait()
				select {
				case <-closed:
					t.Fatal("Close returned while the tracking goroutine was in a read")
				default:
				}
				close(release)
				if err := <-closed; err != nil {
					t.Errorf("Close: %v", err)
				}
				if err := <-check; !errors.Is(err, ErrClosed) {
					t.Errorf("waiting SelfCheck = %v", err)
				}
				if isClosed(r.tn.settled) {
					t.Error("a result was published after Close")
				}
				if err := r.tn.SelfCheck(context.Background()); !errors.Is(err, ErrClosed) {
					t.Errorf("SelfCheck = %v", err)
				}
				if !idle(r.clock) {
					t.Error("a timer is pending")
				}
			})
		})
	}
}

// TestSelfCheckWaiters cancels one of two waiters.
func TestSelfCheckWaiters(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newCheckRig(t, noHandshake)
		cancelled, cancel := context.WithCancel(context.Background())
		results := make([]chan error, 2)
		for i, ctx := range []context.Context{cancelled, context.Background()} {
			results[i] = make(chan error, 1)
			go func() { results[i] <- r.tn.SelfCheck(ctx) }()
		}
		synctest.Wait()
		cancel()
		if err := <-results[0]; !errors.Is(err, context.Canceled) {
			t.Errorf("cancelled: %v", err)
		}
		synctest.Wait()
		select {
		case err := <-results[1]:
			t.Fatalf("the other one: %v", err)
		default:
		}
		r.read = func() (string, error) { return r.handshakeAt(time.Second) }
		r.to(2 * time.Second)
		if err := <-results[1]; err != nil {
			t.Errorf("the other one: %v", err)
		}
		r.result(nil)
	})
}

// slowContext is done as soon as its channel is, and lets the test act
// between the wake-up of a waiter and its look at the context.
type slowContext struct {
	context.Context
	done   chan struct{}
	onErr  func()
	failed error
}

func (c *slowContext) Done() <-chan struct{} { return c.done }
func (c *slowContext) Err() error            { c.onErr(); return c.failed }

// TestSelfCheckOrder wakes a waiter by one event, lets others happen before
// it looks, and checks which of them it reports. Of the orders of all three
// events, those with the result after the close cannot occur: a closed
// tunnel publishes no result. The last case tries.
func TestSelfCheckOrder(t *testing.T) {
	const cancelled, settled, closed = "cancelled", "settled", "closed"
	for _, tc := range []struct {
		wake string
		then []string
		want error
	}{
		{cancelled, nil, context.Canceled},
		{cancelled, []string{settled}, context.Canceled},
		{cancelled, []string{closed}, context.Canceled},
		{cancelled, []string{settled, closed}, context.Canceled},
		{settled, nil, ErrNoHandshake},
		{settled, []string{cancelled}, context.Canceled},
		{settled, []string{closed}, ErrNoHandshake},
		{settled, []string{closed, cancelled}, context.Canceled},
		{settled, []string{cancelled, closed}, context.Canceled},
		{closed, nil, ErrClosed},
		{closed, []string{cancelled}, context.Canceled},
		{closed, []string{settled}, ErrClosed}, // has no effect any more
	} {
		synctest.Test(t, func(t *testing.T) {
			r := newCheckRig(t, noHandshake)
			ctx := &slowContext{Context: context.Background(), done: make(chan struct{})}
			act := map[string]func(){
				cancelled: func() { ctx.failed = context.Canceled; close(ctx.done) },
				settled:   func() { r.clock.Advance(selfCheckWindow) },
				closed:    func() { _ = r.tn.Close() },
			}
			woken, proceed := make(chan struct{}), make(chan struct{})
			ctx.onErr = func() { close(woken); <-proceed }
			result := make(chan error, 1)
			go func() { result <- r.tn.SelfCheck(ctx) }()
			synctest.Wait()
			act[tc.wake]()
			<-woken
			for _, e := range tc.then {
				act[e]()
				synctest.Wait()
			}
			close(proceed)
			if err := <-result; !errors.Is(err, tc.want) {
				t.Errorf("%s then %v: %v, want %v", tc.wake, tc.then, err, tc.want)
			}
			_ = r.tn.Close()
		})
	}
}
