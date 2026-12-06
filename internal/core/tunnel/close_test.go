package tunnel

import (
	"context"
	"errors"
	"os"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/blue126/remotecc-client/internal/port/fake"
	"github.com/blue126/remotecc-client/test/e2e/fakehub"
)

func TestClose(t *testing.T) {
	ctx := limit(t)
	for name, dropResponses := range map[string]bool{"after the self-check": false, "during the self-check": true} {
		t.Run(name, func(t *testing.T) {
			key := fakehub.NewKey(t)
			hub := fakehub.Start(t, fakehub.Options{Client: key.Public, DropResponses: dropResponses})
			dev, clock, log := newTestTUN(), newTestClock(), &journal{}
			dev.Called = logClose(log)
			tn, err := Up(hubConfig(key, hub), dev, &recorder{log: log}, clock)
			if err != nil {
				t.Fatal(err)
			}
			if dropResponses {
				if err := clock.BlockUntil(ctx, 1); err != nil {
					t.Fatal(err)
				}
			} else {
				waitHandshake(t, ctx, tn)
				result := make(chan error, 1)
				go func() { result <- tn.SelfCheck(ctx) }()
				for done := false; !done; {
					select {
					case err := <-result:
						if err != nil {
							t.Fatal(err)
						}
						done = true
					case <-time.After(5 * time.Millisecond):
						clock.Advance(pollInterval)
					}
				}
			}
			if err := closeTunnel(t, tn); err != nil {
				t.Fatalf("Close: %v", err)
			}
			if got := log.list(); len(got) != 3 || !slices.Equal(got[1:], []string{"Reset " + testInterface, "tun.Close"}) {
				t.Errorf("calls %q", got)
			}
			if !isClosed(tn.tracked) || !isClosed(tn.eng().Wait()) || !idle(clock) {
				t.Error("something is still running after Close")
			}
			if dev.Closes() != 1 || log.count("Reset "+testInterface) != 1 {
				t.Errorf("TUN closed %d times, calls %q", dev.Closes(), log.list())
			}
			if err := hub.ClientBind().Send(nil, nil); err == nil {
				t.Error("the bind is still open")
			}
			for range 2 {
				if err := closeTunnel(t, tn); err != nil {
					t.Errorf("repeated Close: %v", err)
				}
				if s, err := tn.Stats(); !errors.Is(err, ErrClosed) || s != (Stats{}) {
					t.Errorf("Stats = %+v, %v", s, err)
				}
			}
			want := ErrClosed
			if !dropResponses {
				want = nil // the result was there first
			}
			if err := tn.SelfCheck(ctx); !errors.Is(err, want) {
				t.Errorf("SelfCheck = %v, want %v", err, want)
			}
			if dev.Closes() != 1 || log.count("Reset "+testInterface) != 1 {
				t.Errorf("after repeated Close: TUN closed %d times, calls %q", dev.Closes(), log.list())
			}
		})
	}
}

func TestCloseCleanupFails(t *testing.T) {
	log := &journal{}
	nc := &recorder{log: log, onReset: func() error { return errInjected }}
	cfg := testConfig(t)
	bind := newStubBind()
	cfg.Bind = bind
	dev := newTestTUN()
	dev.Called = logClose(log)
	tn, err := Up(cfg, dev, nc, newTestClock())
	if err != nil {
		t.Fatal(err)
	}
	for i := range 3 {
		err := closeTunnel(t, tn)
		var cleanup *CleanupError
		if !errors.As(err, &cleanup) || cleanup.Interface != testInterface || errors.Is(err, errInjected) {
			t.Fatalf("Close = %v", err)
		}
		if n := log.count("Reset " + testInterface); n != i+1 {
			t.Errorf("%d resets after %d calls", n, i+1)
		}
		if _, err := tn.Stats(); !errors.Is(err, ErrClosed) {
			t.Errorf("Stats: %v", err)
		}
	}
	if len(nc.leftovers(testInterface)) == 0 {
		t.Error("nothing is left to clean up")
	}
	nc.onReset = nil
	for range 2 {
		if err := closeTunnel(t, tn); err != nil {
			t.Errorf("Close: %v", err)
		}
	}
	reset := "Reset " + testInterface
	if got := log.list(); len(got) == 0 || !slices.Equal(got[1:], []string{reset, "tun.Close", reset, reset, reset}) {
		t.Errorf("calls %q", got)
	}
	if n := log.count(reset); n != 4 || dev.Closes() != 1 {
		t.Errorf("%d resets, TUN closed %d times", n, dev.Closes())
	}
	if left := nc.leftovers(testInterface); len(left) != 0 {
		t.Errorf("left: %v", left)
	}
	cfg = testConfig(t)
	cfg.Bind = newStubBind()
	mustUp(t, cfg, newTestTUN(), nc, newTestClock())
}

// TestConcurrentClose lets many callers join an attempt, which fails, and
// then another one, which succeeds.
func TestConcurrentClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		log := &journal{}
		var result error
		release := make(chan struct{})
		nc := &recorder{log: log, onReset: func() error { <-release; return result }}
		eng := newStubEngine(func() (string, error) { return peerText(time.Time{}, 0, 0), nil })
		eng.log = &journal{}
		tn, err := up(testConfig(t), newTestTUN(), nc, newTestClock(), eng.make)
		if err != nil {
			t.Fatal(err)
		}
		round := func() []error {
			var callers sync.WaitGroup
			errs := make([]error, 8)
			for i := range errs {
				callers.Go(func() { errs[i] = tn.Close() })
			}
			synctest.Wait() // all of them have joined
			close(release)
			callers.Wait()
			release = make(chan struct{})
			return errs
		}

		result = errInjected
		for _, err := range round() {
			var cleanup *CleanupError
			if !errors.As(err, &cleanup) {
				t.Errorf("first attempt: %v", err)
			}
		}
		if n := log.count("Reset " + testInterface); n != 1 {
			t.Errorf("%d resets in the first attempt", n)
		}
		result = nil
		for _, err := range round() {
			if err != nil {
				t.Errorf("second attempt: %v", err)
			}
		}
		if err := tn.Close(); err != nil {
			t.Errorf("after success: %v", err)
		}
		if n := log.count("Reset " + testInterface); n != 2 || eng.log.count("Close") != 1 {
			t.Errorf("%d resets, device closed %d times", n, eng.log.count("Close"))
		}
	})
}

// TestConcurrentUse closes a real device from several goroutines while it
// fails by itself and is being read.
func TestConcurrentUse(t *testing.T) {
	ctx := limit(t)
	key := fakehub.NewKey(t)
	hub := fakehub.Start(t, fakehub.Options{Client: key.Public})
	dev, nc, clock := newTestTUN(), &fake.NetConfig{}, newTestClock()
	tn, err := Up(hubConfig(key, hub), dev, nc, clock)
	if err != nil {
		t.Fatal(err)
	}
	waitHandshake(t, ctx, tn)
	start := make(chan struct{})
	var all sync.WaitGroup
	run := func(f func()) { all.Go(func() { <-start; f() }) }
	run(func() { dev.Fail(os.ErrInvalid) })
	for range 4 {
		run(func() {
			if err := tn.Close(); err != nil {
				t.Errorf("Close: %v", err)
			}
		})
		run(func() {
			if _, err := tn.Stats(); err != nil && !errors.Is(err, ErrClosed) && !errors.Is(err, ErrDeviceLost) {
				t.Errorf("Stats: %v", err)
			}
		})
		run(func() {
			// The handshake may have been seen before any of this.
			if err := tn.SelfCheck(ctx); err != nil && !errors.Is(err, ErrClosed) && !errors.Is(err, ErrDeviceLost) {
				t.Errorf("SelfCheck: %v", err)
			}
		})
	}
	close(start)
	done := make(chan struct{})
	go func() { all.Wait(); close(done) }()
	await(t, ctx, done, "all calls return")
	if dev.Closes() != 1 || nc.Resets != 1 || !idle(clock) {
		t.Errorf("TUN closed %d times, %d resets", dev.Closes(), nc.Resets)
	}
	if err := tn.SelfCheck(canceled()); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled SelfCheck: %v", err)
	}
}

func canceled() context.Context {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	return ctx
}

// logClose records when a TUN is closed.
func logClose(log *journal) func(method string) {
	return func(method string) {
		if method == "Close" {
			log.add("tun.Close")
		}
	}
}

func TestDone(t *testing.T) {
	for name, end := range map[string]func(*Tunnel, *fakehub.TUN) error{
		"closed": func(tn *Tunnel, _ *fakehub.TUN) error { return tn.Close() },
		"lost":   func(_ *Tunnel, dev *fakehub.TUN) error { dev.Fail(os.ErrInvalid); return nil },
	} {
		t.Run(name, func(t *testing.T) {
			ctx := limit(t)
			cfg := testConfig(t)
			cfg.Bind = newStubBind()
			dev, nc := newTestTUN(), &fake.NetConfig{}
			tn := mustUp(t, cfg, dev, nc, newTestClock())
			if isClosed(tn.Done()) {
				t.Error("done from the start")
			}
			if err := end(tn, dev); err != nil {
				t.Fatal(err)
			}
			await(t, ctx, tn.Done(), "the device is gone")
			// Closing a device that is gone still resets the interface.
			if err := closeTunnel(t, tn); err != nil || nc.Resets != 1 || dev.Closes() != 1 {
				t.Errorf("Close: %v; %d resets, TUN closed %d times", err, nc.Resets, dev.Closes())
			}
		})
	}
}
