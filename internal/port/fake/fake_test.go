package fake

import (
	"context"
	"errors"
	"io/fs"
	"net/netip"
	"testing"
	"time"

	"github.com/blue126/remotecc-client/internal/port"
)

func TestClockAdvanceFiresDueTimers(t *testing.T) {
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	c := NewClock(start)
	t1 := c.NewTimer(time.Second)
	t2 := c.NewTimer(time.Minute)
	t3 := c.NewTimer(2 * time.Second)
	if !t3.Stop() {
		t.Fatal("Stop on pending timer = false")
	}
	c.Advance(time.Second)
	select {
	case got := <-t1.C():
		if !got.Equal(start.Add(time.Second)) {
			t.Errorf("fired at %v", got)
		}
	default:
		t.Fatal("t1 did not fire")
	}
	select {
	case <-t2.C():
		t.Fatal("t2 fired early")
	default:
	}
	c.Advance(time.Hour)
	select {
	case <-t3.C():
		t.Fatal("stopped timer fired")
	default:
	}
	if t1.Stop() {
		t.Error("Stop on fired timer = true")
	}
	if got := c.Now(); !got.Equal(start.Add(time.Hour + time.Second)) {
		t.Errorf("Now = %v", got)
	}
	select {
	case got := <-t2.C():
		if !got.Equal(start.Add(time.Minute)) {
			t.Errorf("t2 fired with %v, want its deadline", got)
		}
	default:
		t.Fatal("t2 did not fire")
	}
}

func TestClockTimersReceiveOwnDeadline(t *testing.T) {
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	c := NewClock(start)
	late := c.NewTimer(3 * time.Second) // created first, due last
	early := c.NewTimer(2 * time.Second)
	c.Advance(10 * time.Second)
	if got := <-early.C(); !got.Equal(start.Add(2 * time.Second)) {
		t.Errorf("early fired with %v", got)
	}
	if got := <-late.C(); !got.Equal(start.Add(3 * time.Second)) {
		t.Errorf("late fired with %v", got)
	}
}

func TestClockBlockUntil(t *testing.T) {
	c := NewClock(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	limit, cancelLimit := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancelLimit()
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()

	if err := c.BlockUntil(cancelled, 0); err != nil {
		t.Errorf("no timer wanted: %v", err)
	}
	if err := c.BlockUntil(cancelled, 1); !errors.Is(err, context.Canceled) {
		t.Errorf("no timer, cancelled: %v", err)
	}

	// Two waiters, one timer each time: the first is released after the
	// first timer, the second only after the second.
	results := make([]chan error, 2)
	for i := range results {
		results[i] = make(chan error, 1)
		go func() { results[i] <- c.BlockUntil(limit, i+1) }()
	}
	first := c.NewTimer(time.Second)
	if err := <-results[0]; err != nil {
		t.Fatalf("one timer: %v", err)
	}
	select {
	case err := <-results[1]:
		t.Fatalf("released with one of two timers: %v", err)
	default:
	}
	second := c.NewTimer(time.Minute)
	if err := <-results[1]; err != nil {
		t.Fatalf("two timers: %v", err)
	}

	// Timers that fired, were stopped, or fired at once do not count.
	c.Advance(time.Second)
	<-first.C()
	if err := c.BlockUntil(cancelled, 2); !errors.Is(err, context.Canceled) {
		t.Errorf("a fired timer counts: %v", err)
	}
	if err := c.BlockUntil(cancelled, 1); err != nil {
		t.Errorf("the pending timer does not count: %v", err)
	}
	second.Stop()
	c.NewTimer(0)
	if err := c.BlockUntil(cancelled, 1); !errors.Is(err, context.Canceled) {
		t.Errorf("a stopped or expired timer counts: %v", err)
	}

	// A waiter can be cancelled while it waits.
	ctx, stop := context.WithCancel(context.Background())
	waiting := make(chan error, 1)
	go func() { waiting <- c.BlockUntil(ctx, 1) }()
	stop()
	if err := <-waiting; !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled while waiting: %v", err)
	}
}

func TestCancelledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var p ProcRunner
	if _, err := p.Run(ctx, port.Cmd{Path: "/bin/true"}); !errors.Is(err, context.Canceled) {
		t.Errorf("ProcRunner: %v", err)
	}
	r := Resolver{Hosts: map[string][]netip.Addr{"h": {netip.MustParseAddr("192.0.2.1")}}}
	if _, err := r.LookupIP(ctx, "h"); !errors.Is(err, context.Canceled) {
		t.Errorf("Resolver: %v", err)
	}
	f := Fetcher{Bodies: map[string][]byte{"u": []byte("x")}}
	if _, err := f.Fetch(ctx, port.Request{URL: "u", MaxBytes: 10}); !errors.Is(err, context.Canceled) {
		t.Errorf("Fetcher: %v", err)
	}
}

func TestFetcherRequiresLimit(t *testing.T) {
	f := Fetcher{Bodies: map[string][]byte{"u": []byte("abc")}}
	ctx := context.Background()
	if _, err := f.Fetch(ctx, port.Request{URL: "u"}); !errors.Is(err, ErrNoLimit) {
		t.Errorf("MaxBytes 0: %v", err)
	}
	if _, err := f.Fetch(ctx, port.Request{URL: "u", MaxBytes: 2}); !errors.Is(err, ErrTooLarge) {
		t.Errorf("MaxBytes 2: %v", err)
	}
	if b, err := f.Fetch(ctx, port.Request{URL: "u", MaxBytes: 3}); err != nil || string(b) != "abc" {
		t.Errorf("MaxBytes 3: %q, %v", b, err)
	}
}

func TestProcRunnerRejectsRelativePath(t *testing.T) {
	var p ProcRunner
	_, err := p.Run(context.Background(), port.Cmd{Path: "ls"})
	if !errors.Is(err, port.ErrRelativePath) {
		t.Fatalf("err = %v, want ErrRelativePath", err)
	}
	if len(p.Calls) != 0 {
		t.Fatalf("rejected command was recorded")
	}
}

func TestFSZeroValueAndRelativePaths(t *testing.T) {
	var p PrivFS
	if err := p.MkdirAll("/x", 0o700); err != nil {
		t.Fatalf("zero PrivFS: %v", err)
	}
	var u UserFS
	if _, err := u.Lstat("/"); err != nil {
		t.Fatalf("zero UserFS: %v", err)
	}
	if err := u.MkdirAll(`C:\ProgramData\x`, 0o700); err != nil {
		t.Fatalf("drive path: %v", err)
	}
	for _, rel := range []string{"a", "a/b", "./a", ""} {
		if _, err := p.ReadFile(rel); !errors.Is(err, fs.ErrInvalid) {
			t.Errorf("ReadFile(%q): %v", rel, err)
		}
		if err := p.WriteFileAtomic(rel, nil, 0o600); !errors.Is(err, fs.ErrInvalid) {
			t.Errorf("WriteFileAtomic(%q): %v", rel, err)
		}
	}
}

func TestMemFS(t *testing.T) {
	f := NewUserFS()
	if err := f.WriteFileAtomic("/a/b", []byte("x"), 0o600); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("write without parent: %v", err)
	}
	if err := f.MkdirAll("/a", 0o700); err != nil {
		t.Fatal(err)
	}
	if err := f.WriteFileAtomic("/a/b", []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := f.ReadFile("/a/b"); err != nil || string(got) != "x" {
		t.Fatalf("ReadFile = %q, %v", got, err)
	}
	fi, err := f.Lstat("/a/b")
	if err != nil || fi.Mode().Perm() != 0o600 || fi.IsDir() {
		t.Fatalf("Lstat = %v, %v", fi, err)
	}
	if ents, err := f.ReadDir("/a"); err != nil || len(ents) != 1 || ents[0].Name() != "b" {
		t.Fatalf("ReadDir = %v, %v", ents, err)
	}
	if err := f.Remove("/a"); err == nil {
		t.Fatal("Remove non-empty dir succeeded")
	}
	if err := f.Remove("/a/b"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Lstat("/a/b"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("Lstat after remove: %v", err)
	}
}

func TestInstanceLock(t *testing.T) {
	var l InstanceLock
	release, err := l.Acquire()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.Acquire(); !errors.Is(err, ErrLocked) {
		t.Fatalf("second Acquire: %v", err)
	}
	release()
	release()
	if l.Held() {
		t.Fatal("lock still held after release")
	}
}

func TestNetEvents(t *testing.T) {
	var n NetEvents
	ctx, cancel := context.WithCancel(context.Background())
	ch, err := n.Subscribe(ctx)
	if err != nil {
		t.Fatal(err)
	}
	n.Emit(port.NetEvent{Kind: port.Wake})
	if ev := <-ch; ev.Kind != port.Wake {
		t.Fatalf("event = %v", ev)
	}
	cancel()
	for range ch {
	}
}

// A handler that re-enters Subscribe while an Emit is blocked on another
// subscriber's full buffer must not deadlock: here the full subscriber is
// drained only after the handler's Subscribe returns.
func TestNetEventsReentrantHandler(t *testing.T) {
	var n NetEvents
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a, err := n.Subscribe(ctx)
	if err != nil {
		t.Fatal(err)
	}
	b, err := n.Subscribe(ctx)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { // handler for a; the only reader of b
		for ev := range a {
			if ev.Kind != port.Wake {
				continue
			}
			time.Sleep(50 * time.Millisecond) // let the next Emit block on b
			if _, err := n.Subscribe(ctx); err != nil {
				done <- err
				return
			}
			for ev := range b {
				if ev.Kind == port.Sleep {
					done <- nil
					return
				}
			}
		}
		done <- errors.New("channel closed early")
	}()
	for range cap(b) - 1 {
		n.Emit(port.NetEvent{Kind: port.NetworkChanged})
	}
	n.Emit(port.NetEvent{Kind: port.Wake})     // b is now full
	go n.Emit(port.NetEvent{Kind: port.Sleep}) // blocks on b
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("deadlock: re-entrant handler did not finish")
	}
}
