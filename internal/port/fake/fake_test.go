package fake

import (
	"context"
	"errors"
	"io/fs"
	"net/netip"
	"reflect"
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

func TestClockStopDiscardsUnreceivedFire(t *testing.T) {
	c := NewClock(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	tm := c.NewTimer(time.Second)
	c.Advance(time.Second)
	if !tm.Stop() {
		t.Fatal("Stop on fired but unreceived timer = false")
	}
	select {
	case got := <-tm.C():
		t.Fatalf("stale fire time %v readable after Stop", got)
	default:
	}
	if tm.Stop() {
		t.Error("second Stop = true")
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

func TestClockSleep(t *testing.T) {
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	c := NewClock(start)
	timer := c.NewTimer(time.Minute)
	c.Sleep(time.Hour)
	if got := c.Now(); !got.Equal(start.Add(time.Hour)) {
		t.Errorf("now %v", got)
	}
	c.Advance(time.Minute - 1)
	select {
	case <-timer.C():
		t.Error("the timer ran during the sleep")
	default:
	}
	c.Advance(1)
	select {
	case <-timer.C():
	default:
		t.Error("the timer does not fire")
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
	if _, err := f.Fetch(ctx, port.Request{URL: "u", MaxBytes: 2}); !errors.Is(err, port.ErrTooLarge) {
		t.Errorf("MaxBytes 2: %v", err)
	}
	if b, err := f.Fetch(ctx, port.Request{URL: "u", MaxBytes: 3}); err != nil || string(b) != "abc" {
		t.Errorf("MaxBytes 3: %q, %v", b, err)
	}
}

func TestFetcherHook(t *testing.T) {
	held := make(chan struct{})
	f := &Fetcher{OnFetch: func(ctx context.Context, req port.Request) error {
		if req.URL != "held" {
			return nil
		}
		close(held)
		<-ctx.Done()
		return ctx.Err()
	}}
	f.Serve(map[string][]byte{"held": []byte("x"), "u": []byte("abc")})
	ctx, cancel := context.WithCancel(context.Background())
	result := make(chan error, 1)
	go func() {
		_, err := f.Fetch(ctx, port.Request{URL: "held", MaxBytes: 1})
		result <- err
	}()
	<-held
	// Another request passes meanwhile.
	if b, err := f.Fetch(ctx, port.Request{URL: "u", MaxBytes: 3}); err != nil || string(b) != "abc" {
		t.Errorf("%q, %v", b, err)
	}
	cancel()
	if err := <-result; !errors.Is(err, context.Canceled) {
		t.Errorf("held: %v", err)
	}
	f.Serve(map[string][]byte{"u": nil})
	if _, err := f.Fetch(context.Background(), port.Request{URL: "u", MaxBytes: 3}); !errors.Is(err, ErrNotFound) {
		t.Errorf("removed: %v", err)
	}
	if n := len(f.Fetched()); n != 3 {
		t.Errorf("%d requests", n)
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

func TestProcRunnerRejectsEnvNUL(t *testing.T) {
	var p ProcRunner
	_, err := p.Run(context.Background(), port.Cmd{Path: "/bin/true", Env: []string{"A=1", "B=x\x00y"}})
	if err != port.ErrEnvNUL {
		t.Fatalf("err = %v, want ErrEnvNUL", err)
	}
	if len(p.Calls) != 0 {
		t.Fatalf("rejected command was recorded")
	}
	// The path is checked first.
	if _, err := p.Run(context.Background(), port.Cmd{Path: "true", Env: []string{"\x00"}}); !errors.Is(err, port.ErrRelativePath) {
		t.Fatalf("err = %v, want ErrRelativePath", err)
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
	if _, err := l.Acquire(); !errors.Is(err, ErrLocked) || !errors.Is(err, port.ErrInstanceHeld) {
		t.Fatalf("second Acquire: %v", err)
	}
	release()
	release()
	if l.Held() {
		t.Fatal("lock still held after release")
	}
	l.Err = errors.New("no")
	if _, err := l.Acquire(); err != l.Err || l.Held() {
		t.Errorf("Acquire with Err: %v, held %v", err, l.Held())
	}
}

func TestResolverLookups(t *testing.T) {
	addr := netip.MustParseAddr("192.0.2.1")
	r := Resolver{Hosts: map[string][]netip.Addr{"h": {addr}}}
	if got, err := r.LookupIP(context.Background(), "h"); err != nil || len(got) != 1 || got[0] != addr {
		t.Errorf("%v, %v", got, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	entered := make(chan struct{})
	r.OnLookup = func(ctx context.Context, _ string) error {
		close(entered)
		<-ctx.Done()
		return ctx.Err()
	}
	result := make(chan error, 1)
	go func() { _, err := r.LookupIP(ctx, "other"); result <- err }()
	<-entered
	cancel()
	if err := <-result; !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled: %v", err)
	}
	if got := r.Lookups(); !reflect.DeepEqual(got, []string{"h", "other"}) {
		t.Errorf("lookups %q", got)
	}
}

func TestNetConfigReset(t *testing.T) {
	a := netip.MustParseAddr("192.0.2.1")
	var n NetConfig
	configure := func(name string) {
		t.Helper()
		if err := n.Configure(name, a, a, netip.PrefixFrom(a, 32), 1280); err != nil {
			t.Fatal(err)
		}
	}
	if err := n.Reset("none"); err != nil {
		t.Errorf("no interface: %v", err)
	}
	configure("ours")
	if err := n.Reset("ours"); err != nil || len(n.Interfaces) != 0 {
		t.Errorf("%v, left %v", err, n.Interfaces)
	}
	configure("theirs")
	n.Taken = map[string]bool{"theirs": true}
	if err := n.Reset("theirs"); err != nil || len(n.Interfaces) != 1 {
		t.Errorf("%v, left %v", err, n.Interfaces)
	}
	no := errors.New("no")
	n.Taken = nil
	n.OnReset = func(string) error { return no }
	if err := n.Reset("theirs"); err != no || len(n.Interfaces) != 1 {
		t.Errorf("%v, left %v", err, n.Interfaces)
	}
	n.OnConfigure = func(string) error { return no }
	if err := n.Configure("x", a, a, netip.PrefixFrom(a, 32), 1280); err != no || len(n.Interfaces) != 1 {
		t.Errorf("%v, left %v", err, n.Interfaces)
	}
	if n.Resets != 4 {
		t.Errorf("%d resets", n.Resets)
	}
}

func TestNetConfigConflict(t *testing.T) {
	a := netip.MustParseAddr("192.0.2.1")
	n := &NetConfig{}
	want := func(taken bool, wantErr error) {
		t.Helper()
		if got, err := n.Conflict("ours", a, a); got != taken || err != wantErr {
			t.Errorf("%v, %v", got, err)
		}
	}
	want(false, nil)
	n.SetConflict(true, nil)
	want(true, nil)
	if err := n.Configure("ours", a, a, netip.PrefixFrom(a, 32), 1280); err != port.ErrRouteConflict || len(n.Interfaces) != 0 {
		t.Errorf("%v, left %v", err, n.Interfaces)
	}
	no := errors.New("no")
	n.SetConflict(true, no)
	want(false, no)
	if got := n.Checks(); len(got) != 3 || got[0] != (NetConfigCheck{"ours", a, a}) {
		t.Errorf("checks %v", got)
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

func TestPrivFSRecordsAndFails(t *testing.T) {
	f := NewPrivFS()
	if err := f.MkdirAll("/d", 0o700); err != nil {
		t.Fatal(err)
	}
	data := []byte("old")
	if err := f.WriteFileAtomic("/d/f", data, 0o600); err != nil {
		t.Fatal(err)
	}
	copy(data, "xxx")
	want := []PrivFSCall{
		{Op: "MkdirAll", Path: "/d", Perm: 0o700},
		{Op: "WriteFileAtomic", Path: "/d/f", Data: []byte("old"), Perm: 0o600},
	}
	got := f.Writes()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("writes %+v", got)
	}
	// The snapshot is the caller's own.
	got[0].Path, got[1].Data[0] = "", 'x'
	if got := f.Writes(); !reflect.DeepEqual(got, want) {
		t.Fatalf("writes %+v", got)
	}

	content := func(path string) string {
		t.Helper()
		data, err := f.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	if err := f.WriteFileAtomic("/d/g", []byte("other"), 0o600); err != nil {
		t.Fatal(err)
	}
	bad := errors.New("bad")
	f.FailWrite("/d/./f", bad, false) // the same file, spelled differently
	if err := f.WriteFileAtomic("/d/f", []byte("new"), 0o600); err != bad || content("/d/f") != "old" {
		t.Errorf("not replaced: %v, %q", err, content("/d/f"))
	}
	f.FailWrite("/d/f", bad, true)
	if err := f.WriteFileAtomic("/d/f", []byte("new"), 0o600); err != bad || content("/d/f") != "new" {
		t.Errorf("replaced: %v, %q", err, content("/d/f"))
	}
	if err := f.WriteFileAtomic("/d/g", []byte("more"), 0o600); err != nil || content("/d/g") != "more" {
		t.Errorf("other path: %v", err)
	}
	f.FailWrite("/d/f", nil, false)
	if err := f.WriteFileAtomic("/d/f", []byte("last"), 0o600); err != nil {
		t.Errorf("after the failure: %v", err)
	}
	if n := len(f.Writes()); n != 7 {
		t.Errorf("%d writes recorded, want 7 with the failed ones", n)
	}

	f.FailRead("/d/f", bad)
	if _, err := f.ReadFile("/d/f"); err != bad {
		t.Errorf("read: %v", err)
	}
	if content("/d/g") != "more" {
		t.Error("another path is affected")
	}
	f.FailRead("/d/f", nil)
	before := len(f.Reads())
	if content("/d/f") != "last" {
		t.Error("the content changed")
	}
	if _, err := f.ReadDir("/d"); err != nil {
		t.Error(err)
	}
	if _, err := f.Lstat("/d/f"); err != nil {
		t.Error(err)
	}
	reads := f.Reads()[before:]
	if !reflect.DeepEqual(reads, []PrivFSCall{{Op: "ReadFile", Path: "/d/f"}, {Op: "ReadDir", Path: "/d"}, {Op: "Lstat", Path: "/d/f"}}) {
		t.Errorf("reads %+v", reads)
	}

	f.Err = bad
	if err := f.Remove("/d/f"); err != bad {
		t.Errorf("Remove: %v", err)
	}
	if w := f.Writes(); w[len(w)-1].Op != "Remove" {
		t.Error("a refused call is not recorded")
	}
}
