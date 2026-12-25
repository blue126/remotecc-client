package darwin

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net/netip"
	"os/exec"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/sys/unix"

	"github.com/blue126/remotecc-client/internal/port"
)

// Ways out of the tests.
var (
	home  = way{netip.MustParseAddr("198.51.100.10"), 6}
	phone = way{netip.MustParseAddr("192.0.2.77"), 6}
	cable = way{netip.MustParseAddr("198.51.100.10"), 9}
)

// eventRig is a NetEvents without a system. It runs in a synctest bubble.
type eventRig struct {
	t      *testing.T
	began  time.Time
	cancel context.CancelFunc
	socket *fakeSocket
	n      *NetEvents

	mu      sync.Mutex
	way     way
	woke    uint64
	wokeErr error
	got     []gotEvent
	closed  bool
}

type gotEvent struct {
	kind port.NetEventKind
	at   time.Duration
}

type fakeSocket struct {
	reads chan any // []byte or error
	once  sync.Once
	done  chan struct{}
}

func (s *fakeSocket) Read(p []byte) (int, error) {
	select {
	case r := <-s.reads:
		if err, ok := r.(error); ok {
			return 0, err
		}
		return copy(p, r.([]byte)), nil
	case <-s.done:
		return 0, io.ErrClosedPipe
	}
}

func (s *fakeSocket) Close() error {
	s.once.Do(func() { close(s.done) })
	return nil
}

// events runs f in a bubble with a subscription whose way out is home.
func events(t *testing.T, f func(r *eventRig)) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		r := &eventRig{t: t, began: time.Now(), way: home, woke: 7,
			socket: &fakeSocket{reads: make(chan any), done: make(chan struct{})}}
		r.n = &NetEvents{
			open: func() (io.ReadCloser, error) { return r.socket, nil },
			way:  func() way { r.mu.Lock(); defer r.mu.Unlock(); return r.way },
			awake: func() (uint64, error) {
				r.mu.Lock()
				defer r.mu.Unlock()
				return r.woke, r.wokeErr
			},
		}
		ctx, cancel := context.WithCancel(context.Background())
		r.cancel = cancel
		ch, err := r.n.Subscribe(ctx)
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			for e := range ch {
				r.mu.Lock()
				r.got = append(r.got, gotEvent{e.Kind, time.Since(r.began)})
				r.mu.Unlock()
			}
			r.mu.Lock()
			r.closed = true
			r.mu.Unlock()
		}()
		f(r)
		cancel()
		synctest.Wait()
		if !r.closed || !isDone(r.socket.done) {
			t.Error("the channel or the socket is open")
		}
	})
}

func isDone(ch <-chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}

func (r *eventRig) set(w way) { r.mu.Lock(); defer r.mu.Unlock(); r.way = w }

// send has the socket deliver what, and waits until it is dealt with.
func (r *eventRig) send(what any) {
	r.socket.reads <- what
	synctest.Wait()
}

// want checks the events since the last check, and when they came.
func (r *eventRig) want(want ...gotEvent) {
	r.t.Helper()
	synctest.Wait()
	r.mu.Lock()
	defer r.mu.Unlock()
	if !slices.Equal(r.got, want) {
		r.t.Errorf("events %v, want %v", r.got, want)
	}
	r.got = nil
}

// msg is a message of kind, of the length of the shortest one.
func msg(kind byte) []byte {
	b := make([]byte, unix.SizeofIfaMsghdr)
	binary.NativeEndian.PutUint16(b, uint16(len(b)))
	b[2], b[3] = unix.RTM_VERSION, kind
	return b
}

// ifinfo is an RTM_IFINFO about the interface index.
func ifinfo(index uint16, flags uint32) []byte {
	b := append(msg(unix.RTM_IFINFO), make([]byte, unix.SizeofIfMsghdr-unix.SizeofIfaMsghdr)...)
	binary.NativeEndian.PutUint32(b[8:], flags)
	binary.NativeEndian.PutUint16(b[12:], index)
	return b
}

func TestNetEventsWay(t *testing.T) {
	const up = unix.IFF_UP | unix.IFF_RUNNING
	routes := func(at time.Duration) gotEvent { return gotEvent{port.RoutesChanged, at} }
	network := func(at time.Duration) gotEvent { return gotEvent{port.NetworkChanged, at} }
	for name, tc := range map[string]struct {
		f    func(r *eventRig)
		want []gotEvent
	}{
		"other address": {func(r *eventRig) {
			r.set(phone)
			r.send(msg(unix.RTM_NEWADDR))
		}, []gotEvent{routes(time.Second), network(time.Second)}},
		"same address, other interface": {func(r *eventRig) {
			r.set(cable)
			r.send(msg(unix.RTM_ADD))
		}, []gotEvent{routes(time.Second), network(time.Second)}},
		"another interface comes and goes": {func(r *eventRig) {
			r.send(ifinfo(20, up))
			r.send(msg(unix.RTM_NEWADDR))
			r.send(ifinfo(20, 0))
		}, []gotEvent{routes(time.Second)}},
		"gone and back within the second": {func(r *eventRig) {
			r.set(way{})
			r.send(msg(unix.RTM_DELETE))
			r.set(home)
			r.send(msg(unix.RTM_ADD))
		}, []gotEvent{routes(time.Second), network(time.Second)}},
		"interface not running for a moment": {func(r *eventRig) {
			r.send(ifinfo(uint16(home.index), unix.IFF_UP))
			r.send(ifinfo(uint16(home.index), up))
		}, []gotEvent{routes(time.Second), network(time.Second)}},
		"interface still running": {func(r *eventRig) {
			r.send(ifinfo(uint16(home.index), up|unix.IFF_MULTICAST))
		}, []gotEvent{routes(time.Second)}},
		// Reported once it is back, and not before.
		"gone for a minute": {func(r *eventRig) {
			r.set(way{})
			r.send(msg(unix.RTM_DELADDR))
			time.Sleep(time.Minute)
			r.set(home)
			r.send(msg(unix.RTM_NEWADDR))
		}, []gotEvent{routes(time.Second), routes(61 * time.Second), network(61 * time.Second)}},
		"messages in a row": {func(r *eventRig) {
			r.set(phone)
			for range 4 {
				r.send(msg(unix.RTM_CHANGE))
				time.Sleep(800 * time.Millisecond)
			}
		}, []gotEvent{routes(3400 * time.Millisecond), network(3400 * time.Millisecond)}},
		"messages without end": {func(r *eventRig) {
			r.set(phone)
			for range 11 {
				r.send(msg(unix.RTM_CHANGE))
				time.Sleep(700 * time.Millisecond)
			}
		}, []gotEvent{routes(5 * time.Second), network(5 * time.Second), routes(8 * time.Second)}},
		"messages lost": {func(r *eventRig) {
			r.set(phone)
			r.send(&osError{unix.ENOBUFS})
		}, []gotEvent{routes(time.Second), network(time.Second)}},
		"no changes": {func(r *eventRig) {
			r.set(phone) // would show
			other := msg(unix.RTM_ADD)
			other[2]++
			for _, m := range [][]byte{msg(unix.RTM_MISS), msg(unix.RTM_GET), msg(unix.RTM_NEWMADDR), other, msg(unix.RTM_ADD)[:3], ifinfo(6, 0)[:13], {}} {
				r.send(m)
			}
		}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			events(t, func(r *eventRig) {
				tc.f(r)
				time.Sleep(10 * time.Second)
				r.want(tc.want...)
			})
		})
	}
}

// osError is an error as os.File wraps it.
type osError struct{ err error }

func (e *osError) Error() string { return "read route: " + e.err.Error() }
func (e *osError) Unwrap() error { return e.err }

func TestNetEventsWake(t *testing.T) {
	events(t, func(r *eventRig) {
		time.Sleep(time.Hour)
		r.want()
		time.Sleep(time.Millisecond)
		r.mu.Lock()
		r.woke = 9
		r.mu.Unlock()
		time.Sleep(10 * time.Second)
		r.want(gotEvent{port.Wake, time.Hour + time.Second})
	})
}

// TestNetEventsNotTaken has nobody take the events for a while: each kind
// waits once.
func TestNetEventsNotTaken(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		socket := &fakeSocket{reads: make(chan any), done: make(chan struct{})}
		var mu sync.Mutex
		woke := uint64(1)
		n := &NetEvents{
			open:  func() (io.ReadCloser, error) { return socket, nil },
			way:   func() way { return home },
			awake: func() (uint64, error) { mu.Lock(); defer mu.Unlock(); woke++; return woke, nil },
		}
		ctx, cancel := context.WithCancel(context.Background())
		ch, err := n.Subscribe(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for range 3 {
			socket.reads <- msg(unix.RTM_ADD)
			time.Sleep(5 * time.Second)
		}
		synctest.Wait()
		got := []port.NetEventKind{(<-ch).Kind, (<-ch).Kind}
		slices.Sort(got)
		if want := []port.NetEventKind{port.RoutesChanged, port.Wake}; !slices.Equal(got, want) {
			t.Errorf("%v, want %v", got, want)
		}
		synctest.Wait()
		select {
		case e := <-ch:
			t.Errorf("another event: %s", e.Kind)
		default:
		}
		cancel()
		if _, ok := <-ch; ok {
			t.Error("the channel is open")
		}
	})
}

// TestNetEventsSourceFails ends the subscription.
func TestNetEventsSourceFails(t *testing.T) {
	for name, fail := range map[string]func(r *eventRig){
		"socket": func(r *eventRig) { r.send(&osError{unix.EBADF}) },
		"wake": func(r *eventRig) {
			r.mu.Lock()
			r.wokeErr = unix.ENOENT
			r.mu.Unlock()
			time.Sleep(wakeInterval)
		},
	} {
		t.Run(name, func(t *testing.T) {
			events(t, func(r *eventRig) {
				fail(r)
				r.want()
				r.mu.Lock()
				defer r.mu.Unlock()
				if !r.closed {
					t.Error("the channel is open")
				}
			})
		})
	}
	no := errors.New("no")
	opened := false
	n := &NetEvents{
		open:  func() (io.ReadCloser, error) { opened = true; return nil, no },
		way:   func() way { return home },
		awake: func() (uint64, error) { return 1, nil },
	}
	if ch, err := n.Subscribe(context.Background()); ch != nil || err != no || !opened {
		t.Errorf("open fails: %v, %v", ch, err)
	}
	opened = false
	n.awake = func() (uint64, error) { return 0, no }
	if ch, err := n.Subscribe(context.Background()); ch != nil || err != no || opened {
		t.Errorf("awake fails: %v, %v, opened %v", ch, err, opened)
	}
}

// TestNetEventsOfThisSystem uses the real sources, as far as that works
// without root and without changing anything.
func TestNetEventsOfThisSystem(t *testing.T) {
	socket, err := openRouteSocket()
	if err != nil {
		t.Fatal(err)
	}
	read := make(chan []byte)
	go func() {
		defer close(read)
		for {
			b := make([]byte, 4096)
			n, err := socket.Read(b)
			if err != nil {
				return
			}
			read <- b[:n]
		}
	}()
	// A question to the kernel is seen by every routing socket.
	if err := exec.Command(routePath, "-n", "get", "127.0.0.1").Run(); err != nil {
		t.Fatal(err)
	}
	timeout := time.After(10 * time.Second)
	for asked := false; !asked; {
		select {
		case b := <-read:
			asked = len(b) >= 4 && b[2] == unix.RTM_VERSION && b[3] == unix.RTM_GET
		case <-timeout:
			t.Fatal("the socket delivers nothing")
		}
	}
	if err := socket.Close(); err != nil {
		t.Fatal(err)
	}
	for range read { // Close ends a Read that waits
	}

	if _, err := lastWake(); err != nil {
		t.Errorf("wake: %v", err)
	}
	if w := wayOut(); w.valid() != (w.index > 0) {
		t.Errorf("way out %+v", w)
	}
	ctx, cancel := context.WithCancel(context.Background())
	ch, err := NewNetEvents().Subscribe(ctx)
	if err != nil {
		t.Fatal(err)
	}
	cancel()
	for range ch {
	}
}
