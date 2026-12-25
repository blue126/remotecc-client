package darwin

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/blue126/remotecc-client/internal/port"
)

const (
	// settleTime runs from the latest message of the routing socket until its
	// consequences are looked at, and settleLimit from the first one, so that
	// messages that never stop do not hold them up.
	settleTime  = time.Second
	settleLimit = 5 * time.Second
	// wakeInterval is how often the time of the last wake is read.
	wakeInterval = time.Second
	// wakeSysctl is the time of the last wake on the clock of
	// mach_absolute_time, which setting the wall clock does not move.
	wakeSysctl = "kern.wake_abs_time"
)

// outside is an address on the Internet to ask for the way out. It is one
// for documentation, and nothing is ever sent to it.
var outside = &net.UDPAddr{IP: net.IPv4(203, 0, 113, 1), Port: 9}

// NetEvents is the port.NetEvents of macOS. It reads the routing socket,
// and polls the time of the last wake: the notices of IOKit need cgo.
type NetEvents struct {
	// Those of the system, except in tests.
	open  func() (io.ReadCloser, error)
	way   func() way
	awake func() (uint64, error)
}

var _ port.NetEvents = (*NetEvents)(nil)

// NewNetEvents returns the events of this system.
func NewNetEvents() *NetEvents {
	return &NetEvents{open: openRouteSocket, way: wayOut, awake: lastWake}
}

// way is how packets to the Internet leave: the local address, and the
// interface that has it. The zero way is none.
type way struct {
	addr  netip.Addr
	index int
}

func (w way) valid() bool { return w.addr.IsValid() }

// Subscribe implements port.NetEvents. It delivers NetworkChanged,
// RoutesChanged and Wake.
func (n *NetEvents) Subscribe(ctx context.Context) (<-chan port.NetEvent, error) {
	woke, err := n.awake()
	if err != nil {
		return nil, err
	}
	socket, err := n.open()
	if err != nil {
		return nil, err
	}
	w := &watch{NetEvents: n, woke: woke, last: n.way(), out: make(chan port.NetEvent)}
	go w.run(ctx, socket)
	return w.out, nil
}

// watch is one subscription.
type watch struct {
	*NetEvents
	out chan port.NetEvent

	woke uint64 // the last wake
	// last is the way out as of the last report, or as of the start. left:
	// it was not there, or its interface was down, at some time since. That
	// counts as a change also when everything is as before in the end.
	last way
	left bool
	// queue has the events not taken yet, each kind once.
	queue []port.NetEventKind
}

// run delivers events until ctx is done or a source fails.
func (w *watch) run(ctx context.Context, socket io.ReadCloser) {
	defer close(w.out)
	var reader sync.WaitGroup
	defer reader.Wait()
	done := make(chan struct{})
	defer close(done)
	defer socket.Close() // which ends the reader

	messages := make(chan message)
	reader.Go(func() {
		defer close(messages)
		readMessages(socket, messages, done)
	})
	tick := time.NewTicker(wakeInterval)
	defer tick.Stop()
	var (
		settled <-chan time.Time // nil while nothing has to settle
		limit   time.Time
	)
	for {
		var (
			out  chan<- port.NetEvent
			next port.NetEvent
		)
		if len(w.queue) > 0 {
			out, next.Kind = w.out, w.queue[0]
		}
		select {
		case <-ctx.Done():
			return
		case out <- next:
			w.queue = w.queue[1:]
		case m, ok := <-messages:
			if !ok {
				return
			}
			w.note(m)
			now := time.Now()
			if settled == nil {
				limit = now.Add(settleLimit)
			}
			settled = time.After(min(settleTime, limit.Sub(now)))
		case <-settled:
			settled = nil
			w.settle()
		case <-tick.C:
			woke, err := w.awake()
			if err != nil {
				return
			}
			if woke != w.woke {
				w.woke = woke
				w.report(port.Wake)
			}
		}
	}
}

// note looks at the way out as soon as a message comes: it may be gone for
// less than settleTime.
func (w *watch) note(m message) {
	const running = unix.IFF_UP | unix.IFF_RUNNING
	if w.way() != w.last || m.isInterface && m.index == w.last.index && m.flags&running != running {
		w.left = true
	}
}

// settle reports what the messages led to. While there is no way out, the
// change of it waits until there is.
func (w *watch) settle() {
	w.report(port.RoutesChanged)
	now := w.way()
	if !now.valid() {
		w.left = true
		return
	}
	if w.left || now != w.last {
		w.last, w.left = now, false
		w.report(port.NetworkChanged)
	}
}

func (w *watch) report(kind port.NetEventKind) {
	if !slices.Contains(w.queue, kind) {
		w.queue = append(w.queue, kind)
	}
}

// message is a message of the routing socket about a change.
type message struct {
	// isInterface: it is about the state of an interface, which index and
	// flags are of.
	isInterface bool
	index       int
	flags       int32
}

// readMessages sends the messages of socket about changes, until reading
// fails or done is closed.
func readMessages(socket io.Reader, messages chan<- message, done <-chan struct{}) {
	buf := make([]byte, os.Getpagesize()) // each read is one message
	for {
		n, err := socket.Read(buf)
		m, ok := parseMessage(buf[:n])
		switch {
		case errors.Is(err, unix.ENOBUFS):
			m, ok = message{}, true // some were lost
		case err != nil:
			return
		}
		if !ok {
			continue
		}
		select {
		case messages <- m:
		case <-done:
			return
		}
	}
}

// parseMessage reads the start of a message. It is not ok for one that tells
// of no change, such as RTM_MISS: that one comes for every packet without a
// route, those of the watch itself included.
func parseMessage(b []byte) (message, bool) {
	// The headers of all kinds begin with the length, the version and the
	// type; struct if_msghdr goes on with addrs, flags and index.
	if len(b) < 4 || b[2] != unix.RTM_VERSION {
		return message{}, false
	}
	switch b[3] {
	case unix.RTM_ADD, unix.RTM_DELETE, unix.RTM_CHANGE, unix.RTM_NEWADDR, unix.RTM_DELADDR:
		return message{}, true
	case unix.RTM_IFINFO:
		if len(b) < 14 {
			return message{}, false
		}
		return message{
			isInterface: true,
			flags:       int32(binary.NativeEndian.Uint32(b[8:])),
			index:       int(binary.NativeEndian.Uint16(b[12:])),
		}, true
	}
	return message{}, false
}

// openRouteSocket opens a routing socket. Close interrupts a Read of it.
func openRouteSocket() (io.ReadCloser, error) {
	syscall.ForkLock.RLock()
	fd, err := unix.Socket(unix.AF_ROUTE, unix.SOCK_RAW, unix.AF_UNSPEC)
	if err == nil {
		unix.CloseOnExec(fd)
	}
	syscall.ForkLock.RUnlock()
	if err != nil {
		return nil, os.NewSyscallError("socket", err)
	}
	if err := unix.SetNonblock(fd, true); err != nil {
		_ = unix.Close(fd)
		return nil, os.NewSyscallError("fcntl", err)
	}
	return os.NewFile(uintptr(fd), "route"), nil
}

// wayOut returns the way out now. Connecting a UDP socket makes the kernel
// choose it, and sends nothing.
func wayOut() way {
	c, err := net.DialUDP("udp4", nil, outside)
	if err != nil {
		return way{}
	}
	defer c.Close()
	addr := c.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap()
	ifaces, err := net.Interfaces()
	if err != nil {
		return way{}
	}
	for _, i := range ifaces {
		addrs, err := i.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if p, ok := a.(*net.IPNet); ok && p.IP.Equal(addr.AsSlice()) {
				return way{addr: addr, index: i.Index}
			}
		}
	}
	return way{} // the address has just gone
}

// lastWake returns the time of the last wake.
func lastWake() (uint64, error) {
	t, err := unix.SysctlUint64(wakeSysctl)
	return t, os.NewSyscallError("sysctl", err)
}
