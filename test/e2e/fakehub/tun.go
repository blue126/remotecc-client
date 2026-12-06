package fakehub

import (
	"context"
	"net/netip"
	"os"
	"sync"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

// Net is a TUN device with a user-space network stack on top.
type Net struct {
	tun.Device
	*netstack.Net
	packets watched[int]
}

// NewNet returns a stack with the given addresses. Its Close must be called
// exactly once, and not while traffic is in flight: see Settle.
func NewNet(t testing.TB, mtu int, addrs ...netip.Addr) *Net {
	t.Helper()
	n, err := CreateNet(mtu, addrs...)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// CreateNet is NewNet for any goroutine.
func CreateNet(mtu int, addrs ...netip.Addr) (*Net, error) {
	dev, stack, err := netstack.CreateNetTUN(addrs, nil, mtu)
	if err != nil {
		return nil, err
	}
	return &Net{Device: dev, Net: stack}, nil
}

func (n *Net) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	count, err := n.Device.Read(bufs, sizes, offset)
	n.packets.update(func(p *int) { *p += count })
	return count, err
}

func (n *Net) Write(bufs [][]byte, offset int) (int, error) {
	count, err := n.Device.Write(bufs, offset)
	n.packets.update(func(p *int) { *p += len(bufs) })
	return count, err
}

// quietPeriod is longer than the shortest retransmission timeout of the
// stack, 200 ms.
const quietPeriod = 300 * time.Millisecond

// Settle waits until no packet has passed for a while, and returns the error
// of ctx if that does not happen in time. Closing the stack while it hands a
// packet to the reader makes it panic, so all connections have to be closed
// first, and then their last packets have to pass.
func (n *Net) Settle(ctx context.Context) error {
	for ctx.Err() == nil {
		before := n.packets.get()
		quiet, cancel := context.WithTimeout(ctx, quietPeriod)
		err := n.packets.wait(quiet, func(p int) bool { return p != before })
		cancel()
		if err != nil {
			break
		}
	}
	return ctx.Err()
}

// MustSettle is Settle with a bound of its own; not settling is a test
// error. It is meant for cleanups.
func (n *Net) MustSettle(t testing.TB) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), ioLimit)
	defer cancel()
	if err := n.Settle(ctx); err != nil {
		t.Errorf("the network stack did not settle: %v", err)
	}
}

// Within returns the result of f, or fails the test if f takes too long. Like
// Fatal it has to be called on the goroutine of the test or of its cleanup.
func Within[T any](t testing.TB, what string, f func() T) T {
	t.Helper()
	result := make(chan T, 1)
	go func() { result <- f() }()
	select {
	case v := <-result:
		return v
	case <-time.After(ioLimit):
		t.Fatalf("timeout: %s", what)
		panic("unreachable")
	}
}

// TUN is a TUN device without network stack, under the control of a test.
// The fields may be set before it is used.
type TUN struct {
	// InterfaceName and NameErr are the result of Name.
	InterfaceName string
	NameErr       error
	// InterfaceMTU and MTUErr are the result of MTU.
	InterfaceMTU int
	MTUErr       error
	// HoldEventUp withholds the EventUp that brings the WireGuard device
	// up by itself.
	HoldEventUp bool
	// Called, if set, gets the name of each Name, MTU and Close call.
	Called func(method string)

	init   sync.Once
	events chan tun.Event
	fatal  chan error
	done   chan struct{}

	mu     sync.Mutex
	closes int
}

var _ tun.Device = (*TUN)(nil)

func (d *TUN) setup() {
	d.init.Do(func() {
		d.events = make(chan tun.Event, 1)
		d.fatal = make(chan error, 1)
		d.done = make(chan struct{})
		if !d.HoldEventUp {
			d.events <- tun.EventUp
		}
	})
}

func (d *TUN) called(method string) {
	d.setup()
	if d.Called != nil {
		d.Called(method)
	}
}

// Fail makes the pending or next Read return err, once. It waits while an
// earlier error has not been read, unless the device is closed.
func (d *TUN) Fail(err error) {
	d.setup()
	select {
	case d.fatal <- err:
	case <-d.done:
	}
}

// Done is closed by the first Close.
func (d *TUN) Done() <-chan struct{} {
	d.setup()
	return d.done
}

// Closes returns how often Close was called.
func (d *TUN) Closes() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.closes
}

// Name implements tun.Device.
func (d *TUN) Name() (string, error) {
	d.called("Name")
	return d.InterfaceName, d.NameErr
}

// MTU implements tun.Device.
func (d *TUN) MTU() (int, error) {
	d.called("MTU")
	return d.InterfaceMTU, d.MTUErr
}

// Events implements tun.Device.
func (d *TUN) Events() <-chan tun.Event {
	d.setup()
	return d.events
}

// Read implements tun.Device. There are no packets.
func (d *TUN) Read([][]byte, []int, int) (int, error) {
	d.setup()
	select {
	case err := <-d.fatal:
		return 0, err
	case <-d.done:
		return 0, os.ErrClosed
	}
}

// Write implements tun.Device and drops the packets.
func (d *TUN) Write(bufs [][]byte, _ int) (int, error) { return len(bufs), nil }

// Close implements tun.Device.
func (d *TUN) Close() error {
	d.called("Close")
	d.mu.Lock()
	defer d.mu.Unlock()
	d.closes++
	if d.closes == 1 {
		close(d.events)
		close(d.done)
	}
	return nil
}

// File implements tun.Device.
func (d *TUN) File() *os.File { return nil }

// BatchSize implements tun.Device.
func (d *TUN) BatchSize() int { return 1 }
