package tunnel

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/tun"

	"github.com/blue126/remotecc-client/internal/core/bundle"
	"github.com/blue126/remotecc-client/internal/port"
	"github.com/blue126/remotecc-client/internal/port/fake"
	"github.com/blue126/remotecc-client/test/e2e/fakehub"
)

const testInterface = "utun-test"

var errInjected = errors.New("injected")

// limit returns a context that bounds everything a test waits for.
func limit(t testing.TB) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	return ctx
}

// await waits for ch to be closed or to deliver.
func await[T any](t testing.TB, ctx context.Context, ch <-chan T, what string) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-ctx.Done():
		t.Fatalf("timeout: %s", what)
		panic("unreachable")
	}
}

// pass waits for ch to be closed. Unlike await it may be called on any
// goroutine.
func pass[T any](t testing.TB, ctx context.Context, ch <-chan T, what string) {
	select {
	case <-ch:
	case <-ctx.Done():
		t.Errorf("timeout: %s", what)
	}
}

// closeTunnel is Close with a bound.
func closeTunnel(t testing.TB, tn *Tunnel) error {
	t.Helper()
	return fakehub.Within(t, "Close", tn.Close)
}

// journal records calls in order.
type journal struct {
	mu    sync.Mutex
	calls []string
}

func (j *journal) add(format string, a ...any) {
	if j == nil {
		return
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	j.calls = append(j.calls, fmt.Sprintf(format, a...))
}

func (j *journal) list() []string {
	j.mu.Lock()
	defer j.mu.Unlock()
	return slices.Clone(j.calls)
}

func (j *journal) count(call string) int {
	n := 0
	for _, c := range j.list() {
		if c == call {
			n++
		}
	}
	return n
}

// recorder is a NetConfig that keeps what is left on each interface.
type recorder struct {
	log *journal
	// configureErr fails Configure, which then leaves nothing, or, with
	// half set, the address without the route.
	configureErr error
	half         bool
	// onReset decides the result of each Reset.
	onReset func() error

	mu   sync.Mutex
	left map[string][]string
}

func (r *recorder) Configure(ifname string, local, peer netip.Addr, route netip.Prefix, mtu int) error {
	r.log.add("Configure %s %s %s %s %d", ifname, local, peer, route, mtu)
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.left == nil {
		r.left = map[string][]string{}
	}
	if r.configureErr == nil {
		r.left[ifname] = []string{"address", "route"}
	} else if r.half {
		r.left[ifname] = []string{"address"}
	}
	return r.configureErr
}

func (r *recorder) Reset(ifname string) error {
	r.log.add("Reset %s", ifname)
	if r.onReset != nil {
		if err := r.onReset(); err != nil {
			return err
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.left, ifname)
	return nil
}

func (r *recorder) Conflict(string, netip.Addr, netip.Addr) (bool, error) { return false, nil }

func (r *recorder) leftovers(ifname string) []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.left[ifname]
}

// stubBind is a bind without a network.
type stubBind struct {
	onParse func() error      // called by ParseEndpoint
	onOpen  func(n int) error // called by the n-th Open, from 1

	mu     sync.Mutex
	done   chan struct{}
	ports  []uint16 // arguments of Open
	sends  int
	closes int
	opened chan struct{} // closed by the first Open, once it has its result
}

const stubPort = 45678

type stubEndpoint struct{ netip.AddrPort }

func (stubEndpoint) ClearSrc()             {}
func (stubEndpoint) SrcToString() string   { return "" }
func (stubEndpoint) SrcIP() netip.Addr     { return netip.Addr{} }
func (e stubEndpoint) DstToString() string { return e.String() }
func (e stubEndpoint) DstIP() netip.Addr   { return e.Addr() }
func (e stubEndpoint) DstToBytes() []byte  { return []byte(e.String()) }

func newStubBind() *stubBind { return &stubBind{opened: make(chan struct{})} }

func (b *stubBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.ports = append(b.ports, port)
	if len(b.ports) == 1 {
		defer close(b.opened)
	}
	if b.onOpen != nil {
		if err := b.onOpen(len(b.ports)); err != nil {
			return nil, 0, err
		}
	}
	if b.done != nil {
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	done := make(chan struct{})
	b.done = done
	return []conn.ReceiveFunc{func([][]byte, []int, []conn.Endpoint) (int, error) {
		<-done
		return 0, net.ErrClosed
	}}, stubPort, nil
}

func (b *stubBind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.closes++
	if b.done != nil {
		close(b.done)
		b.done = nil
	}
	return nil
}

func (b *stubBind) Send(bufs [][]byte, _ conn.Endpoint) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.sends += len(bufs)
	return nil
}

func (b *stubBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	if b.onParse != nil {
		if err := b.onParse(); err != nil {
			return nil, err
		}
	}
	a, err := netip.ParseAddrPort(s)
	return stubEndpoint{a}, err
}

func (b *stubBind) SetMark(uint32) error { return nil }
func (b *stubBind) BatchSize() int       { return 1 }

type bindState struct {
	open                 bool
	opens, sends, closes int
}

func (b *stubBind) state() bindState {
	b.mu.Lock()
	defer b.mu.Unlock()
	return bindState{b.done != nil, len(b.ports), b.sends, b.closes}
}

// hookClock calls a hook before each Now.
type hookClock struct {
	port.Clock
	onNow func()
}

func (c hookClock) Now() time.Time {
	c.onNow()
	return c.Clock.Now()
}

// stubEngine is a scripted WireGuard device.
type stubEngine struct {
	log    *journal
	setErr error
	upErr  error
	// get is the result of IpcGet.
	get func() (string, error)
	// onSet, when set, sees the text of each IpcSet.
	onSet func(text string)
	// handshakeErr fails Handshake; handshakes records the keys it was
	// called with.
	handshakeErr error
	// responses is what the device has counted. Set it before use.
	responses  uint64
	mu         sync.Mutex
	handshakes [][keySize]byte

	gone chan struct{}
	once sync.Once
}

func newStubEngine(get func() (string, error)) *stubEngine {
	return &stubEngine{get: get, gone: make(chan struct{})}
}

func (e *stubEngine) IpcSet(text string) error {
	e.log.add("IpcSet")
	if e.onSet != nil {
		e.onSet(text)
	}
	return e.setErr
}

func (e *stubEngine) Handshake(hub [keySize]byte) (uint64, error) {
	e.log.add("Handshake")
	e.mu.Lock()
	defer e.mu.Unlock()
	e.handshakes = append(e.handshakes, hub)
	return e.responses, e.handshakeErr
}

func (e *stubEngine) Responses() uint64 { return e.responses }

func (e *stubEngine) started() [][keySize]byte {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Clone(e.handshakes)
}

func (e *stubEngine) IpcGet() (string, error)                        { e.log.add("IpcGet"); return e.get() }
func (e *stubEngine) Up() error                                      { e.log.add("Up"); return e.upErr }
func (e *stubEngine) Close()                                         { e.log.add("Close"); e.lose() }
func (e *stubEngine) Wait() chan struct{}                            { e.log.add("Wait"); return e.gone }
func (e *stubEngine) lose()                                          { e.once.Do(func() { close(e.gone) }) }
func (e *stubEngine) make(tun.Device, conn.Bind, func(Event)) engine { return e }

// peerText is what IpcGet returns for one peer.
func peerText(handshake time.Time, rx, tx uint64) string {
	var sec, nsec int64
	if !handshake.IsZero() {
		sec, nsec = handshake.Unix(), int64(handshake.Nanosecond())
	}
	return fmt.Sprintf("private_key=%064x\nlisten_port=1\npublic_key=%064x\nprotocol_version=1\n"+
		"last_handshake_time_sec=%d\nlast_handshake_time_nsec=%d\ntx_bytes=%d\nrx_bytes=%d\nallowed_ip=192.0.2.10/32\n",
		1, 2, sec, nsec, tx, rx)
}

// testConfig returns a valid configuration with fresh keys.
func testConfig(t testing.TB) Config {
	t.Helper()
	return Config{
		WGKeyFile:     bundle.NewSecret(fakehub.NewKey(t).File()),
		HubPublicKey:  fakehub.NewKey(t).Public,
		Endpoint:      netip.MustParseAddrPort("203.0.113.30:51824"),
		Gateway:       fakehub.Gateway,
		DeviceAddress: fakehub.DeviceAddress,
	}
}

// hubConfig returns the configuration of the client with key for hub.
func hubConfig(key fakehub.Key, hub *fakehub.Hub) Config {
	return Config{
		WGKeyFile:     bundle.NewSecret(key.File()),
		HubPublicKey:  hub.Key.Public,
		Endpoint:      hub.Endpoint,
		Gateway:       fakehub.Gateway,
		DeviceAddress: fakehub.DeviceAddress,
		Bind:          hub.ClientBind(),
	}
}

func newTestTUN() *fakehub.TUN {
	return &fakehub.TUN{InterfaceName: testInterface, InterfaceMTU: bundle.DefaultMTU}
}

func newTestClock() *fake.Clock { return fake.NewClock(time.Now()) }

// mustUp brings up a tunnel that is closed when the test ends.
func mustUp(t testing.TB, cfg Config, dev tun.Device, nc port.NetConfig, clock port.Clock) *Tunnel {
	t.Helper()
	tn, err := Up(cfg, dev, nc, clock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := closeTunnel(t, tn); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	return tn
}

// waitHandshake waits until the tunnel reports a handshake.
func waitHandshake(t testing.TB, ctx context.Context, tn *Tunnel) Stats {
	t.Helper()
	for {
		s, err := tn.Stats()
		if err != nil {
			t.Fatalf("Stats: %v", err)
		}
		if !s.LastHandshake.IsZero() {
			return s
		}
		select {
		case <-ctx.Done():
			t.Fatal("no handshake")
		case <-time.After(5 * time.Millisecond):
		}
	}
}

// idle reports whether no timer is pending on the clock.
func idle(c *fake.Clock) bool {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	return c.BlockUntil(ctx, 1) != nil
}
