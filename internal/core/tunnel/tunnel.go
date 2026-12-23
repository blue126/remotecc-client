package tunnel

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"

	"github.com/blue126/remotecc-client/internal/port"
)

const (
	selfCheckWindow = 120 * time.Second
	// pollInterval is how often the state is read during the window:
	// wireguard-go does not report handshakes.
	pollInterval = 200 * time.Millisecond
)

// engine is the part of device.Device that the tunnel uses.
type engine interface {
	IpcSet(text string) error
	IpcGet() (string, error)
	Up() error
	Close()
	Wait() chan struct{}
	// Handshake sends a handshake initiation to the peer hub now, also
	// within RekeyTimeout (5 s) of the previous one. It returns Responses as
	// of after the previous one was given up and before this one was sent.
	Handshake(hub [keySize]byte) (uint64, error)
	// Responses counts the handshake responses that were accepted.
	Responses() uint64
}

// wgEngine is a WireGuard device that can start a handshake.
type wgEngine struct {
	*device.Device
	responses *atomic.Uint64
}

// Responses returns what the logger of the device has counted: wireguard-go
// tells of a response in no other way.
func (e wgEngine) Responses() uint64 { return e.responses.Load() }

// Handshake expires the current keypairs first: wireguard-go sends no
// initiation within RekeyTimeout of the previous one, and the expiry lifts
// that limit. Packets sent until the handshake completes wait in the queue
// of the peer and go out on the new keypair. The expiry also gives up a
// handshake under way, so that wireguard-go refuses a late response to it:
// a response counted after the baseline answers the new initiation.
func (e wgEngine) Handshake(hub [keySize]byte) (uint64, error) {
	peer := e.LookupPeer(device.NoisePublicKey(hub))
	if peer == nil {
		return e.Responses(), ErrHandshake
	}
	peer.ExpireCurrentKeypairs()
	baseline := e.Responses()
	return baseline, peer.SendHandshakeInitiation(false)
}

// newEngine creates the WireGuard device without roaming: the address of
// the Hub is only ever the one that Up, SetEndpoint or a re-resolution set,
// whatever the source of the Hub's packets. By default wireguard-go follows
// the source of every valid packet, so after a route switch the Hub's
// replies along the old path would pull the client back onto it. The Hub
// still roams and follows the client to its new path. The call comes before
// the peer exists, which wireguard-go then creates with roaming off, as
// WireGuard's mobile clients do.
func newEngine(dev tun.Device, bind conn.Bind, event func(Event)) engine {
	responses := &atomic.Uint64{}
	d := device.NewDevice(dev, bind, newLogger(event, func() { responses.Add(1) }))
	d.DisableSomeRoamingForBrokenMobileSemantics()
	return wgEngine{d, responses}
}

// Tunnel is a running tunnel. Its methods may be called concurrently.
type Tunnel struct {
	// The device holds the private key, and fmt can follow a pointer to it.
	// It prints a function only as an address.
	eng      func() engine
	nc       port.NetConfig
	clock    port.Clock
	ifname   string
	deadline time.Time // end of the self-check window
	// What SetEndpoint needs of the configuration.
	hub            [keySize]byte
	gateway, local netip.Addr

	closed  chan struct{} // closed by the first Close
	settled chan struct{} // closed when verdict is final
	tracked chan struct{} // closed when the tracking goroutine is gone

	mu      sync.Mutex
	verdict error       // valid once settled is closed
	round   *closeRound // the latest, nil before the first Close
}

// closeRound is one attempt to close. err is valid once done is closed.
type closeRound struct {
	done chan struct{}
	err  error
}

// Up brings up a tunnel on dev, which has to have the MTU
// cfg.EffectiveMTU().
//
// Up takes over dev and cfg.Bind, whether it succeeds or not: dev is closed
// exactly once, by Up when it fails and by Close otherwise, and the interface
// is reset before that, while its name cannot belong to anyone else. The
// exception is a lost device (ErrDeviceLost, or a failed read after Up):
// the WireGuard library has then closed dev itself, and the reset comes
// after, when the name may already be another interface's.
//
// If Up fails after it called nc.Configure, it has called nc.Reset. If that
// failed too, the error also holds a *CleanupError, and the caller has to
// repeat nc.Reset for the interface named there until it succeeds.
func Up(cfg Config, dev tun.Device, nc port.NetConfig, clock port.Clock) (*Tunnel, error) {
	return up(cfg, dev, nc, clock, newEngine)
}

func up(cfg Config, dev tun.Device, nc port.NetConfig, clock port.Clock, newEngine func(tun.Device, conn.Bind, func(Event)) engine) (*Tunnel, error) {
	// Until there is a WireGuard device, which closes both, dev and the bind
	// have to be closed here.
	release := func() {
		_ = dev.Close()
		if cfg.Bind != nil {
			_ = cfg.Bind.Close()
		}
	}
	if err := cfg.validate(); err != nil {
		release()
		return nil, err
	}
	ifname, err := dev.Name()
	if err != nil {
		release()
		return nil, failed(ErrInterface, err)
	}
	abandon := func(stage error) (*Tunnel, error) {
		cleanup := reset(nc, ifname)
		release()
		return nil, errors.Join(stage, cleanup)
	}

	mtu := cfg.EffectiveMTU()
	if err := nc.Configure(ifname, cfg.DeviceAddress, cfg.Gateway, cfg.route(), mtu); err != nil {
		return abandon(failed(ErrConfigure, err))
	}
	// If the device disagrees, wireguard-go would use its own idea of the
	// MTU without saying so.
	if got, err := dev.MTU(); err != nil || got != mtu {
		return abandon(failed(ErrMTU, err))
	}

	// Nothing can be sent before this point. From here on an EventUp of dev
	// brings the WireGuard device up by itself.
	bind := cfg.Bind
	if bind == nil {
		bind = conn.NewDefaultBind()
	}
	eng := newEngine(dev, bind, cfg.Event)
	release = eng.Close
	if err := configure(eng, cfg); err != nil {
		return abandon(err)
	}
	start := clock.Now()
	if eng.Up() != nil {
		return abandon(ErrStart)
	}
	if isClosed(eng.Wait()) { // Up of a closed device does nothing and returns nil
		return abandon(ErrDeviceLost)
	}

	t := &Tunnel{
		eng: func() engine { return eng }, nc: nc, clock: clock, ifname: ifname,
		hub: cfg.HubPublicKey, gateway: cfg.Gateway, local: cfg.DeviceAddress,
		deadline: start.Add(selfCheckWindow),
		closed:   make(chan struct{}),
		settled:  make(chan struct{}),
		tracked:  make(chan struct{}),
	}
	go t.track()
	return t, nil
}

func reset(nc port.NetConfig, ifname string) error {
	if err := nc.Reset(ifname); err != nil {
		return &CleanupError{Interface: ifname, cause: port.Cause(err)}
	}
	return nil
}

func isClosed(ch <-chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}

// track polls the device until the self-check has a verdict or the tunnel
// is closed.
func (t *Tunnel) track() {
	defer close(t.tracked)
	for {
		started := t.clock.Now()
		s, err := readStats(t.eng())
		returned := t.clock.Now()
		if t.settle(started, returned, s, err) {
			return
		}
		timer := t.clock.NewTimer(min(pollInterval, t.deadline.Sub(started)))
		select {
		case <-timer.C():
		case <-t.closed:
		case <-t.eng().Wait():
		}
		timer.Stop()
	}
}

// settle judges a read by when it started and returned. It reports whether
// the tracking is over.
//
// The clock's times keep their monotonic reading, so that a step of the wall
// clock does not move the deadline. Handshake times have none and compare as
// wall times; that is needed only when the read returned too late to prove
// by itself that the handshake was in time.
func (t *Tunnel) settle(started, returned time.Time, s Stats, err error) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	switch {
	case isClosed(t.closed):
		return true // without a verdict
	case isClosed(t.eng().Wait()):
		t.verdict = ErrDeviceLost
	case err == nil && !s.LastHandshake.IsZero() && (returned.Before(t.deadline) || s.LastHandshake.Before(t.deadline)):
		t.verdict = nil
	case started.Before(t.deadline):
		return false
	case err != nil:
		t.verdict = err
	default:
		t.verdict = ErrNoHandshake
	}
	close(t.settled)
	return true
}

// SelfCheck waits for the result of the self-check, which started with Up
// and runs by itself: nil if a handshake completed within 120 s, otherwise
// ErrNoHandshake, ErrStats or ErrDeviceLost. The result does not change any
// more. SelfCheck returns the error of ctx if that is done, and ErrClosed if
// the tunnel was closed before there was a result.
func (t *Tunnel) SelfCheck(ctx context.Context) error {
	select {
	case <-ctx.Done():
	case <-t.settled:
	case <-t.closed:
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// The verdict is final, or will never be: settle sets it only while the
	// tunnel is not closed.
	if isClosed(t.settled) {
		return t.verdict
	}
	return ErrClosed
}

// Stats returns the current state. It reads local data only. It returns
// ErrClosed after Close, ErrDeviceLost when the device shut down by itself,
// and ErrStats when the state cannot be read.
func (t *Tunnel) Stats() (Stats, error) {
	s, err := readStats(t.eng())
	t.mu.Lock()
	defer t.mu.Unlock()
	switch {
	case isClosed(t.closed):
		return Stats{}, ErrClosed
	case isClosed(t.eng().Wait()):
		return Stats{}, ErrDeviceLost
	case err != nil:
		return Stats{}, err
	}
	return s, nil
}

// SetEndpoint changes the address of the Hub in place. The interface, its
// addresses and routes, the sockets and the session stay as they are; the
// next packet goes to the new address. It refuses with ErrConfig an address
// that Up would refuse, returns ErrClosed after Close, and ErrEndpoint when
// the WireGuard device refuses the change, which then leaves the address as
// it was.
func (t *Tunnel) SetEndpoint(endpoint netip.AddrPort) error {
	if err := checkEndpoint(endpoint, t.gateway, t.local); err != nil {
		return err
	}
	// Close waits for this, so the device is not closed meanwhile.
	t.mu.Lock()
	defer t.mu.Unlock()
	if isClosed(t.closed) {
		return ErrClosed
	}
	return setEndpoint(t.eng(), t.hub, endpoint)
}

// Handshake starts a handshake with the Hub, at its current address, and
// does not wait for it; it sends the initiation also within 5 s of the
// previous one. The interface, its addresses and routes, the sockets and the
// session stay as they are; packets sent until the handshake completes wait
// for it. It returns ErrClosed after Close, and ErrHandshake when the
// WireGuard device could not send the initiation.
//
// baseline is the value of Stats.Responses that this handshake starts from:
// it was answered once Stats.Responses is higher. LastHandshake alone does
// not tell, since a handshake that the Hub started moves it too. The
// baseline counts also with ErrHandshake, as WireGuard sends the initiation
// again by itself.
func (t *Tunnel) Handshake() (baseline uint64, err error) {
	// Close waits for this, so the device is not closed meanwhile.
	t.mu.Lock()
	defer t.mu.Unlock()
	if isClosed(t.closed) {
		return 0, ErrClosed
	}
	baseline, err = t.eng().Handshake(t.hub)
	if err != nil {
		return baseline, ErrHandshake
	}
	return baseline, nil
}

// Done returns a channel that is closed once the WireGuard device is gone,
// whether Close shut it down or it did so by itself. Close has to be called
// in either case.
func (t *Tunnel) Done() <-chan struct{} { return t.eng().Wait() }

// Close undoes the interface configuration and shuts the tunnel down, even
// if the former fails. Then it returns a *CleanupError, and calling Close
// again repeats only the failed part. Concurrent calls share one attempt; after a
// successful one Close returns nil.
func (t *Tunnel) Close() error {
	t.mu.Lock()
	if r := t.round; r != nil && (!isClosed(r.done) || r.err == nil) {
		t.mu.Unlock()
		<-r.done
		return r.err
	}
	r := &closeRound{done: make(chan struct{})}
	first := t.round == nil
	t.round = r
	if first {
		close(t.closed)
	}
	t.mu.Unlock()

	// The name is certainly ours only until the device closes the interface.
	r.err = reset(t.nc, t.ifname)
	if first {
		t.eng().Close()
		<-t.tracked
	}
	close(r.done)
	return r.err
}
