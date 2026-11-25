package tunnel

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/tun"

	"github.com/blue126/remotecc-client/internal/core/bundle"
	"github.com/blue126/remotecc-client/internal/port/fake"
	"github.com/blue126/remotecc-client/test/e2e/fakehub"
)

func TestInvalidConfig(t *testing.T) {
	own := fakehub.NewKey(t)
	file := func(text string) bundle.Secret { return bundle.NewSecret([]byte(text)) }
	encoded := string(own.File())
	zero := base64.StdEncoding.EncodeToString(make([]byte, 32)) + "\n"

	for name, tc := range map[string]struct {
		edit   func(*Config)
		reason string
	}{
		"no wg.key":             {func(c *Config) { c.WGKeyFile = bundle.Secret{} }, "wg.key is not a WireGuard private key"},
		"wg.key without LF":     {func(c *Config) { c.WGKeyFile = file(strings.TrimSuffix(encoded, "\n")) }, "wg.key is not a WireGuard private key"},
		"wg.key with CRLF":      {func(c *Config) { c.WGKeyFile = file(strings.TrimSuffix(encoded, "\n") + "\r\n") }, "wg.key is not a WireGuard private key"},
		"wg.key with inner LF":  {func(c *Config) { c.WGKeyFile = file(encoded[:8] + "\n" + encoded[8:]) }, "wg.key is not a WireGuard private key"},
		"wg.key with two LF":    {func(c *Config) { c.WGKeyFile = file(encoded + "\n") }, "wg.key is not a WireGuard private key"},
		"wg.key not canonical":  {func(c *Config) { c.WGKeyFile = file(strings.Repeat("A", 42) + "B=\n") }, "wg.key is not a WireGuard private key"},
		"wg.key too short":      {func(c *Config) { c.WGKeyFile = file(base64.StdEncoding.EncodeToString(own.Private[:31]) + "\n") }, "wg.key is not a WireGuard private key"},
		"wg.key all zero":       {func(c *Config) { c.WGKeyFile = file(zero) }, "wg.key is all zero"},
		"Hub key all zero":      {func(c *Config) { c.HubPublicKey = [32]byte{} }, "the Hub public key is all zero"},
		"Hub key is own":        {func(c *Config) { c.HubPublicKey = own.Public }, "the Hub public key is the device's own"},
		"no endpoint":           {func(c *Config) { c.Endpoint = netip.AddrPort{} }, "the endpoint is not an IPv4 address"},
		"IPv6 endpoint":         {func(c *Config) { c.Endpoint = netip.MustParseAddrPort("[2001:db8::1]:51824") }, "the endpoint is not an IPv4 address"},
		"mapped endpoint":       {func(c *Config) { c.Endpoint = netip.MustParseAddrPort("[::ffff:203.0.113.30]:51824") }, "the endpoint is not an IPv4 address"},
		"endpoint without port": {func(c *Config) { c.Endpoint = netip.AddrPortFrom(c.Endpoint.Addr(), 0) }, "the endpoint has no port"},
		"no gateway":            {func(c *Config) { c.Gateway = netip.Addr{} }, "the gateway is not an IPv4 address"},
		"IPv6 gateway":          {func(c *Config) { c.Gateway = netip.MustParseAddr("2001:db8::2") }, "the gateway is not an IPv4 address"},
		"no device address":     {func(c *Config) { c.DeviceAddress = netip.Addr{} }, "the device address is not an IPv4 address"},
		"IPv6 device address":   {func(c *Config) { c.DeviceAddress = netip.MustParseAddr("2001:db8::3") }, "the device address is not an IPv4 address"},
		"endpoint is gateway":   {func(c *Config) { c.Endpoint = netip.AddrPortFrom(c.Gateway, 51824) }, "the endpoint is the gateway"},
		"endpoint is device":    {func(c *Config) { c.Endpoint = netip.AddrPortFrom(c.DeviceAddress, 51824) }, "the endpoint is the device address"},
		"MTU too small":         {func(c *Config) { c.MTU = 1279 }, "the MTU is out of range"},
		"MTU too large":         {func(c *Config) { c.MTU = 1501 }, "the MTU is out of range"},
		"MTU negative":          {func(c *Config) { c.MTU = -1 }, "the MTU is out of range"},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := testConfig(t)
			cfg.WGKeyFile = bundle.NewSecret(own.File())
			bind := newStubBind()
			cfg.Bind = bind
			tc.edit(&cfg)
			// PublicKey and Up agree about wg.key.
			public, err := PublicKey(cfg.WGKeyFile)
			if strings.HasPrefix(tc.reason, "wg.key") {
				if public != [32]byte{} || !errors.Is(err, ErrConfig) || err.Error() != ErrConfig.Error()+": "+tc.reason {
					t.Errorf("PublicKey = %x, %v", public, err)
				}
			} else if public != own.Public || err != nil {
				t.Errorf("PublicKey = %x, %v", public, err)
			}
			log := &journal{}
			dev := newTestTUN()
			dev.Called = func(m string) { log.add("%s", m) }
			tn, err := Up(cfg, dev, &recorder{log: log}, newTestClock())
			if tn != nil || !errors.Is(err, ErrConfig) || err.Error() != ErrConfig.Error()+": "+tc.reason {
				t.Errorf("Up = %v, %v", tn, err)
			}
			if got := log.list(); !slices.Equal(got, []string{"Close"}) {
				t.Errorf("calls %q", got)
			}
			if s := bind.state(); s.opens != 0 || s.closes == 0 {
				t.Errorf("bind %+v", s)
			}
		})
	}
}

func TestInterfaceNameFails(t *testing.T) {
	log := &journal{}
	dev := newTestTUN()
	dev.NameErr = errInjected
	dev.Called = func(m string) { log.add("%s", m) }
	if tn, err := Up(testConfig(t), dev, &recorder{log: log}, newTestClock()); tn != nil || !errors.Is(err, ErrInterface) {
		t.Errorf("Up = %v, %v", tn, err)
	}
	if got := log.list(); !slices.Equal(got, []string{"Name", "Close"}) {
		t.Errorf("calls %q", got)
	}
}

func TestUpOrder(t *testing.T) {
	for _, tc := range []struct{ mtu, want int }{{0, 1280}, {1280, 1280}, {1420, 1420}, {1500, 1500}} {
		log := &journal{}
		cfg := testConfig(t)
		cfg.MTU = tc.mtu
		if cfg.EffectiveMTU() != tc.want {
			t.Errorf("EffectiveMTU = %d, want %d", cfg.EffectiveMTU(), tc.want)
		}
		dev := newTestTUN()
		dev.InterfaceMTU = tc.want
		dev.Called = func(m string) { log.add("%s", m) }
		eng := newStubEngine(func() (string, error) { return "", nil })
		eng.log = log
		make := func(d tun.Device, b conn.Bind, _ func(Event)) engine {
			if d != tun.Device(dev) || b == nil {
				t.Errorf("device made of %v, %v", d, b)
			}
			log.add("NewDevice")
			return eng
		}
		clock := newTestClock()
		tn, err := up(cfg, dev, &recorder{log: log}, hookClock{clock, func() { log.add("Now") }}, make)
		if err != nil {
			t.Fatal(err)
		}
		if err := closeTunnel(t, tn); err != nil {
			t.Fatal(err)
		}
		want := []string{
			"Name",
			fmt.Sprintf("Configure %s 198.51.100.20 192.0.2.10 192.0.2.10/32 %d", testInterface, tc.want),
			"MTU", "NewDevice", "IpcSet", "Now", "Up", "Wait",
		}
		if got := log.list(); len(got) < len(want) || !slices.Equal(got[:len(want)], want) {
			t.Errorf("MTU %d: calls %q, want %q first", tc.mtu, got, want)
		}
		if n := log.count("Reset " + testInterface); n != 1 {
			t.Errorf("%d resets", n)
		}
	}
}

// TestStageFailures fails every step after the interface name is known, with
// and without a failing cleanup.
func TestStageFailures(t *testing.T) {
	type rig struct {
		cfg   Config
		ctx   context.Context
		dev   *fakehub.TUN
		bind  *stubBind
		nc    *recorder
		onNow func()
	}
	for name, tc := range map[string]struct {
		edit   func(*rig)
		want   error
		device bool // whether the WireGuard device was made
	}{
		"Configure does nothing": {func(r *rig) { r.nc.configureErr = errInjected }, ErrConfigure, false},
		"Configure does half":    {func(r *rig) { r.nc.configureErr = errInjected; r.nc.half = true }, ErrConfigure, false},
		"MTU unreadable":         {func(r *rig) { r.dev.MTUErr = errInjected }, ErrMTU, false},
		"MTU differs":            {func(r *rig) { r.dev.InterfaceMTU = 1420 }, ErrMTU, false},
		"IpcSet":                 {func(r *rig) { r.bind.onParse = func() error { return errInjected } }, ErrSetup, true},
		"device.Up": {func(r *rig) {
			r.dev.HoldEventUp = true
			r.bind.onOpen = func(int) error { return errInjected }
		}, ErrStart, true},
		"device lost before Up": {func(r *rig) {
			// The device closes itself once IpcSet releases its lock, and
			// the start is taken only after that began.
			r.bind.onParse = func() error { r.dev.Fail(errInjected); return nil }
			r.onNow = func() { pass(t, r.ctx, r.dev.Done(), "the device closes the TUN") }
		}, ErrDeviceLost, true},
	} {
		for _, resetFails := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, reset fails %t", name, resetFails), func(t *testing.T) {
				ctx := limit(t)
				log := &journal{}
				r := &rig{ctx: ctx, cfg: testConfig(t), dev: newTestTUN(), bind: newStubBind(), nc: &recorder{log: log}, onNow: func() {}}
				r.cfg.Bind = r.bind
				r.dev.Called = logClose(log)
				if resetFails {
					r.nc.onReset = func() error { return errInjected }
				}
				tc.edit(r)
				var made []engine
				tn, err := up(r.cfg, r.dev, r.nc, hookClock{newTestClock(), r.onNow}, func(d tun.Device, b conn.Bind, event func(Event)) engine {
					eng := newEngine(d, b, event)
					made = append(made, eng)
					return eng
				})

				if tn != nil || !errors.Is(err, tc.want) {
					t.Fatalf("Up = %v, %v, want %v", tn, err, tc.want)
				}
				if errors.Is(err, errInjected) {
					t.Error("the cause is wrapped")
				}
				var cleanup *CleanupError
				if errors.As(err, &cleanup) != resetFails {
					t.Errorf("cleanup error %v", cleanup)
				}
				if resetFails && cleanup.Interface != testInterface {
					t.Errorf("cleanup of %q", cleanup.Interface)
				}
				// The name is released after the cleanup, unless the device
				// has closed the interface by itself.
				order := []string{"Reset " + testInterface, "tun.Close"}
				if tc.want == ErrDeviceLost {
					slices.Reverse(order)
				}
				configure := log.list()[0]
				if got := log.list(); !strings.HasPrefix(configure, "Configure "+testInterface+" ") ||
					!slices.Equal(got[1:], order) {
					t.Errorf("calls %q", got)
				}
				if n := r.dev.Closes(); n != 1 {
					t.Errorf("TUN closed %d times", n)
				}
				s := r.bind.state()
				if s.open || s.closes == 0 {
					t.Errorf("bind %+v", s)
				}
				if tc.device {
					if len(made) != 1 {
						t.Fatalf("%d devices", len(made))
					}
					await(t, ctx, made[0].Wait(), "the device closes")
				} else if len(made) != 0 || s.opens != 0 || s.sends != 0 {
					t.Errorf("%d devices, bind %+v", len(made), s)
				}
				wantLeft := resetFails && !(r.nc.configureErr != nil && !r.nc.half)
				if left := r.nc.leftovers(testInterface); (len(left) > 0) != wantLeft {
					t.Errorf("left on the interface: %v", left)
				}

				// After a successful cleanup the name can be used again.
				r.nc.onReset, r.nc.configureErr = nil, nil
				if resetFails {
					if err := r.nc.Reset(cleanup.Interface); err != nil {
						t.Fatal(err)
					}
				}
				if left := r.nc.leftovers(testInterface); len(left) != 0 {
					t.Errorf("still left: %v", left)
				}
				cfg := testConfig(t)
				cfg.Bind = newStubBind()
				mustUp(t, cfg, newTestTUN(), r.nc, newTestClock())
			})
		}
	}
}

// TestAutomaticUpFails lets the device's own reaction to EventUp fail; the
// explicit Up tries again.
func TestAutomaticUpFails(t *testing.T) {
	ctx := limit(t)
	cfg := testConfig(t)
	bind := newStubBind()
	bind.onOpen = func(n int) error {
		if n == 1 {
			return errInjected
		}
		return nil
	}
	cfg.Bind = bind
	tn := mustUp(t, cfg, newTestTUN(), &recorder{}, hookClock{newTestClock(), func() { pass(t, ctx, bind.opened, "the device comes up by itself") }})
	if _, err := tn.Stats(); err != nil {
		t.Errorf("Stats: %v", err)
	}
	if s := bind.state(); !s.open || s.opens != 2 {
		t.Errorf("bind %+v", s)
	}
}

// TestEarlyEventUp brings the device up before it is configured.
func TestEarlyEventUp(t *testing.T) {
	for name, hold := range map[string]bool{"early": false, "never": true} {
		t.Run(name, func(t *testing.T) {
			ctx := limit(t)
			key := fakehub.NewKey(t)
			hub := fakehub.Start(t, fakehub.Options{Client: key.Public})
			dev := newTestTUN()
			dev.HoldEventUp = hold
			tn := mustUp(t, hubConfig(key, hub), dev, &recorder{}, newTestClock())
			waitHandshake(t, ctx, tn)
		})
	}
}

// TestDeviceConfiguration reads the configuration back from the device.
func TestDeviceConfiguration(t *testing.T) {
	key, hub := fakehub.NewKey(t), fakehub.NewKey(t)
	cfg := testConfig(t)
	cfg.WGKeyFile = bundle.NewSecret(key.File())
	cfg.HubPublicKey = hub.Public
	bind := newStubBind()
	cfg.Bind = bind
	dev := newTestTUN()
	dev.HoldEventUp = true
	tn := mustUp(t, cfg, dev, &recorder{}, newTestClock())
	text, err := tn.eng().IpcGet()
	if err != nil {
		t.Fatal(err)
	}
	clamped := key.Private
	clamped[0] &= 248
	clamped[31] = clamped[31]&127 | 64
	var got []string
	for line := range strings.Lines(text) {
		line = strings.TrimSpace(line)
		if k, _, _ := strings.Cut(line, "="); k != "tx_bytes" && k != "rx_bytes" {
			got = append(got, line)
		}
	}
	want := []string{
		fmt.Sprintf("private_key=%x", clamped),
		fmt.Sprintf("listen_port=%d", stubPort),
		fmt.Sprintf("public_key=%x", hub.Public),
		fmt.Sprintf("preshared_key=%064x", 0),
		"protocol_version=1",
		"endpoint=203.0.113.30:51824",
		"last_handshake_time_sec=0",
		"last_handshake_time_nsec=0",
		"persistent_keepalive_interval=15",
		"allowed_ip=192.0.2.10/32",
	}
	if !slices.Equal(got, want) {
		t.Errorf("device configuration differs in lines %v", diffLines(got, want))
	}
	bind.mu.Lock()
	defer bind.mu.Unlock()
	if !slices.Equal(bind.ports, []uint16{0}) {
		t.Errorf("Open called with %v, want the system to choose", bind.ports)
	}
}

// diffLines names the keys of lines in only one of a and b.
func diffLines(a, b []string) []string {
	var out []string
	for _, pair := range [][2][]string{{a, b}, {b, a}} {
		for _, l := range pair[0] {
			if !slices.Contains(pair[1], l) {
				k, _, _ := strings.Cut(l, "=")
				out = append(out, k)
			}
		}
	}
	return out
}

func TestDeviceLost(t *testing.T) {
	ctx := limit(t)
	key := fakehub.NewKey(t)
	hub := fakehub.Start(t, fakehub.Options{Client: key.Public})
	dev := newTestTUN()
	nc := &fake.NetConfig{}
	tn, err := Up(hubConfig(key, hub), dev, nc, newTestClock())
	if err != nil {
		t.Fatal(err)
	}
	waitHandshake(t, ctx, tn)

	// Not fatal: the device goes on reading. The second error is taken only
	// by the read after the first.
	dev.Fail(tun.ErrTooManySegments)
	dev.Fail(tun.ErrTooManySegments)
	dev.Fail(tun.ErrTooManySegments)
	if _, err := tn.Stats(); err != nil {
		t.Errorf("Stats after a harmless read error: %v", err)
	}

	dev.Fail(os.ErrInvalid)
	await(t, ctx, tn.eng().Wait(), "the device closes itself")
	if s, err := tn.Stats(); !errors.Is(err, ErrDeviceLost) || s != (Stats{}) {
		t.Errorf("Stats = %+v, %v", s, err)
	}
	if nc.Resets != 0 {
		t.Error("reset before Close")
	}
	if err := closeTunnel(t, tn); err != nil {
		t.Errorf("Close: %v", err)
	}
	if nc.Resets != 1 || len(nc.Interfaces) != 0 || dev.Closes() != 1 {
		t.Errorf("%d resets, left %v, TUN closed %d times", nc.Resets, nc.Interfaces, dev.Closes())
	}
	if _, err := tn.Stats(); !errors.Is(err, ErrClosed) {
		t.Errorf("Stats after Close: %v", err)
	}
}
