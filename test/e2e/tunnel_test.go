package e2e

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/blue126/remotecc-client/internal/core/bundle"
	"github.com/blue126/remotecc-client/internal/core/trust"
	"github.com/blue126/remotecc-client/internal/core/tunnel"
	"github.com/blue126/remotecc-client/internal/port/fake"
	"github.com/blue126/remotecc-client/test/e2e/fakehub"
)

const (
	window   = 120 * time.Second
	waitStep = 5 * time.Millisecond
)

// limit returns a context that bounds everything a test waits for.
func limit(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	t.Cleanup(cancel)
	return ctx
}

// eventually polls until ok holds.
func eventually(t *testing.T, ctx context.Context, what string, ok func() bool) {
	t.Helper()
	for !ok() {
		select {
		case <-ctx.Done():
			t.Fatalf("timeout: %s", what)
		case <-time.After(waitStep):
		}
	}
}

// client is a tunnel on a network stack of its own.
type client struct {
	net   *fakehub.Net
	tn    *tunnel.Tunnel
	nc    *fake.NetConfig
	clock *fake.Clock
}

// connect brings up the tunnel of a client. The stack gets the MTU that the
// configuration asks for, as any caller has to see to.
func connect(t *testing.T, cfg tunnel.Config) *client {
	t.Helper()
	c := &client{
		net:   fakehub.NewNet(t, cfg.EffectiveMTU(), cfg.DeviceAddress),
		nc:    &fake.NetConfig{},
		clock: fake.NewClock(time.Now()),
	}
	tn, err := tunnel.Up(cfg, c.net, c.nc, c.clock)
	if err != nil {
		t.Fatal(err)
	}
	c.tn = tn
	t.Cleanup(func() {
		c.net.MustSettle(t)
		if err := fakehub.Within(t, "Close", tn.Close); err != nil {
			t.Errorf("Close: %v", err)
		}
		if c.nc.Resets != 1 || len(c.nc.Interfaces) != 0 {
			t.Errorf("%d resets, left %v", c.nc.Resets, c.nc.Interfaces)
		}
	})
	return c
}

// handshake waits for a handshake and lets the self-check see it.
func (c *client) handshake(t *testing.T, ctx context.Context) tunnel.Stats {
	t.Helper()
	var s tunnel.Stats
	eventually(t, ctx, "handshake", func() bool {
		var err error
		if s, err = c.tn.Stats(); err != nil {
			t.Fatal(err)
		}
		return !s.LastHandshake.IsZero()
	})
	result := c.selfCheck(ctx)
	eventually(t, ctx, "self-check", func() bool {
		select {
		case err := <-result:
			if err != nil {
				t.Fatalf("SelfCheck: %v", err)
			}
			return true
		default:
			c.clock.Advance(200 * time.Millisecond)
			return false
		}
	})
	return s
}

func (c *client) selfCheck(ctx context.Context) <-chan error {
	result := make(chan error, 1)
	go func() { result <- c.tn.SelfCheck(ctx) }()
	return result
}

func config(key fakehub.Key, hub *fakehub.Hub) tunnel.Config {
	return tunnel.Config{
		WGKeyFile:     bundle.NewSecret(key.File()),
		HubPublicKey:  hub.Key.Public,
		Endpoint:      hub.Endpoint,
		Gateway:       fakehub.Gateway,
		DeviceAddress: fakehub.DeviceAddress,
	}
}

// exchange talks to the workspace over TCP and UDP and checks that it sees
// the device address.
func exchange(t *testing.T, ctx context.Context, c *client, hub *fakehub.Hub) {
	t.Helper()
	payloads := map[string]string{
		"tcp": "over tcp " + strings.Repeat("x", 5000), // several packets
		"udp": "over udp",
	}
	for proto, payload := range payloads {
		answer, err := fakehub.Ask(ctx, c.net, proto, fakehub.Gateway, payload)
		if err != nil || answer != fakehub.Reply(payload) {
			t.Fatalf("%s: answer of %d bytes, %v", proto, len(answer), err)
		}
	}
	requests := hub.Requests()
	if len(requests) != len(payloads) {
		t.Errorf("the workspace received %d requests", len(requests))
	}
	for _, r := range requests {
		if r.From.Addr() != fakehub.DeviceAddress || r.To != fakehub.Gateway || r.Payload != payloads[r.Proto] {
			t.Errorf("the workspace received %s from %v to %v", r.Proto, r.From, r.To)
		}
	}
}

func TestTunnel(t *testing.T) {
	ctx := limit(t)
	key := fakehub.NewKey(t)
	hub := fakehub.Start(t, fakehub.Options{Client: key.Public})
	cfg := config(key, hub)
	cfg.Bind = hub.ClientBind()
	before := time.Now()
	c := connect(t, cfg)
	s := c.handshake(t, ctx)
	if s.LastHandshake.Before(before.Round(0)) || s.LastHandshake.After(time.Now()) {
		t.Errorf("handshake at %v, not since %v", s.LastHandshake, before)
	}
	want := fake.NetConfigEntry{
		Local: fakehub.DeviceAddress, Peer: fakehub.Gateway,
		Route: netip.PrefixFrom(fakehub.Gateway, 32), MTU: 1280,
	}
	if got := c.nc.Interfaces["go"]; len(c.nc.Interfaces) != 1 || got != want {
		t.Errorf("configured %+v", c.nc.Interfaces)
	}
	exchange(t, ctx, c, hub)

	if err := c.net.Settle(ctx); err != nil {
		t.Fatal(err)
	}
	var traffic fakehub.Traffic
	eventually(t, ctx, "the counters agree with the network", func() bool {
		traffic = hub.Traffic()
		s, err := c.tn.Stats()
		if err != nil {
			t.Fatal(err)
		}
		return s.TxBytes == traffic.ClientSentBytes && s.RxBytes == traffic.ClientReceivedBytes
	})
	if traffic.ClientSentBytes < 5000 || traffic.ClientReceivedBytes < 5000 || traffic.ClientSentBytes == traffic.ClientReceivedBytes {
		t.Errorf("traffic %+v proves nothing", traffic)
	}
	if traffic.HubSentInitiations != 0 {
		t.Errorf("the Hub started %d handshakes", traffic.HubSentInitiations)
	}
}

// vector opens a published test bundle.
func vector(t *testing.T, name string) *bundle.Bundle {
	t.Helper()
	dir := filepath.Join("..", "..", "docs", "contracts", "testdata", "bundle-v3")
	read := func(elem ...string) []byte {
		data, err := os.ReadFile(filepath.Join(append([]string{dir}, elem...)...))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	// The set is a sequence of two-line key files.
	var keys []trust.PublicKey
	lines := bytes.SplitAfter(read("bundle-keyset.pub"), []byte("\n"))
	for i := 0; i+1 < len(lines); i += 2 {
		k, err := trust.ParsePublicKey(append(bytes.Clone(lines[i]), lines[i+1]...))
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, k)
	}
	set, err := trust.NewBundleKeys(keys...)
	if err != nil {
		t.Fatal(err)
	}
	b, err := bundle.Open(read(name, bundle.OuterZipName), read(name, bundle.OuterDigestName), set)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestMTU takes the MTU of manifests with and without one to both the
// interface and its configuration.
func TestMTU(t *testing.T) {
	for name, want := range map[string]int{"ok-base": 1420, "ok-no-mtu": 1280} {
		t.Run(name, func(t *testing.T) {
			ctx := limit(t)
			key := fakehub.NewKey(t)
			hub := fakehub.Start(t, fakehub.Options{Client: key.Public})
			cfg := config(key, hub)
			cfg.MTU = vector(t, name).Root.MTU
			cfg.Bind = hub.ClientBind()
			c := connect(t, cfg)
			if got, err := c.net.MTU(); err != nil || got != want {
				t.Errorf("the interface has MTU %d, %v", got, err)
			}
			if got := c.nc.Interfaces["go"].MTU; got != want {
				t.Errorf("configured MTU %d", got)
			}
			c.handshake(t, ctx)
			exchange(t, ctx, c, hub)
		})
	}
}

// checkRound lets one client try to reach one Hub. With want nil it has to
// succeed, otherwise the self-check has to wait up to the end of the window
// and then fail. It returns what crossed the network.
func checkRound(t *testing.T, opts fakehub.Options, otherKey bool, want error) fakehub.Traffic {
	t.Helper()
	ctx := limit(t)
	key := fakehub.NewKey(t)
	opts.Client = key.Public
	hub := fakehub.Start(t, opts)
	cfg := config(key, hub)
	cfg.Bind = hub.ClientBind()
	if otherKey {
		cfg.HubPublicKey = fakehub.NewKey(t).Public
	}
	c := connect(t, cfg)
	if err := hub.WaitTraffic(ctx, func(tr fakehub.Traffic) bool {
		return tr.HubInitiations > 0 && (tr.HubResponses > 0 || otherKey)
	}); err != nil {
		t.Fatalf("no request reached the Hub: %v", err)
	}
	if want == nil {
		c.handshake(t, ctx)
		return hub.Traffic()
	}

	result := c.selfCheck(ctx)
	// A pending timer means that the tracking has finished a read without a
	// result.
	noResultYet := func() {
		t.Helper()
		if err := c.clock.BlockUntil(ctx, 1); err != nil {
			t.Fatal(err)
		}
	}
	noResultYet()
	c.clock.Advance(window - time.Millisecond)
	noResultYet()
	select {
	case err := <-result:
		t.Fatalf("SelfCheck = %v before the end of the window", err)
	default:
	}
	c.clock.Advance(time.Millisecond)
	if err := <-result; !errors.Is(err, want) {
		t.Errorf("SelfCheck = %v, want %v", err, want)
	}
	if s, err := c.tn.Stats(); err != nil || !s.LastHandshake.IsZero() || s.TxBytes == 0 || s.RxBytes != 0 {
		t.Errorf("Stats = %+v, %v", s, err)
	}
	return hub.Traffic()
}

func TestHubDoesNotAnswer(t *testing.T) {
	t.Run("silent", func(t *testing.T) {
		tr := checkRound(t, fakehub.Options{DropResponses: true}, false, tunnel.ErrNoHandshake)
		if tr.HubResponses == 0 || tr.ClientReceived != 0 {
			t.Errorf("traffic %+v", tr)
		}
	})
	t.Run("answering", func(t *testing.T) { checkRound(t, fakehub.Options{}, false, nil) })
}

func TestWrongHubKey(t *testing.T) {
	t.Run("wrong", func(t *testing.T) {
		tr := checkRound(t, fakehub.Options{}, true, tunnel.ErrNoHandshake)
		if tr.HubResponses != 0 || tr.ClientReceived != 0 {
			t.Errorf("traffic %+v", tr)
		}
	})
	t.Run("right", func(t *testing.T) { checkRound(t, fakehub.Options{}, false, nil) })
}

// TestLoopbackUDP uses real UDP sockets on both sides. It needs permission
// to bind one; with REMOTECC_REQUIRE_UDP=1 lacking it is a failure.
func TestLoopbackUDP(t *testing.T) {
	// Probe the sockets the default bind opens: wildcard udp4 and udp6.
	for _, network := range []string{"udp4", "udp6"} {
		probe, err := net.ListenUDP(network, nil)
		switch {
		case err == nil:
			_ = probe.Close()
		case errors.Is(err, os.ErrPermission) && os.Getenv("REMOTECC_REQUIRE_UDP") != "1":
			t.Skipf("no permission to bind a %s port: %v", network, err)
		default:
			t.Fatal(err)
		}
	}

	ctx := limit(t)
	key := fakehub.NewKey(t)
	hub := fakehub.Start(t, fakehub.Options{Client: key.Public, UDP: true})
	c := connect(t, config(key, hub)) // with the default bind
	c.handshake(t, ctx)
	exchange(t, ctx, c, hub)
}
