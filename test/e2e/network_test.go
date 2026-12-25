package e2e

import (
	"net/netip"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/device"

	"github.com/blue126/remotecc-client/internal/app/daemon"
	"github.com/blue126/remotecc-client/internal/core/bundle"
	"github.com/blue126/remotecc-client/internal/core/codes"
	"github.com/blue126/remotecc-client/internal/core/control"
	"github.com/blue126/remotecc-client/internal/port"
	"github.com/blue126/remotecc-client/internal/port/fake"
	"github.com/blue126/remotecc-client/test/e2e/fakehub"
)

// recoverTime is the most that may pass from an event of the network until
// the next handshake is complete (R2).
const recoverTime = 60 * time.Second

// lastHandshake returns the time of the last handshake, zero without one.
func (m *machine) lastHandshake() time.Time {
	m.t.Helper()
	_, s := m.do("status")
	if s.LastHandshake == nil {
		return time.Time{}
	}
	at, err := time.Parse(time.RFC3339, *s.LastHandshake)
	if err != nil {
		m.t.Fatal(err)
	}
	return at
}

// quiet waits until a handshake from now on shows as later than the last
// one, and the Hub does not drop it as too soon. The wait is short of the
// time after which WireGuard alone would start one.
func (m *machine) quiet() time.Time {
	m.t.Helper()
	last := m.lastHandshake()
	time.Sleep(max(time.Until(last.Add(time.Second)), 2*device.HandshakeInitationRate))
	return last
}

// TestDaemonAfterNetEvent has the computer wake or change the network while
// the handshake is recent: a new one follows, on the same interface.
func TestDaemonAfterNetEvent(t *testing.T) {
	events := &fake.NetEvents{}
	key := fakehub.NewKey(t)
	m := newMachine(t, fakehub.Options{Client: key.Public})
	m.install(key)
	t.Cleanup(m.stop)
	m.start(func(d *daemon.Deps) { d.NetEvents = events })
	begin := time.Now()
	m.want("up", "OK")
	for _, kind := range []port.NetEventKind{port.NetworkChanged, port.Wake} {
		last := m.quiet()
		sent := time.Now()
		events.Emit(port.NetEvent{Kind: kind})
		eventually(t, m.ctx, "a handshake", func() bool { return m.lastHandshake().After(last) })
		if took := time.Since(sent); took > recoverTime {
			t.Errorf("%s: a handshake after %v", kind, took)
		}
	}
	m.connected(begin)
	if devs, _ := m.interfaces(); len(devs) != 1 || m.nc.Resets != 0 {
		t.Errorf("%d interfaces, %d resets", len(devs), m.nc.Resets)
	}
}

// TestDaemonChangesToAnUnknownNetwork has 加速 joined, and the computer
// change to a network that the entry of 加速 does not answer: a handshake
// over 普通 follows, and data passes.
func TestDaemonChangesToAnUnknownNetwork(t *testing.T) {
	const fast, plain = bundle.RouteAccelerated, bundle.RouteDirect
	events := &fake.NetEvents{}
	key := fakehub.NewKey(t)
	m := newMachine(t, fakehub.Options{Client: key.Public})
	m.installBundle(&bundle.Bundle{
		DeviceID: "demo", VMHostname: "oci-hub-vm1", IssuedAt: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		DesktopURL: "https://" + fakehub.Gateway.String() + ":8443/", TLSCertificateSHA256: [32]byte{1},
		Root: bundle.RootPart{
			WGKeyFile:     bundle.NewSecret(key.File()),
			HubPublicKey:  m.hub.Key.Public,
			DeviceAddress: netip.PrefixFrom(fakehub.DeviceAddress, 32),
			Gateway:       fakehub.Gateway,
			Endpoints: []bundle.Endpoint{ // the first is selected
				{Name: fast, Host: m.hub.Relay.Addr().String()},
				{Name: plain, Host: m.hub.Endpoint.Addr().String()},
			},
			MTU: bundle.DefaultMTU,
		},
	})
	t.Cleanup(m.stop)
	m.start(func(d *daemon.Deps) { d.NetEvents = events })
	m.want("up", "OK")
	on := func(active string, join control.AccelJoin) func() bool {
		return func() bool {
			_, s := m.do("status")
			return s.RouteActive != nil && *s.RouteActive == active && s.AccelJoin == join
		}
	}
	eventually(t, m.ctx, "加速", on(fast, control.AccelJoinJoined))
	last := m.quiet()
	m.settle()
	m.hub.Block(m.hub.Relay, true)
	sent := time.Now()
	events.Emit(port.NetEvent{Kind: port.NetworkChanged})
	eventually(t, m.ctx, "普通", on(plain, control.AccelJoinJoining))
	eventually(t, m.ctx, "a handshake", func() bool { return m.lastHandshake().After(last) })
	if took := time.Since(sent); took > recoverTime {
		t.Errorf("a handshake after %v", took)
	}
	answer, err := fakehub.Ask(m.ctx, m.current(), "udp", fakehub.Gateway, "elsewhere")
	if err != nil || answer != fakehub.Reply("elsewhere") {
		t.Errorf("answer %q, %v", answer, err)
	}
	if devs, _ := m.interfaces(); len(devs) != 1 || m.nc.Resets != 0 {
		t.Errorf("%d interfaces, %d resets", len(devs), m.nc.Resets)
	}
}

// TestDaemonRouteConflict has another interface take the route to the
// gateway while the tunnel carries data, and give it back.
func TestDaemonRouteConflict(t *testing.T) {
	events := &fake.NetEvents{}
	key := fakehub.NewKey(t)
	m := newMachine(t, fakehub.Options{Client: key.Public})
	m.install(key)
	t.Cleanup(m.stop)
	m.start(func(d *daemon.Deps) { d.NetEvents = events })
	begin := time.Now()
	m.want("up", "OK")
	m.connected(begin)
	m.settle() // the stack is about to close

	m.nc.SetConflict(true, nil)
	events.Emit(port.NetEvent{Kind: port.RoutesChanged})
	eventually(t, m.ctx, "the conflict", func() bool {
		code, s := m.do("status")
		return code == "OK" && s.Problem != nil && *s.Problem == codes.RouteConflict && s.Tunnel == control.TunnelStateConnecting
	})
	m.want("up", "ROUTE_CONFLICT")
	time.Sleep(6 * time.Second) // one more attempt
	if devs, _ := m.interfaces(); len(devs) != 1 || devs[0].closes.Load() != 1 {
		t.Errorf("%d interfaces, the first closed %d times", len(devs), devs[0].closes.Load())
	}

	free := time.Now()
	m.nc.SetConflict(false, nil)
	eventually(t, m.ctx, "the tunnel", func() bool {
		_, s := m.do("status")
		return s.Tunnel == control.TunnelStateUp && s.Problem == nil && s.LastHandshake != nil
	})
	m.want("up", "OK")
	m.connected(free)
	if devs, _ := m.interfaces(); len(devs) != 2 {
		t.Errorf("%d interfaces", len(devs))
	}
}
