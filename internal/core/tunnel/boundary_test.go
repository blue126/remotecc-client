package tunnel

import (
	"context"
	"encoding/hex"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/device"

	"github.com/blue126/remotecc-client/internal/core/bundle"
	"github.com/blue126/remotecc-client/internal/port/fake"
	"github.com/blue126/remotecc-client/test/e2e/fakehub"
)

// boundary is a client on a network stack, in a session with a Hub that has
// a second inner address.
type boundary struct {
	ctx  context.Context
	hub  *fakehub.Hub
	net  *fakehub.Net
	tn   *Tunnel
	conn net.PacketConn // on the device address
}

const clientPort = 7100

func newBoundary(t *testing.T) *boundary {
	t.Helper()
	b := &boundary{ctx: limit(t)}
	key := fakehub.NewKey(t)
	b.hub = fakehub.Start(t, fakehub.Options{Client: key.Public})
	b.net = fakehub.NewNet(t, bundle.DefaultMTU, fakehub.DeviceAddress)
	tn, err := Up(hubConfig(key, b.hub), b.net, &fake.NetConfig{}, newTestClock())
	if err != nil {
		t.Fatal(err)
	}
	b.tn = tn
	t.Cleanup(func() {
		b.net.MustSettle(t)
		if err := closeTunnel(t, tn); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	b.conn, err = b.net.ListenUDPAddrPort(netip.AddrPortFrom(fakehub.DeviceAddress, clientPort))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = b.conn.Close() }) // runs before the one above
	if err := b.conn.SetDeadline(time.Now().Add(20 * time.Second)); err != nil {
		t.Fatal(err)
	}
	waitHandshake(t, b.ctx, tn)
	// The first exchange also confirms the session for the Hub.
	b.send(t, fakehub.Gateway, "hello")
	b.receive(t, fakehub.Gateway, fakehub.Reply("hello"))
	return b
}

func (b *boundary) send(t *testing.T, to netip.Addr, payload string) {
	t.Helper()
	addr := net.UDPAddrFromAddrPort(netip.AddrPortFrom(to, fakehub.ServicePort))
	if _, err := b.conn.WriteTo([]byte(payload), addr); err != nil {
		t.Fatal(err)
	}
}

// receive checks that the next datagram at the client is this one.
func (b *boundary) receive(t *testing.T, from netip.Addr, payload string) {
	t.Helper()
	buf := make([]byte, 1500)
	n, addr, err := b.conn.ReadFrom(buf)
	if err != nil {
		t.Fatalf("waiting for %q: %v", payload, err)
	}
	if got := string(buf[:n]); got != payload || addr.String() != netip.AddrPortFrom(from, fakehub.ServicePort).String() {
		t.Fatalf("received %q from %v, want %q from %v", got, addr, payload, from)
	}
}

// relax gives the client's peer the second address as well.
func (b *boundary) relax(t *testing.T) {
	t.Helper()
	err := b.tn.eng().IpcSet("public_key=" + hex.EncodeToString(b.hub.Key.Public[:]) +
		"\nupdate_only=true\nallowed_ip=" + fakehub.Other.String() + "/32\n")
	if err != nil {
		t.Fatal(err)
	}
}

func TestOutboundStaysInBounds(t *testing.T) {
	b := newBoundary(t)
	b.send(t, fakehub.Other, "outbound, not allowed")
	// Packets keep their order, so when this one is answered the one before
	// would have been delivered.
	b.send(t, fakehub.Gateway, "probe")
	b.receive(t, fakehub.Gateway, fakehub.Reply("probe"))

	b.relax(t)
	b.send(t, fakehub.Other, "outbound, allowed")
	b.receive(t, fakehub.Other, fakehub.Reply("outbound, allowed"))

	// The service on the other address has answered the second datagram, so
	// it would have recorded the first one.
	var got []string
	for _, r := range b.hub.Requests() {
		if r.To == fakehub.Other {
			got = append(got, r.Payload)
		}
	}
	if len(got) != 1 || got[0] != "outbound, allowed" {
		t.Errorf("the other address received %q", got)
	}
}

func TestInboundStaysInBounds(t *testing.T) {
	b := newBoundary(t)
	client := netip.AddrPortFrom(fakehub.DeviceAddress, clientPort)
	hubSends := func(from netip.Addr, payload string) {
		t.Helper()
		before := b.hub.Traffic().ClientReceived
		if err := b.hub.SendUDP(from, client, payload); err != nil {
			t.Fatal(err)
		}
		// The packet reaches the client's device in any case.
		if err := b.hub.WaitTraffic(b.ctx, func(tr fakehub.Traffic) bool { return tr.ClientReceived > before }); err != nil {
			t.Fatal(err)
		}
	}
	hubSends(fakehub.Other, "inbound, not allowed")
	hubSends(fakehub.Gateway, "probe")
	b.receive(t, fakehub.Gateway, "probe") // and not the one before

	b.relax(t)
	hubSends(fakehub.Other, "inbound, allowed")
	b.receive(t, fakehub.Other, "inbound, allowed")
	if n := b.hub.Traffic().HubSentInitiations; n != 0 {
		t.Errorf("the Hub started %d handshakes", n)
	}
}

// endpoint returns what the device has as the address of the Hub.
func (b *boundary) endpoint(t *testing.T) string {
	t.Helper()
	text, err := b.tn.eng().IpcGet()
	if err != nil {
		t.Fatal(err)
	}
	for line := range strings.Lines(text) {
		if v, ok := strings.CutPrefix(strings.TrimSuffix(line, "\n"), "endpoint="); ok {
			return v
		}
	}
	return ""
}

// TestSessionKeepsAcrossSetEndpoint changes the address of the Hub to one
// where nobody is, and back, with the same socket and the same session.
func TestSessionKeepsAcrossSetEndpoint(t *testing.T) {
	b := newBoundary(t)
	initiations := b.hub.Traffic().HubInitiations

	if err := b.tn.SetEndpoint(b.hub.Endpoint); err != nil { // in place, to the same
		t.Fatal(err)
	}
	b.send(t, fakehub.Gateway, "same")
	b.receive(t, fakehub.Gateway, fakehub.Reply("same"))

	nowhere := netip.MustParseAddrPort("203.0.113.99:51824")
	if err := b.tn.SetEndpoint(nowhere); err != nil {
		t.Fatal(err)
	}
	if got := b.endpoint(t); got != nowhere.String() {
		t.Errorf("endpoint %s", got)
	}
	sent := b.hub.Traffic().ClientSent
	b.send(t, fakehub.Gateway, "lost")
	// Sending is asynchronous: the packet has to be gone before the address
	// changes back.
	if err := b.hub.WaitTraffic(b.ctx, func(tr fakehub.Traffic) bool { return tr.ClientSent > sent }); err != nil {
		t.Fatal(err)
	}
	if err := b.tn.SetEndpoint(b.hub.Endpoint); err != nil {
		t.Fatal(err)
	}
	if got := b.endpoint(t); got != b.hub.Endpoint.String() {
		t.Errorf("endpoint %s", got)
	}
	b.send(t, fakehub.Gateway, "back")
	b.receive(t, fakehub.Gateway, fakehub.Reply("back"))

	if n := b.hub.Traffic().HubInitiations; n != initiations {
		t.Errorf("%d handshakes, %d before", n, initiations)
	}
	for _, r := range b.hub.Requests() {
		if r.Payload == "lost" {
			t.Error("the Hub received what went elsewhere")
		}
	}
}

// TestHandshakeAfterSetEndpoint changes the address of the Hub in place
// and starts a handshake there, within RekeyTimeout of the first handshake,
// where wireguard-go alone would send no initiation: exactly one more
// initiation reaches the Hub, a new handshake completes, and the socket and
// the session stay.
func TestHandshakeAfterSetEndpoint(t *testing.T) {
	b := newBoundary(t)
	before := b.hub.Traffic().HubInitiations
	first, err := b.tn.Stats()
	if err != nil {
		t.Fatal(err)
	}
	// The Hub drops an initiation that comes within HandshakeInitationRate
	// of the one before it (flood protection), as a person switching routes
	// never would.
	time.Sleep(time.Until(first.LastHandshake.Add(2 * device.HandshakeInitationRate)))
	if err := b.tn.SetEndpoint(b.hub.Endpoint); err != nil {
		t.Fatal(err)
	}
	baseline, err := b.tn.Handshake()
	if err != nil {
		t.Fatal(err)
	}
	if since := time.Since(first.LastHandshake); since >= device.RekeyTimeout {
		t.Fatalf("handshake started %v after the first one, not within the rate limit", since)
	}
	if err := b.hub.WaitTraffic(b.ctx, func(tr fakehub.Traffic) bool { return tr.HubInitiations > before }); err != nil {
		t.Fatal(err)
	}
	b.handshakeAfter(t, first.LastHandshake)
	// The baseline is that of the first handshake, and the second counts.
	if s, err := b.tn.Stats(); err != nil || first.Responses != 1 || baseline != 1 || s.Responses != 2 {
		t.Errorf("responses %d, baseline %d, then %+v, %v", first.Responses, baseline, s, err)
	}
	b.send(t, fakehub.Gateway, "after")
	b.receive(t, fakehub.Gateway, fakehub.Reply("after"))
	if n := b.hub.Traffic().HubInitiations; n != before+1 {
		t.Errorf("%d handshakes, %d before", n, before)
	}
}

// handshakeAfter waits until the client has completed a handshake after
// then.
func (b *boundary) handshakeAfter(t *testing.T, then time.Time) {
	t.Helper()
	for {
		s, err := b.tn.Stats()
		if err != nil {
			t.Fatal(err)
		}
		if s.LastHandshake.After(then) {
			return
		}
		select {
		case <-b.ctx.Done():
			t.Fatal("no new handshake")
		case <-time.After(5 * time.Millisecond):
		}
	}
}

// sentTo returns how many packets the client has sent to addr.
func (b *boundary) sentTo(addr netip.AddrPort) int { return b.hub.Traffic().ClientSentTo[addr] }

// TestEndpointIgnoresSource has the Hub answer from its other address, with
// the session as it is: the client keeps the address it was given and sends
// nothing to the other one.
func TestEndpointIgnoresSource(t *testing.T) {
	b := newBoundary(t)
	b.hub.SendFrom(b.hub.Relay)
	b.send(t, fakehub.Gateway, "answered from elsewhere")
	b.receive(t, fakehub.Gateway, fakehub.Reply("answered from elsewhere"))
	// wireguard-go takes the address from a packet before it delivers it.
	if got := b.endpoint(t); got != b.hub.Endpoint.String() {
		t.Errorf("endpoint %s, want %s", got, b.hub.Endpoint)
	}
	b.send(t, fakehub.Gateway, "again")
	b.receive(t, fakehub.Gateway, fakehub.Reply("again"))
	if n := b.sentTo(b.hub.Relay); n != 0 {
		t.Errorf("%d packets to the other address", n)
	}
}

// TestSwitchIgnoresOldPath changes the address of the Hub in place and
// starts a handshake there, while the Hub keeps answering from the old
// address, the handshake response included: after the change the client
// sends nothing to the old address, and the exchange goes on.
func TestSwitchIgnoresOldPath(t *testing.T) {
	b := newBoundary(t)
	first, err := b.tn.Stats()
	if err != nil {
		t.Fatal(err)
	}
	// The Hub drops an initiation within HandshakeInitationRate of the one
	// before it.
	time.Sleep(time.Until(first.LastHandshake.Add(2 * device.HandshakeInitationRate)))
	if err := b.tn.SetEndpoint(b.hub.Relay); err != nil {
		t.Fatal(err)
	}
	// Every packet from here on reads the new address.
	old := b.sentTo(b.hub.Endpoint)
	if _, err := b.tn.Handshake(); err != nil {
		t.Fatal(err)
	}
	b.handshakeAfter(t, first.LastHandshake)
	b.send(t, fakehub.Gateway, "after")
	b.receive(t, fakehub.Gateway, fakehub.Reply("after"))
	if got := b.endpoint(t); got != b.hub.Relay.String() {
		t.Errorf("endpoint %s, want %s", got, b.hub.Relay)
	}
	if n := b.sentTo(b.hub.Endpoint); n != old {
		t.Errorf("%d packets to the old address after the switch", n-old)
	}
	if b.sentTo(b.hub.Relay) == 0 {
		t.Error("nothing went to the new address")
	}
}

// TestHubStartsHandshake has the Hub start a handshake from its other
// address: the client answers at the address it was given, the handshake
// completes, which is no response to one of the client, and nothing goes to
// the other address.
func TestHubStartsHandshake(t *testing.T) {
	b := newBoundary(t)
	first, err := b.tn.Stats()
	if err != nil {
		t.Fatal(err)
	}
	// The clock of Windows goes in steps: without the pause, both handshakes
	// could be at the same time.
	time.Sleep(time.Until(first.LastHandshake.Add(2 * device.HandshakeInitationRate)))
	sent := b.hub.Traffic().HubSentInitiations
	b.hub.SendFrom(b.hub.Relay)
	if err := b.hub.StartHandshake(); err != nil {
		t.Fatal(err)
	}
	if err := b.hub.WaitTraffic(b.ctx, func(tr fakehub.Traffic) bool { return tr.HubSentInitiations > sent }); err != nil {
		t.Fatal(err)
	}
	b.handshakeAfter(t, first.LastHandshake)
	if s, err := b.tn.Stats(); err != nil || s.Responses != first.Responses {
		t.Errorf("%d responses, %d before, %v", s.Responses, first.Responses, err)
	}
	b.send(t, fakehub.Gateway, "after")
	b.receive(t, fakehub.Gateway, fakehub.Reply("after"))
	if got := b.endpoint(t); got != b.hub.Endpoint.String() {
		t.Errorf("endpoint %s, want %s", got, b.hub.Endpoint)
	}
	if n := b.sentTo(b.hub.Relay); n != 0 {
		t.Errorf("%d packets to the other address", n)
	}
}
