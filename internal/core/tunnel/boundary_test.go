package tunnel

import (
	"context"
	"encoding/hex"
	"net"
	"net/netip"
	"testing"
	"time"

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
