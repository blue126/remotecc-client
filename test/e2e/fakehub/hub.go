package fakehub

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
)

// Addresses of the fake Hub and its client, all reserved for documentation.
var (
	// Gateway is the inner address of the Hub that clients may use.
	Gateway = netip.MustParseAddr("192.0.2.10")
	// Other is a second inner address of the Hub, out of bounds for clients.
	Other = netip.MustParseAddr("192.0.2.11")
	// DeviceAddress is the inner address of the client.
	DeviceAddress = netip.MustParseAddr("198.51.100.20")

	hubEndpoint  = netip.MustParseAddrPort("203.0.113.30:51824")
	hubRelay     = netip.MustParseAddrPort("203.0.113.31:51824")
	clientSource = netip.MustParseAddrPort("203.0.113.40:40000")
)

// ServicePort is the TCP and UDP port of the services, on both addresses.
const ServicePort = 7001

// EchoPort is the TCP port, on Gateway, of a service that sends back what it
// receives as it comes, for a session that lasts.
const EchoPort = 7002

// ioLimit bounds every network operation of a service and every cleanup.
const ioLimit = 20 * time.Second

// Request is something a service of the fake workspace received.
type Request struct {
	Proto   string // "tcp" or "udp"
	To      netip.Addr
	From    netip.AddrPort
	Payload string
}

// Options for Start. The zero value of an option is usable, except for
// Client.
type Options struct {
	// Client is the public key of the only client.
	Client [32]byte
	// DropResponses makes the Hub lose its handshake responses.
	DropResponses bool
	// UDP uses real UDP sockets instead of the in-memory network.
	UDP bool
}

// Hub is a WireGuard device with its own network stack on which the services
// of the fake workspace run. It starts a handshake of its own only on
// StartHandshake; wireguard-go on it may still send an initiation by itself,
// to retransmit an unanswered one after RekeyTimeout, or when it has packets
// for the client and no usable keypair.
type Hub struct {
	// Key is the Hub's key.
	Key Key
	// Endpoint is where clients reach the Hub.
	Endpoint netip.AddrPort
	// Relay is a second address of the Hub, as another route to it, at the
	// same port. It exists only on the in-memory network.
	Relay netip.AddrPort

	client  [32]byte
	network *network // nil with real UDP
	dev     *device.Device
	net     *Net

	requests watched[[]Request]
	stop     []func()
	serving  sync.WaitGroup
	udp      map[netip.Addr]net.PacketConn
}

// Start starts a Hub, which is stopped when the test ends. Each round of a
// test needs its own: a Hub remembers the handshakes of its client.
func Start(t testing.TB, opts Options) *Hub {
	t.Helper()
	h := &Hub{Key: NewKey(t), Endpoint: hubEndpoint, client: opts.Client, udp: map[netip.Addr]net.PacketConn{}}
	h.net = NewNet(t, device.DefaultMTU, Gateway, Other)
	var bind conn.Bind
	if opts.UDP {
		bind = conn.NewDefaultBind()
	} else {
		h.network = newNetwork(opts.DropResponses)
		h.Relay = hubRelay
		bind = h.network.hub
	}
	h.dev = device.NewDevice(h.net, bind, device.NewLogger(device.LogLevelSilent, ""))
	t.Cleanup(func() { h.close(t) })
	err := h.dev.IpcSet(fmt.Sprintf("private_key=%s\npublic_key=%s\nallowed_ip=%s/32\n",
		hexKey(h.Key.Private), hexKey(opts.Client), DeviceAddress))
	if err != nil {
		t.Fatal(err)
	}
	if err := h.dev.Up(); err != nil {
		t.Fatal(err)
	}
	if opts.UDP {
		h.Endpoint = netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), h.listenPort(t))
	}
	for _, addr := range []netip.Addr{Gateway, Other} {
		h.serve(t, netip.AddrPortFrom(addr, ServicePort))
	}
	h.echo(t, netip.AddrPortFrom(Gateway, EchoPort))
	return h
}

func (h *Hub) listenPort(t testing.TB) uint16 {
	t.Helper()
	text, err := h.dev.IpcGet()
	if err != nil {
		t.Fatal(err)
	}
	for line := range strings.Lines(text) {
		if value, ok := strings.CutPrefix(line, "listen_port="); ok {
			port, err := strconv.ParseUint(strings.TrimSpace(value), 10, 16)
			if err != nil {
				t.Fatal(err)
			}
			return uint16(port)
		}
	}
	t.Fatal("the Hub does not listen")
	return 0
}

// ClientBind returns the client's end of the in-memory network.
func (h *Hub) ClientBind() conn.Bind { return h.network.client }

// SendFrom makes from the source that the client sees on the Hub's packets
// from now on, on the in-memory network; it starts as Endpoint. The Hub
// receives at Endpoint and Relay whatever from is.
func (h *Hub) SendFrom(from netip.AddrPort) { h.network.sendFrom(from) }

// Block sets whether the Hub loses what the client sends to at, Endpoint or
// Relay, from now on, on the in-memory network: the entry of that route is
// closed to the network of the client.
func (h *Hub) Block(at netip.AddrPort, lost bool) { h.network.block(at, lost) }

// StartHandshake makes the Hub send one handshake initiation to its client,
// where it last heard from it, and does not wait for the handshake. Like a
// route switch of the client, it expires the Hub's keypairs first, which
// lifts wireguard-go's limit of one initiation per RekeyTimeout.
func (h *Hub) StartHandshake() error {
	peer := h.dev.LookupPeer(device.NoisePublicKey(h.client))
	if peer == nil {
		return fmt.Errorf("the Hub has no peer %x", h.client)
	}
	peer.ExpireCurrentKeypairs()
	return peer.SendHandshakeInitiation(false)
}

// Traffic returns what has crossed the in-memory network so far.
func (h *Hub) Traffic() Traffic { return h.network.traffic.get() }

// WaitTraffic waits until ok holds for the traffic.
func (h *Hub) WaitTraffic(ctx context.Context, ok func(Traffic) bool) error {
	return h.network.traffic.wait(ctx, ok)
}

// Requests returns everything the services have received.
func (h *Hub) Requests() []Request { return slices.Clone(h.requests.get()) }

// WaitRequest waits until a service has received payload.
func (h *Hub) WaitRequest(ctx context.Context, payload string) error {
	return h.requests.wait(ctx, func(all []Request) bool {
		return slices.ContainsFunc(all, func(r Request) bool { return r.Payload == payload })
	})
}

// SendUDP sends a datagram to the client through the established session,
// from the UDP service on the inner address from.
func (h *Hub) SendUDP(from netip.Addr, to netip.AddrPort, payload string) error {
	_, err := h.udp[from].WriteTo([]byte(payload), net.UDPAddrFromAddrPort(to))
	return err
}

// Reply is what a service answers to payload.
func Reply(payload string) string { return "reply to " + payload }

func (h *Hub) record(proto string, to netip.Addr, from net.Addr, payload []byte) {
	r := Request{Proto: proto, To: to, From: netip.MustParseAddrPort(from.String()), Payload: string(payload)}
	h.requests.update(func(all *[]Request) { *all = append(*all, r) })
}

// serve starts a TCP service, which reads up to the end of input, and a UDP
// service, which answers every datagram.
func (h *Hub) serve(t testing.TB, at netip.AddrPort) {
	t.Helper()
	listener, err := h.net.ListenTCPAddrPort(at)
	if err != nil {
		t.Fatal(err)
	}
	h.stop = append(h.stop, func() {
		listener.Shutdown() // wakes Accept, which Close does not
		_ = listener.Close()
	})
	h.serving.Go(func() {
		for {
			c, err := listener.Accept()
			if err != nil {
				return
			}
			from := c.RemoteAddr() // nil once the client has reset the connection
			h.serving.Go(func() {
				defer c.Close()
				if from == nil {
					return
				}
				_ = c.SetDeadline(time.Now().Add(ioLimit))
				payload, err := io.ReadAll(c)
				if err != nil {
					return
				}
				h.record("tcp", at.Addr(), from, payload)
				_, _ = io.WriteString(c, Reply(string(payload)))
			})
		}
	})

	packets, err := h.net.ListenUDPAddrPort(at)
	if err != nil {
		t.Fatal(err)
	}
	h.udp[at.Addr()] = packets
	h.stop = append(h.stop, func() { _ = packets.Close() })
	h.serving.Go(func() {
		buf := make([]byte, device.DefaultMTU)
		for {
			n, from, err := packets.ReadFrom(buf)
			if err != nil {
				return
			}
			h.record("udp", at.Addr(), from, buf[:n])
			_, _ = packets.WriteTo([]byte(Reply(string(buf[:n]))), from)
		}
	})
}

// echo starts the service at EchoPort.
func (h *Hub) echo(t testing.TB, at netip.AddrPort) {
	t.Helper()
	listener, err := h.net.ListenTCPAddrPort(at)
	if err != nil {
		t.Fatal(err)
	}
	h.stop = append(h.stop, func() {
		listener.Shutdown()
		_ = listener.Close()
	})
	h.serving.Go(func() {
		for {
			c, err := listener.Accept()
			if err != nil {
				return
			}
			h.serving.Go(func() {
				defer c.Close()
				buf := make([]byte, device.DefaultMTU)
				for {
					_ = c.SetDeadline(time.Now().Add(ioLimit))
					n, err := c.Read(buf)
					if err != nil {
						return
					}
					if _, err := c.Write(buf[:n]); err != nil {
						return
					}
				}
			})
		}
	})
}

func (h *Hub) close(t testing.TB) {
	t.Helper()
	Within(t, "the services stop", func() struct{} {
		for _, stop := range h.stop {
			stop()
		}
		h.serving.Wait()
		return struct{}{}
	})
	h.net.MustSettle(t)
	Within(t, "the Hub closes", func() struct{} { h.dev.Close(); return struct{}{} })
}

// Ask sends payload to the service at addr from the client's stack n and
// returns the answer.
func Ask(ctx context.Context, n *Net, proto string, addr netip.Addr, payload string) (string, error) {
	c, err := n.DialContext(ctx, proto, netip.AddrPortFrom(addr, ServicePort).String())
	if err != nil {
		return "", err
	}
	defer c.Close()
	if err := c.SetDeadline(time.Now().Add(ioLimit)); err != nil {
		return "", err
	}
	if _, err := io.WriteString(c, payload); err != nil {
		return "", err
	}
	if half, ok := c.(interface{ CloseWrite() error }); ok {
		if err := half.CloseWrite(); err != nil {
			return "", err
		}
		answer, err := io.ReadAll(c)
		return string(answer), err
	}
	buf := make([]byte, device.DefaultMTU)
	k, err := c.Read(buf)
	return string(buf[:k]), err
}
