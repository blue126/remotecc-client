package fakehub

import (
	"context"
	"encoding/binary"
	"maps"
	"net"
	"net/netip"
	"slices"
	"sync"

	"golang.zx2c4.com/wireguard/conn"
)

// WireGuard message types, the first byte of every packet.
const (
	typeInitiation = 1
	typeResponse   = 2
)

// watched is a value that tests can wait for.
type watched[T any] struct {
	mu      sync.Mutex
	value   T
	changed chan struct{}
}

func (w *watched[T]) update(f func(*T)) {
	w.mu.Lock()
	defer w.mu.Unlock()
	f(&w.value)
	if w.changed != nil {
		close(w.changed)
		w.changed = nil
	}
}

// wait returns once ok holds for the value, or with the error of ctx.
func (w *watched[T]) wait(ctx context.Context, ok func(T) bool) error {
	for {
		w.mu.Lock()
		if ok(w.value) {
			w.mu.Unlock()
			return nil
		}
		if w.changed == nil {
			w.changed = make(chan struct{})
		}
		changed := w.changed
		w.mu.Unlock()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-changed:
		}
	}
}

func (w *watched[T]) get() T {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.value
}

// Traffic counts what crossed the in-memory network.
type Traffic struct {
	// HubInitiations counts handshake initiations that the Hub received.
	HubInitiations int
	// HubResponses counts handshake responses that the Hub sent, dropped
	// ones included.
	HubResponses int
	// HubSentInitiations counts initiations sent by the Hub: those of
	// StartHandshake and any that wireguard-go on the Hub sends by itself
	// (retransmissions, packets without a usable keypair).
	HubSentInitiations int
	// ClientSent and ClientReceived count packets and bytes at the client.
	ClientSent, ClientReceived           int
	ClientSentBytes, ClientReceivedBytes uint64
	// ClientSentTo counts the packets of the client by destination, also
	// those to an address where nobody is. The map of a value that Traffic
	// returned does not change any more.
	ClientSentTo map[netip.AddrPort]int
}

// network connects the bind of one client with the bind of the Hub, which
// is reachable at two addresses.
type network struct {
	dropResponses bool
	client, hub   *memBind
	traffic       watched[Traffic]

	mu        sync.Mutex
	hubSource netip.AddrPort          // the source of the Hub's packets at the client
	blocked   map[netip.AddrPort]bool // the addresses of the Hub that lose what the client sends
}

func newNetwork(dropResponses bool) *network {
	n := &network{dropResponses: dropResponses, hubSource: hubEndpoint, blocked: map[netip.AddrPort]bool{}}
	n.client = &memBind{addrs: []netip.AddrPort{clientSource}, queue: make(chan packet, queueSize)}
	n.hub = &memBind{addrs: []netip.AddrPort{hubEndpoint, hubRelay}, queue: make(chan packet, queueSize)}
	n.client.peer, n.hub.peer = n.hub, n.client
	n.client.source = func() netip.AddrPort { return clientSource }
	n.hub.source = func() netip.AddrPort {
		n.mu.Lock()
		defer n.mu.Unlock()
		return n.hubSource
	}

	n.client.sending = func(p []byte, to netip.AddrPort) bool {
		n.traffic.update(func(t *Traffic) {
			t.ClientSent++
			t.ClientSentBytes += uint64(len(p))
			// A new map each time: the values that get returned share theirs.
			sentTo := maps.Clone(t.ClientSentTo)
			if sentTo == nil {
				sentTo = map[netip.AddrPort]int{}
			}
			sentTo[to]++
			t.ClientSentTo = sentTo
		})
		n.mu.Lock()
		defer n.mu.Unlock()
		return !n.blocked[to]
	}
	n.client.received = func(p []byte) {
		n.traffic.update(func(t *Traffic) { t.ClientReceived++; t.ClientReceivedBytes += uint64(len(p)) })
	}
	n.hub.sending = func(p []byte, _ netip.AddrPort) bool {
		switch messageType(p) {
		case typeResponse:
			n.traffic.update(func(t *Traffic) { t.HubResponses++ })
			return !n.dropResponses
		case typeInitiation:
			n.traffic.update(func(t *Traffic) { t.HubSentInitiations++ })
		}
		return true
	}
	n.hub.received = func(p []byte) {
		if messageType(p) == typeInitiation {
			n.traffic.update(func(t *Traffic) { t.HubInitiations++ })
		}
	}
	return n
}

// sendFrom makes from the source of the Hub's packets from now on.
func (n *network) sendFrom(from netip.AddrPort) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.hubSource = from
}

// block sets whether what the client sends to the address at is lost.
func (n *network) block(at netip.AddrPort, lost bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.blocked[at] = lost
}

func messageType(p []byte) uint32 {
	if len(p) < 4 {
		return 0
	}
	return binary.LittleEndian.Uint32(p)
}

const queueSize = 1024

// packet is a packet on its way, with the source that its receiver sees.
type packet struct {
	data []byte
	from netip.AddrPort
}

// memBind is one end of a network. Like UDP it loses packets that nobody
// receives, and it can be opened again after Close.
type memBind struct {
	addrs  []netip.AddrPort // where this end receives; the first is its own
	peer   *memBind
	queue  chan packet           // packets on their way to this end
	source func() netip.AddrPort // the source of what this end sends now

	sending  func(p []byte, to netip.AddrPort) bool // reports whether the packet is delivered
	received func(p []byte)

	mu   sync.Mutex
	done chan struct{} // nil while closed
}

var _ conn.Bind = (*memBind)(nil)

func (b *memBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.done != nil {
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	// Packets that arrived while closed were never received: like UDP, they
	// are lost, not delivered to the new session.
	for drained := false; !drained; {
		select {
		case <-b.queue:
		default:
			drained = true
		}
	}
	done := make(chan struct{})
	b.done = done
	receive := func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		select {
		case <-done:
			return 0, net.ErrClosed
		case p := <-b.queue:
			sizes[0] = copy(packets[0], p.data)
			eps[0] = memEndpoint(p.from)
			b.received(p.data)
			return 1, nil
		}
	}
	return []conn.ReceiveFunc{receive}, b.addrs[0].Port(), nil
}

func (b *memBind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.done != nil {
		close(b.done)
		b.done = nil
	}
	return nil
}

func (b *memBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	b.mu.Lock()
	open := b.done != nil
	b.mu.Unlock()
	if !open {
		return net.ErrClosed
	}
	to, ok := ep.(memEndpoint)
	if !ok {
		return conn.ErrWrongEndpointType
	}
	from := b.source()
	for _, buf := range bufs {
		if !b.sending(buf, netip.AddrPort(to)) || !slices.Contains(b.peer.addrs, netip.AddrPort(to)) {
			continue
		}
		select {
		case b.peer.queue <- packet{data: append([]byte(nil), buf...), from: from}:
		default:
		}
	}
	return nil
}

func (b *memBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	a, err := netip.ParseAddrPort(s)
	return memEndpoint(a), err
}

func (b *memBind) SetMark(uint32) error { return nil }
func (b *memBind) BatchSize() int       { return 1 }

type memEndpoint netip.AddrPort

var _ conn.Endpoint = memEndpoint{}

func (e memEndpoint) ClearSrc()           {}
func (e memEndpoint) SrcToString() string { return "" }
func (e memEndpoint) SrcIP() netip.Addr   { return netip.Addr{} }
func (e memEndpoint) DstToString() string { return netip.AddrPort(e).String() }
func (e memEndpoint) DstIP() netip.Addr   { return netip.AddrPort(e).Addr() }
func (e memEndpoint) DstToBytes() []byte {
	b, _ := netip.AddrPort(e).MarshalBinary()
	return b
}
