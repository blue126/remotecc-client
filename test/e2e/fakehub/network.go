package fakehub

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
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
	// HubSentInitiations counts initiations sent by the Hub, which never
	// starts a handshake on its own.
	HubSentInitiations int
	// ClientSent and ClientReceived count packets and bytes at the client.
	ClientSent, ClientReceived           int
	ClientSentBytes, ClientReceivedBytes uint64
}

// network connects the bind of one client with the bind of the Hub.
type network struct {
	dropResponses bool
	client, hub   *memBind
	traffic       watched[Traffic]
}

func newNetwork(dropResponses bool) *network {
	n := &network{dropResponses: dropResponses}
	n.client = &memBind{addr: clientSource, queue: make(chan []byte, queueSize)}
	n.hub = &memBind{addr: hubEndpoint, queue: make(chan []byte, queueSize)}
	n.client.peer, n.hub.peer = n.hub, n.client

	n.client.sending = func(p []byte) bool {
		n.traffic.update(func(t *Traffic) { t.ClientSent++; t.ClientSentBytes += uint64(len(p)) })
		return true
	}
	n.client.received = func(p []byte) {
		n.traffic.update(func(t *Traffic) { t.ClientReceived++; t.ClientReceivedBytes += uint64(len(p)) })
	}
	n.hub.sending = func(p []byte) bool {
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

func messageType(p []byte) uint32 {
	if len(p) < 4 {
		return 0
	}
	return binary.LittleEndian.Uint32(p)
}

const queueSize = 1024

// memBind is one end of a network. Like UDP it loses packets that nobody
// receives, and it can be opened again after Close.
type memBind struct {
	addr  netip.AddrPort
	peer  *memBind
	queue chan []byte // packets on their way to this end

	sending  func(p []byte) bool // reports whether the packet is delivered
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
			sizes[0] = copy(packets[0], p)
			eps[0] = memEndpoint(b.peer.addr)
			b.received(p)
			return 1, nil
		}
	}
	return []conn.ReceiveFunc{receive}, b.addr.Port(), nil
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
	for _, buf := range bufs {
		if !b.sending(buf) || netip.AddrPort(to) != b.peer.addr {
			continue
		}
		select {
		case b.peer.queue <- append([]byte(nil), buf...):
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
