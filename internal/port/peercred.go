package port

import "net"

// PeerCred identifies the account on the other end of a local control
// connection.
type PeerCred interface {
	// Identify returns the identity of the peer process owning conn. It
	// reads nothing from conn.
	//
	// It may run concurrently with conn.Close: whatever handle it uses
	// must stay valid, and not be reused for something else, until it is
	// done with it. It returns within a bounded time once conn is closed.
	Identify(conn net.Conn) (Identity, error)
}
