package port

import "net"

// PeerCred identifies the account on the other end of a local control
// connection.
type PeerCred interface {
	// Identify returns the identity of the peer process owning conn.
	Identify(conn net.Conn) (Identity, error)
}
