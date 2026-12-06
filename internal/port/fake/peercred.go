package fake

import (
	"fmt"
	"net"

	"github.com/blue126/remotecc-client/internal/port"
)

var _ port.PeerCred = (*PeerCred)(nil)

// PeerCred returns a fixed identity for every connection, or the one that
// ByConn gives for it.
type PeerCred struct {
	Identity port.Identity
	Err      error
	// ByConn, when set, answers instead of Identity and Err.
	ByConn func(net.Conn) (port.Identity, error)
}

// Identify implements port.PeerCred.
func (p *PeerCred) Identify(conn net.Conn) (port.Identity, error) {
	if p.ByConn != nil {
		return p.ByConn(conn)
	}
	if p.Err != nil {
		return port.Identity{}, p.Err
	}
	return p.Identity, nil
}

// PeerOf returns the identity that conn was dialed with. It serves as
// PeerCred.ByConn for connections of a fake ControlListener.
func PeerOf(conn net.Conn) (port.Identity, error) {
	c, ok := conn.(*ControlConn)
	if !ok {
		return port.Identity{}, fmt.Errorf("fake: no identity for a %T", conn)
	}
	return c.Peer, nil
}
