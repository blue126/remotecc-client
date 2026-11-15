package fake

import (
	"net"

	"github.com/blue126/remotecc-client/internal/port"
)

var _ port.PeerCred = (*PeerCred)(nil)

// PeerCred returns a fixed identity for every connection.
type PeerCred struct {
	Identity port.Identity
	Err      error
}

// Identify implements port.PeerCred.
func (p *PeerCred) Identify(net.Conn) (port.Identity, error) {
	if p.Err != nil {
		return port.Identity{}, p.Err
	}
	return p.Identity, nil
}
