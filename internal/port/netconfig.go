package port

import (
	"errors"
	"net/netip"
)

// ErrRouteConflict reports that another interface has the local address or
// the peer, or a route to the peer.
var ErrRouteConflict = errors.New("port: the address or route belongs to another interface")

// NetConfig configures addressing and routing of the tunnel interface.
//
// Implementations add only the single route given; they never touch DNS,
// the default route or other traffic.
type NetConfig interface {
	// Configure assigns local to ifname, points it at peer, adds route via
	// ifname and sets the MTU. It is idempotent. The error matches
	// ErrRouteConflict when what it needs belongs to another interface.
	Configure(ifname string, local, peer netip.Addr, route netip.Prefix, mtu int) error
	// Reset removes everything Configure added for ifname. It is idempotent
	// and succeeds once it has confirmed that this is gone, whether it had to
	// remove anything or not. That includes an interface that does not exist
	// any more, and one of the same name that belongs to someone else, which
	// Reset must not change. It is an error when Reset cannot confirm it or
	// when something is left.
	Reset(ifname string) error
	// Conflict reports whether an interface other than ifname has local or
	// peer as an address, or a route to peer alone: what makes Configure fail
	// with ErrRouteConflict. ifname is empty while there is no tunnel
	// interface. It only reads.
	Conflict(ifname string, local, peer netip.Addr) (bool, error)
}
