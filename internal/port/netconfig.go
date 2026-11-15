package port

import "net/netip"

// NetConfig configures addressing and routing of the tunnel interface.
//
// Implementations add only the single route given; they never touch DNS,
// the default route or other traffic.
type NetConfig interface {
	// Configure assigns local to ifname, points it at peer, adds route via
	// ifname and sets the MTU. It is idempotent.
	Configure(ifname string, local, peer netip.Addr, route netip.Prefix, mtu int) error
	// Reset removes everything Configure added for ifname. It is idempotent
	// and succeeds when nothing is configured.
	Reset(ifname string) error
}
