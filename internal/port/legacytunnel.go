package port

import "net/netip"

// LegacyInfo describes a running tunnel that a tool other than remotecc,
// such as wg-quick of the bootstrap script, set up under a given name. It
// holds facts only: whether the tunnel belongs to this device is decided by
// the caller.
type LegacyInfo struct {
	// Interface is the name of the running interface, such as utun5.
	Interface string
	// PublicKey is the interface's own WireGuard public key, standard
	// base64 with padding.
	PublicKey string
	// PeerPublicKey is the public key of its peer, standard base64 with
	// padding, or "" when the interface has no peer or more than one.
	PeerPublicKey string
	// AllowedIPs are the allowed IPs of every peer of the interface.
	AllowedIPs []netip.Prefix
	// Addresses are the IPv4 addresses of the interface.
	Addresses []netip.Prefix
}

// LegacyTunnel discovers, stops and restores a legacy tunnel, and reads
// which interfaces hold given addresses. Find and Occupants only read.
type LegacyTunnel interface {
	// Find looks up the running tunnel named tunnelName. found is false
	// when no tunnel of that name is running, including when only what a
	// crashed one left behind remains. An error means that what is there
	// could not be read.
	Find(tunnelName string) (info LegacyInfo, found bool, err error)
	// Occupants returns the names of the interfaces, other than those in
	// exclude, that have gateway or device as their local address or as
	// the address of the other end, or through which a host route to
	// gateway/32 goes. Routes to device do not count. They are sorted and
	// appear once.
	Occupants(gateway, device netip.Addr, exclude []string) ([]string, error)
	// Stop takes the legacy tunnel down.
	Stop(info LegacyInfo) error
	// Restore brings a previously stopped legacy tunnel back up.
	Restore(info LegacyInfo) error
}
