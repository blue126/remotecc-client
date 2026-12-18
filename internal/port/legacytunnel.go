package port

import "net/netip"

// LegacyInfo describes a running tunnel that a tool other than remotecc,
// such as wg-quick of the bootstrap script, set up under a given name. It
// holds facts only: whether the tunnel belongs to this device is decided by
// the caller.
type LegacyInfo struct {
	// Name is the name of the tunnel, under which wg-quick runs it.
	Name string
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

// LegacyConf is the configuration of a legacy tunnel as the bootstrap
// script wrote it, reduced to the fields it writes and checked by the
// caller. An adapter that hands it to a tool renders it from these fields
// alone, never from the bytes it was read from.
type LegacyConf struct {
	// PrivateKey is the 32 bytes of the private key of the interface.
	PrivateKey Secret
	// Address is the address of the interface, a /32.
	Address netip.Prefix
	// PeerPublicKey is the public key of the peer, standard base64 with
	// padding.
	PeerPublicKey string
	// Endpoint is the endpoint of the peer, host:port, the host an IPv4
	// address or a DNS name.
	Endpoint string
	// AllowedIPs is the one allowed IP prefix of the peer.
	AllowedIPs netip.Prefix
	// PersistentKeepalive is the keepalive interval of the peer in seconds.
	PersistentKeepalive int
}

// Clear overwrites the private key of c.
func (c LegacyConf) Clear() { c.PrivateKey.Clear() }

// LegacyTools are the absolute paths of the programs that stop and
// restore a legacy tunnel, as Restorable found them. On macOS they are wg,
// wg-quick, wireguard-go and a bash of version 4 or later.
type LegacyTools struct {
	WG, WGQuick, WireGuardGo, Bash string
}

// LegacyTunnel discovers, stops and restores a legacy tunnel, reads which
// interfaces hold given addresses, and removes the temporary configurations
// that a killed Stop or Restore left behind. Find, Occupants and Restorable
// only read.
type LegacyTunnel interface {
	// Find looks up the running tunnel named tunnelName. found is false
	// when no tunnel of that name is running, including when only what a
	// crashed one left behind remains. An error means that what is there
	// could not be read. info.Name is tunnelName.
	Find(tunnelName string) (info LegacyInfo, found bool, err error)
	// Occupants returns the names of the interfaces, other than those in
	// exclude, that have gateway or device as their local address or as
	// the address of the other end, or through which a host route to
	// gateway/32 goes. Routes to device do not count. They are sorted and
	// appear once.
	Occupants(gateway, device netip.Addr, exclude []string) ([]string, error)
	// Restorable finds the programs that Stop and Restore run. Each must be
	// a plain executable file owned by root or by the account employeeUID
	// and writable by nobody else. It changes nothing.
	Restorable(employeeUID uint32) (LegacyTools, error)
	// Stop takes the legacy tunnel info, whose configuration is conf, down
	// with tools, and returns once neither the address of conf nor that of
	// its allowed IPs is held by any interface.
	Stop(info LegacyInfo, conf LegacyConf, tools LegacyTools) error
	// Restore brings the legacy tunnel info back up from conf with tools.
	// It does nothing when the tunnel already runs as info describes it.
	// Afterwards the running tunnel must have the keys, the allowed IPs and
	// the address of info, or it is an error.
	Restore(info LegacyInfo, conf LegacyConf, tools LegacyTools) error
	// RemoveStaleConfigs removes the temporary configurations that Stop or
	// Restore wrote for the tool and that a run killed meanwhile left
	// behind: they hold the private key of the legacy tunnel. Anything else
	// is left alone. removed lists the paths it removed; err, a
	// *StaleConfigsError, names each path that is left. Stop and Restore
	// remove such leftovers too before they write their own; install and
	// uninstall call it while they hold the install lock.
	RemoveStaleConfigs() (removed []string, err error)
}

// StaleConfigsError is the error of RemoveStaleConfigs: Left lists the
// paths of the temporary configurations that are left, and Err says why.
type StaleConfigsError struct {
	Left []string
	Err  error
}

func (e *StaleConfigsError) Error() string { return e.Err.Error() }

func (e *StaleConfigsError) Unwrap() error { return e.Err }
