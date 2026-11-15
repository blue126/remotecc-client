package port

// LegacyInfo describes a pre-existing tunnel set up outside remotecc for a
// device.
type LegacyInfo struct {
	// Interface is the name of the legacy tunnel interface.
	Interface string
	// PublicKey is the running interface's WireGuard public key (base64).
	PublicKey string
}

// LegacyTunnel discovers, stops and restores a legacy tunnel.
type LegacyTunnel interface {
	// Find looks up the legacy tunnel for deviceID. found is false when
	// there is none.
	Find(deviceID string) (info LegacyInfo, found bool, err error)
	// Stop takes the legacy tunnel down.
	Stop(info LegacyInfo) error
	// Restore brings a previously stopped legacy tunnel back up.
	Restore(info LegacyInfo) error
}
