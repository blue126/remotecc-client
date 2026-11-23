package tunnel

import (
	"errors"
	"strconv"
)

// Every error of this package has a fixed text. Neither wireguard-go's texts
// (they quote the configuration, private key included) nor those of the
// adapters are wrapped.
var (
	// ErrConfig reports a Config that Up does not accept.
	ErrConfig = errors.New("tunnel: invalid configuration")
	// ErrInterface reports that the interface name could not be read.
	ErrInterface = errors.New("tunnel: interface name not available")
	// ErrConfigure reports that addresses and routes could not be set.
	ErrConfigure = errors.New("tunnel: interface configuration failed")
	// ErrMTU reports an interface whose MTU is unreadable or not the one
	// configured.
	ErrMTU = errors.New("tunnel: interface MTU is not the configured one")
	// ErrSetup reports that the WireGuard device refused its configuration.
	ErrSetup = errors.New("tunnel: WireGuard setup failed")
	// ErrStart reports that the WireGuard device could not be brought up.
	ErrStart = errors.New("tunnel: WireGuard start failed")
	// ErrDeviceLost reports that the WireGuard device shut down by itself,
	// for example because the interface went away.
	ErrDeviceLost = errors.New("tunnel: WireGuard device lost")
	// ErrStats reports that the state of the device could not be read.
	ErrStats = errors.New("tunnel: WireGuard state not readable")
	// ErrNoHandshake is the self-check result when no handshake completed
	// in time.
	ErrNoHandshake = errors.New("tunnel: no handshake within the self-check window")
	// ErrClosed reports use of a closed tunnel.
	ErrClosed = errors.New("tunnel: closed")
)

// CleanupError reports that NetConfig.Reset failed, so that what Configure
// did may still be there. The interface name must not be used again until a
// Reset for it succeeds.
type CleanupError struct {
	Interface string
}

func (e *CleanupError) Error() string {
	return "tunnel: cleanup of interface " + strconv.Quote(e.Interface) + " failed"
}
