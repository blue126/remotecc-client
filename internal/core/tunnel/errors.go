package tunnel

import (
	"errors"
	"strconv"

	"github.com/blue126/remotecc-client/internal/port"
)

// Every error of this package has a fixed text. Neither wireguard-go's errors
// (they quote the configuration, private key included) nor those of the
// adapters are wrapped. Of the latter, what port.Cause finds is wrapped in
// ErrInterface, ErrConfigure, ErrMTU and *CleanupError.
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
	// ErrEndpoint reports that the WireGuard device refused a new address of
	// the Hub.
	ErrEndpoint = errors.New("tunnel: WireGuard endpoint change failed")
	// ErrHandshake reports that the WireGuard device could not start a
	// handshake with the Hub.
	ErrHandshake = errors.New("tunnel: WireGuard handshake initiation failed")
	// ErrClosed reports use of a closed tunnel.
	ErrClosed = errors.New("tunnel: closed")
)

// stageError is kind, with the text of kind only, caused by cause.
type stageError struct {
	kind  error
	cause error // a result of port.Cause
}

// failed returns a new error that is kind, because of err, an error of an
// adapter or nil.
func failed(kind, err error) error { return &stageError{kind: kind, cause: port.Cause(err)} }

func (e *stageError) Error() string        { return e.kind.Error() }
func (e *stageError) Is(target error) bool { return target == e.kind }
func (e *stageError) Unwrap() error        { return e.cause }

// CleanupError reports that NetConfig.Reset failed, so that what Configure
// did may still be there. The interface name must not be used again until a
// Reset for it succeeds.
type CleanupError struct {
	Interface string
	cause     error // a result of port.Cause
}

func (e *CleanupError) Error() string {
	return "tunnel: cleanup of interface " + strconv.Quote(e.Interface) + " failed"
}

// Unwrap returns what port.Cause finds in the error of Reset.
func (e *CleanupError) Unwrap() error { return e.cause }
