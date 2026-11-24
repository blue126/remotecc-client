package control

import (
	"errors"

	"github.com/blue126/remotecc-client/internal/port"
)

// Accounts that may always use the control channel, for a registered
// employee of the same kind.
const (
	rootUID   = "0"
	systemSID = "S-1-5-18"
)

// ErrEmployee reports a registered employee that is not a well-formed
// account ID.
var ErrEmployee = errors.New("control: invalid registered employee")

// authorized reports whether peer may use the control channel. employee is
// valid.
func authorized(employee, peer port.Identity) bool {
	if peer.Kind != employee.Kind {
		return false
	}
	if peer == employee {
		return true
	}
	switch peer.Kind {
	case port.IdentityUID:
		return peer.Value == rootUID
	case port.IdentitySID:
		return peer.Value == systemSID
	}
	return false
}
