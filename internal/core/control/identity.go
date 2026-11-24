package control

import (
	"errors"
	"strconv"
	"strings"

	"github.com/blue126/remotecc-client/internal/port"
)

// Accounts that may always use the control channel, for a registered
// employee of the same kind.
const (
	rootUID   = "0"
	systemSID = "S-1-5-18"
)

// Limits of account IDs.
const (
	maxUID            = 1<<32 - 2
	maxAuthority      = 1<<48 - 1
	maxSubAuthority   = 1<<32 - 1
	maxSubAuthorities = 15
)

// ErrEmployee reports a registered employee that is not a well-formed
// account ID.
var ErrEmployee = errors.New("control: invalid registered employee")

// validateEmployee checks the form of the registered employee. Whether it is
// a user account is checked by the platform when it is registered.
func validateEmployee(id port.Identity) error {
	ok := false
	switch id.Kind {
	case port.IdentityUID:
		ok = decimalUpTo(id.Value, maxUID)
	case port.IdentitySID:
		ok = validSID(id.Value)
	}
	if !ok {
		return ErrEmployee
	}
	return nil
}

func validSID(s string) bool {
	rest, ok := strings.CutPrefix(s, "S-1-")
	if !ok {
		return false
	}
	parts := strings.Split(rest, "-")
	if !decimalUpTo(parts[0], maxAuthority) {
		return false
	}
	subs := parts[1:]
	if len(subs) < 1 || len(subs) > maxSubAuthorities {
		return false
	}
	for _, sub := range subs {
		if !decimalUpTo(sub, maxSubAuthority) {
			return false
		}
	}
	return true
}

func decimalUpTo(s string, limit uint64) bool {
	if !isDecimal(s) {
		return false
	}
	n, err := strconv.ParseUint(s, 10, 64)
	return err == nil && n <= limit
}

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
