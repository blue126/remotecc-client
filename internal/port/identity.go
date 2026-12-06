package port

import (
	"strconv"
	"strings"
)

// IdentityKind says how an Identity's Value is written.
type IdentityKind string

// Identity kinds.
const (
	// IdentityUID is a Unix numeric user ID in decimal.
	IdentityUID IdentityKind = "uid"
	// IdentitySID is a Windows security identifier in string form.
	IdentitySID IdentityKind = "sid"
)

// Limits of account IDs.
const (
	maxUID            = 1<<32 - 2
	maxAuthority      = 1<<48 - 1
	maxSubAuthority   = 1<<32 - 1
	maxSubAuthorities = 15
)

// Identity names an operating-system account.
type Identity struct {
	// Kind is IdentityUID or IdentitySID.
	Kind IdentityKind
	// Value is the account ID in the form given by Kind.
	Value string
}

// WellFormed reports whether i has the one spelling of an account ID of its
// kind. Whether it is a user account is checked by the platform when it is
// registered.
func (i Identity) WellFormed() bool {
	switch i.Kind {
	case IdentityUID:
		return decimalUpTo(i.Value, maxUID)
	case IdentitySID:
		return validSID(i.Value)
	}
	return false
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

// decimalUpTo reports whether s is a decimal number without leading zeros
// and at most limit.
func decimalUpTo(s string, limit uint64) bool {
	n, err := strconv.ParseUint(s, 10, 64)
	return err == nil && n <= limit && strconv.FormatUint(n, 10) == s
}
