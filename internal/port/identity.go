package port

// IdentityKind says how an Identity's Value is written.
type IdentityKind string

// Identity kinds.
const (
	// IdentityUID is a Unix numeric user ID in decimal.
	IdentityUID IdentityKind = "uid"
	// IdentitySID is a Windows security identifier in string form.
	IdentitySID IdentityKind = "sid"
)

// Identity names an operating-system account.
type Identity struct {
	// Kind is IdentityUID or IdentitySID.
	Kind IdentityKind
	// Value is the account ID in the form given by Kind.
	Value string
}
