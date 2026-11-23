package bundle

import (
	"bytes"
	"fmt"
	"io"
	"log/slog"
)

// secretPlaceholder replaces the content of a Secret in every output.
const secretPlaceholder = "[REDACTED]"

// Secret holds private key material. Formatting, encoding or logging it
// yields a placeholder; only Reveal returns the bytes (AD-12).
//
// The bytes sit behind a function value on purpose. fmt does not call
// methods on unexported fields of other structs and would follow a pointer
// or print a slice there, but it prints a function only as an address.
type Secret struct {
	reveal func() []byte
}

// NewSecret returns a Secret holding a copy of data.
func NewSecret(data []byte) Secret {
	own := bytes.Clone(data)
	return Secret{reveal: func() []byte { return bytes.Clone(own) }}
}

// Reveal returns a copy of the secret bytes, nil for the zero value.
func (s Secret) Reveal() []byte {
	if s.reveal == nil {
		return nil
	}
	return s.reveal()
}

// Format writes the placeholder for every verb that reaches it. fmt handles
// %T and %p itself and prints only the type and an address.
func (s Secret) Format(f fmt.State, verb rune) { _, _ = io.WriteString(f, secretPlaceholder) }

// String returns the placeholder.
func (s Secret) String() string { return secretPlaceholder }

// GoString returns the placeholder.
func (s Secret) GoString() string { return secretPlaceholder }

// MarshalJSON encodes the placeholder.
func (s Secret) MarshalJSON() ([]byte, error) { return []byte(`"` + secretPlaceholder + `"`), nil }

// MarshalText encodes the placeholder.
func (s Secret) MarshalText() ([]byte, error) { return []byte(secretPlaceholder), nil }

// LogValue returns the placeholder.
func (s Secret) LogValue() slog.Value { return slog.StringValue(secretPlaceholder) }
