package port

import (
	"fmt"
	"io"
	"log/slog"
	"sync"
)

// secretPlaceholder replaces the content of a Secret in every output.
const secretPlaceholder = "[REDACTED]"

// Secret holds private key material that crosses a port, such as the
// private key of a legacy tunnel. Formatting, encoding or logging it yields
// a placeholder; only Reveal returns the bytes, and Clear overwrites them
// (AD-12).
//
// The bytes sit behind function values, as in core/bundle: fmt prints a
// function only as an address, never what it holds.
type Secret struct {
	reveal func() []byte
	clear  func()
}

// NewSecret returns a Secret holding a copy of data.
func NewSecret(data []byte) Secret {
	var mu sync.Mutex
	own := append([]byte(nil), data...)
	return Secret{
		reveal: func() []byte {
			mu.Lock()
			defer mu.Unlock()
			if own == nil {
				return nil
			}
			return append([]byte(nil), own...)
		},
		clear: func() {
			mu.Lock()
			defer mu.Unlock()
			clear(own)
			own = nil
		},
	}
}

// Reveal returns a copy of the secret bytes, nil for the zero value and
// after Clear.
func (s Secret) Reveal() []byte {
	if s.reveal == nil {
		return nil
	}
	return s.reveal()
}

// Clear overwrites the secret bytes with zeros; every copy of s then holds
// nothing. Copies that Reveal returned are the caller's to clear.
func (s Secret) Clear() {
	if s.clear != nil {
		s.clear()
	}
}

// Format writes the placeholder for every verb that reaches it.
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
