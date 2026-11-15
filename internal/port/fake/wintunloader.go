package fake

import (
	"sync"

	"github.com/blue126/remotecc-client/internal/port"
)

var _ port.WintunLoader = (*WintunLoader)(nil)

// WintunLoader counts Ensure calls.
type WintunLoader struct {
	mu sync.Mutex
	// Err, when set, is returned by Ensure.
	Err error
	// Calls counts Ensure calls.
	Calls int
}

// Ensure implements port.WintunLoader.
func (w *WintunLoader) Ensure() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.Calls++
	return w.Err
}
