package fake

import (
	"sync"

	"github.com/blue126/remotecc-client/internal/port"
)

var _ port.Browser = (*Browser)(nil)

// Browser records opened URLs.
type Browser struct {
	mu sync.Mutex
	// Err, when set, is returned by Open.
	Err error
	// Opened lists every URL passed to Open.
	Opened []string
}

// Open implements port.Browser.
func (b *Browser) Open(url string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.Opened = append(b.Opened, url)
	return b.Err
}
