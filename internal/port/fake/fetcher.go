package fake

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/blue126/remotecc-client/internal/port"
)

var _ port.Fetcher = (*Fetcher)(nil)

// ErrNotFound is returned by Fetcher for unknown URLs.
var ErrNotFound = errors.New("fake: not found")

// ErrTooLarge is returned by Fetcher when a body exceeds Request.MaxBytes.
var ErrTooLarge = errors.New("fake: response too large")

// ErrNoLimit is returned by Fetcher when Request.MaxBytes is not positive.
var ErrNoLimit = errors.New("fake: MaxBytes must be positive")

// Fetcher serves bodies from a map and records requests.
type Fetcher struct {
	mu sync.Mutex
	// Bodies maps URL to response body.
	Bodies map[string][]byte
	// Err, when set, is returned by Fetch.
	Err error
	// Requests lists every request passed to Fetch.
	Requests []port.Request

	// Leaves maps host:port to the DER that LeafCertificate returns.
	Leaves map[string][]byte
	// LeafErr, when set, is returned by LeafCertificate.
	LeafErr error
	// LeafRequests lists the hostport of every LeafCertificate call.
	LeafRequests []string
}

// LeafCertificate implements port.Fetcher.
func (f *Fetcher) LeafCertificate(ctx context.Context, hostport string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.LeafRequests = append(f.LeafRequests, hostport)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if f.LeafErr != nil {
		return nil, f.LeafErr
	}
	der, ok := f.Leaves[hostport]
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrNotFound, hostport)
	}
	return append([]byte(nil), der...), nil
}

// Calls returns how often Fetch and LeafCertificate were called, together.
func (f *Fetcher) Calls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.Requests) + len(f.LeafRequests)
}

// Fetch implements port.Fetcher. MaxBytes must be positive and is enforced.
func (f *Fetcher) Fetch(ctx context.Context, req port.Request) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if req.MaxBytes <= 0 {
		return nil, ErrNoLimit
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.Requests = append(f.Requests, req)
	if f.Err != nil {
		return nil, f.Err
	}
	body, ok := f.Bodies[req.URL]
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrNotFound, req.URL)
	}
	if int64(len(body)) > req.MaxBytes {
		return nil, ErrTooLarge
	}
	return append([]byte(nil), body...), nil
}
