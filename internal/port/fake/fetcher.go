package fake

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"

	"github.com/blue126/remotecc-client/internal/port"
)

var _ port.Fetcher = (*Fetcher)(nil)

// ErrNotFound is returned by Fetcher for unknown URLs.
var ErrNotFound = errors.New("fake: not found")

// ErrNoLimit is returned by Fetcher when Request.MaxBytes is not positive.
var ErrNoLimit = errors.New("fake: MaxBytes must be positive")

// Fetcher serves bodies from a map and records requests. While it is in use,
// its fields may be changed and read only by its methods.
type Fetcher struct {
	mu sync.Mutex
	// Bodies maps URL to response body.
	Bodies map[string][]byte
	// Err, when set, is returned by Fetch.
	Err error
	// OnFetch, when set, runs in Fetch once the request is recorded, without
	// a lock, and can hold it up. An error of it is returned.
	OnFetch func(ctx context.Context, req port.Request) error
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

// Serve changes the bodies: nil removes the one of a URL.
func (f *Fetcher) Serve(bodies map[string][]byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.Bodies == nil {
		f.Bodies = map[string][]byte{}
	}
	for url, body := range bodies {
		if body == nil {
			delete(f.Bodies, url)
		} else {
			f.Bodies[url] = body
		}
	}
}

// Fetched returns the requests passed to Fetch so far.
func (f *Fetcher) Fetched() []port.Request {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.Requests)
}

// Calls returns how often Fetch and LeafCertificate were called, together.
func (f *Fetcher) Calls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.Requests) + len(f.LeafRequests)
}

// Fetch implements port.Fetcher. MaxBytes must be positive and is enforced.
// There are no redirects.
func (f *Fetcher) Fetch(ctx context.Context, req port.Request) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if req.MaxBytes <= 0 {
		return nil, ErrNoLimit
	}
	f.mu.Lock()
	f.Requests = append(f.Requests, req)
	hook := f.OnFetch
	f.mu.Unlock()
	if hook != nil {
		if err := hook(ctx, req); err != nil {
			return nil, err
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.Err != nil {
		return nil, f.Err
	}
	body, ok := f.Bodies[req.URL]
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrNotFound, req.URL)
	}
	if int64(len(body)) > req.MaxBytes {
		return nil, port.ErrTooLarge
	}
	return append([]byte(nil), body...), nil
}
