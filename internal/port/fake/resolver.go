package fake

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"sync"

	"github.com/blue126/remotecc-client/internal/port"
)

var _ port.Resolver = (*Resolver)(nil)

// Resolver answers lookups from a map.
type Resolver struct {
	// Hosts maps host name to addresses.
	Hosts map[string][]netip.Addr
	// Err, when set, is returned by LookupIP.
	Err error
	// OnLookup, when set, runs inside each LookupIP and may block; a non-nil
	// error makes LookupIP fail with it. Set it before use.
	OnLookup func(ctx context.Context, host string) error

	mu      sync.Mutex
	lookups []string
}

// Lookups returns the hosts of all LookupIP calls so far.
func (r *Resolver) Lookups() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.lookups)
}

// LookupIP implements port.Resolver.
func (r *Resolver) LookupIP(ctx context.Context, host string) ([]netip.Addr, error) {
	r.mu.Lock()
	r.lookups = append(r.lookups, host)
	r.mu.Unlock()
	if r.OnLookup != nil {
		if err := r.OnLookup(ctx, host); err != nil {
			return nil, err
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if r.Err != nil {
		return nil, r.Err
	}
	addrs, ok := r.Hosts[host]
	if !ok {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	return append([]netip.Addr(nil), addrs...), nil
}
