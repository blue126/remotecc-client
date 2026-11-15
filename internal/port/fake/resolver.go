package fake

import (
	"context"
	"net"
	"net/netip"

	"github.com/blue126/remotecc-client/internal/port"
)

var _ port.Resolver = (*Resolver)(nil)

// Resolver answers lookups from a map.
type Resolver struct {
	// Hosts maps host name to addresses.
	Hosts map[string][]netip.Addr
	// Err, when set, is returned by LookupIP.
	Err error
}

// LookupIP implements port.Resolver.
func (r *Resolver) LookupIP(ctx context.Context, host string) ([]netip.Addr, error) {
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
