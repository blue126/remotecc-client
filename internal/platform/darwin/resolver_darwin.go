package darwin

import (
	"context"
	"fmt"
	"net"
	"net/netip"

	"github.com/blue126/remotecc-client/internal/port"
)

// Resolver resolves host names with the system resolver. It is the
// port.Resolver of the application.
//
// It returns as soon as ctx is done, with an error that wraps the context
// error, whether or not the lookup heeds ctx; a lookup that is still
// running then finishes on its own and its result is dropped. Other errors
// come from the lookup unchanged, so that a *net.DNSError keeps its
// IsNotFound, IsTimeout and IsTemporary. On macOS the system resolver
// reports a timeout of the name server (EAI_AGAIN) as temporary alone; the
// caller tells a timeout by its own deadline.
type Resolver struct {
	// lookup is net.DefaultResolver.LookupNetIP, except in tests; nil
	// means that, so the zero value is ready to use.
	lookup func(ctx context.Context, network, host string) ([]netip.Addr, error)
}

var _ port.Resolver = (*Resolver)(nil)

// NewResolver returns a Resolver that uses the system resolver.
func NewResolver() *Resolver {
	return &Resolver{lookup: net.DefaultResolver.LookupNetIP}
}

// LookupIP implements port.Resolver. IPv4 addresses come back in their
// 4-byte form, never mapped into IPv6.
func (r *Resolver) LookupIP(ctx context.Context, host string) ([]netip.Addr, error) {
	if err := ctx.Err(); err != nil {
		return nil, abandoned(err)
	}
	type result struct {
		addrs []netip.Addr
		err   error
	}
	lookup := r.lookup
	if lookup == nil {
		lookup = net.DefaultResolver.LookupNetIP
	}
	done := make(chan result, 1) // the lookup never blocks on it
	go func() {
		addrs, err := lookup(ctx, "ip", host)
		done <- result{addrs, err}
	}()
	var res result
	select {
	case res = <-done:
	case <-ctx.Done():
	}
	if err := ctx.Err(); err != nil {
		return nil, abandoned(err)
	}
	if res.err != nil {
		return nil, res.err
	}
	addrs := make([]netip.Addr, len(res.addrs))
	for i, a := range res.addrs {
		addrs[i] = a.Unmap()
	}
	return addrs, nil
}

// abandoned is the error of a lookup given up because ctx is done.
func abandoned(err error) error {
	return fmt.Errorf("darwin: lookup abandoned: %w", err)
}
