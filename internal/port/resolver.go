package port

import (
	"context"
	"net/netip"
)

// Resolver resolves host names.
type Resolver interface {
	// LookupIP returns the addresses of host.
	LookupIP(ctx context.Context, host string) ([]netip.Addr, error)
}
