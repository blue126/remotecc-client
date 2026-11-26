package darwin

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"syscall"
	"testing"
	"time"
)

// blockingLookup ignores ctx and blocks until the end of the test.
func blockingLookup(t *testing.T) func(context.Context, string, string) ([]netip.Addr, error) {
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	return func(context.Context, string, string) ([]netip.Addr, error) {
		<-release
		return []netip.Addr{netip.MustParseAddr("192.0.2.1")}, nil
	}
}

func TestResolverReturnsOnCancelOfBlockedLookup(t *testing.T) {
	for name, want := range map[string]error{"cancel": context.Canceled, "deadline": context.DeadlineExceeded} {
		t.Run(name, func(t *testing.T) {
			r := &Resolver{lookup: blockingLookup(t)}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if want == context.DeadlineExceeded {
				ctx, cancel = context.WithTimeout(ctx, 100*time.Millisecond)
				defer cancel()
			} else {
				time.AfterFunc(100*time.Millisecond, cancel)
			}
			start := time.Now()
			addrs, err := r.LookupIP(ctx, "hub.example")
			if !errors.Is(err, want) || addrs != nil {
				t.Errorf("LookupIP = %v, %v; want %v", addrs, err, want)
			}
			if d := time.Since(start); d > bound {
				t.Errorf("returned after %v", d)
			}
		})
	}
}

func TestResolverDoneContextSkipsLookup(t *testing.T) {
	called := false
	r := &Resolver{lookup: func(context.Context, string, string) ([]netip.Addr, error) {
		called = true
		return nil, nil
	}}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if addrs, err := r.LookupIP(ctx, "hub.example"); !errors.Is(err, context.Canceled) || addrs != nil {
		t.Errorf("LookupIP = %v, %v", addrs, err)
	}
	if called {
		t.Error("the lookup ran")
	}
}

func TestResolverKeepsDNSError(t *testing.T) {
	for name, orig := range map[string]*net.DNSError{
		"not found": {Err: "no such host", Name: "hub.example", IsNotFound: true},
		"timeout":   {Err: "i/o timeout", Name: "hub.example", IsTimeout: true},
		"temporary": {Err: "try again", Name: "hub.example", IsTemporary: true},
	} {
		t.Run(name, func(t *testing.T) {
			want := *orig
			r := &Resolver{lookup: func(context.Context, string, string) ([]netip.Addr, error) { return nil, orig }}
			addrs, err := r.LookupIP(context.Background(), "hub.example")
			var dns *net.DNSError
			if addrs != nil || !errors.As(err, &dns) || dns != orig {
				t.Fatalf("LookupIP = %v, %v", addrs, err)
			}
			if *dns != want || dns.IsNotFound != want.IsNotFound || dns.Timeout() != want.IsTimeout || dns.Temporary() != (want.IsTimeout || want.IsTemporary) {
				t.Errorf("DNSError changed: %+v, want %+v", *dns, want)
			}
		})
	}
}

func TestResolverPassesOtherErrors(t *testing.T) {
	orig := fmt.Errorf("dial: %w", syscall.ECONNREFUSED)
	r := &Resolver{lookup: func(context.Context, string, string) ([]netip.Addr, error) { return nil, orig }}
	addrs, err := r.LookupIP(context.Background(), "hub.example")
	if addrs != nil || err != orig {
		t.Errorf("LookupIP = %v, %v", addrs, err)
	}
}

func TestResolverUnmaps(t *testing.T) {
	var gotNetwork, gotHost string
	r := &Resolver{lookup: func(_ context.Context, network, host string) ([]netip.Addr, error) {
		gotNetwork, gotHost = network, host
		return []netip.Addr{
			netip.MustParseAddr("::ffff:192.0.2.1"),
			netip.MustParseAddr("198.51.100.7"),
			netip.MustParseAddr("2001:db8::1"),
		}, nil
	}}
	addrs, err := r.LookupIP(context.Background(), "hub.example")
	want := []netip.Addr{
		netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("198.51.100.7"), netip.MustParseAddr("2001:db8::1"),
	}
	if err != nil || !slices.Equal(addrs, want) {
		t.Errorf("LookupIP = %v, %v", addrs, err)
	}
	if gotNetwork != "ip" || gotHost != "hub.example" {
		t.Errorf("lookup(%q, %q)", gotNetwork, gotHost)
	}
}

// TestResolverResolvesLiteral uses the real resolver, which answers an
// address literal without the network.
func TestResolverResolvesLiteral(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for name, r := range map[string]*Resolver{"NewResolver": NewResolver(), "zero value": {}} {
		addrs, err := r.LookupIP(ctx, "192.0.2.1")
		if err != nil || len(addrs) != 1 || addrs[0] != netip.MustParseAddr("192.0.2.1") || !addrs[0].Is4() {
			t.Errorf("%s: LookupIP = %v, %v", name, addrs, err)
		}
	}
}
