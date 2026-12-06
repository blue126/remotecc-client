package port

import "context"

// Request describes an HTTPS download.
type Request struct {
	// URL is the https URL to fetch.
	URL string
	// MaxBytes caps the response body; larger bodies are an error. It must
	// be positive: implementations reject requests without a limit.
	MaxBytes int64
	// SameOriginOnly rejects redirects to a different origin.
	SameOriginOnly bool
}

// Fetcher downloads over HTTPS.
type Fetcher interface {
	// Fetch returns the full response body of req.
	Fetch(ctx context.Context, req Request) ([]byte, error)
	// LeafCertificate connects with TLS to hostport, a host and a port, and
	// returns the DER of the first certificate that the server presents.
	// It checks neither the chain nor the name: the caller compares the
	// certificate with a pin. It returns within a bounded time, also once
	// ctx is done.
	LeafCertificate(ctx context.Context, hostport string) ([]byte, error)
}
