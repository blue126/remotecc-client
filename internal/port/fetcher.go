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
}
