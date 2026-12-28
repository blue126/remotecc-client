package port

import (
	"context"
	"errors"
)

// Errors of Fetcher.Fetch that have a name of their own.
var (
	// ErrTooLarge reports a response body of more than Request.MaxBytes.
	ErrTooLarge = errors.New("port: the response is larger than allowed")
	// ErrHTTPStatus reports a response other than 200 or a redirect.
	ErrHTTPStatus = errors.New("port: the server did not answer with 200")
	// ErrRedirect reports a redirect that is not followed.
	ErrRedirect = errors.New("port: the redirect is not allowed")
)

// Request describes an HTTPS download.
type Request struct {
	// URL is the https URL to fetch.
	URL string
	// MaxBytes caps the response body; a larger one is ErrTooLarge. It must
	// be positive: implementations reject requests without a limit.
	MaxBytes int64
	// RedirectHosts are the hosts that a redirect may lead to. An entry
	// that starts with "." stands for every subdomain of the rest, but not
	// for the rest itself. Without entries no redirect is followed. Other
	// redirects, those that do not lead to port 443 over HTTPS, those with a
	// user name and the sixth one are ErrRedirect, and nothing connects to
	// where they lead.
	RedirectHosts []string
}

// Fetcher downloads over HTTPS.
type Fetcher interface {
	// Fetch returns the full response body of req, which must have the
	// status 200. The body is what the server sent, not decompressed. It
	// uses no proxy. The texts of its errors hold no URL: that of a redirect
	// can carry credentials. It ends soon after ctx is done.
	Fetch(ctx context.Context, req Request) ([]byte, error)
	// LeafCertificate connects with TLS to hostport, a host and a port, and
	// returns the DER of the first certificate that the server presents.
	// It checks neither the chain nor the name: the caller compares the
	// certificate with a pin. It returns within a bounded time, also once
	// ctx is done.
	LeafCertificate(ctx context.Context, hostport string) ([]byte, error)
}
