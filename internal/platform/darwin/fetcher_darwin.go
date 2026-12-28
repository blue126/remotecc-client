package darwin

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/blue126/remotecc-client/internal/port"
)

const (
	// leafTimeout bounds LeafCertificate: the connection and the handshake.
	leafTimeout = 5 * time.Second
	// maxRedirects is how many redirects Fetch follows.
	maxRedirects = 5
	// maxHeaderBytes bounds the headers of a response.
	maxHeaderBytes = 64 << 10
	// maxFirstBuffer bounds what Fetch allocates before any data is there.
	// Larger bodies make the buffer grow.
	maxFirstBuffer = 64 << 20
)

// ErrNoCertificate reports a TLS server that presented no certificate.
var ErrNoCertificate = errors.New("darwin: the server presented no certificate")

// errRequest reports a request that Fetch does not take.
var errRequest = errors.New("darwin: download: not an https URL, or no size limit")

// Fetcher is the port.Fetcher of macOS.
type Fetcher struct {
	timeout time.Duration
	// Of tests: where connections go to, and the CAs to trust. Without
	// them, the network and those of the system.
	dial func(ctx context.Context, network, addr string) (net.Conn, error)
	cas  *x509.CertPool
}

var _ port.Fetcher = (*Fetcher)(nil)

// NewFetcher returns a Fetcher.
func NewFetcher() *Fetcher { return &Fetcher{timeout: leafTimeout} }

// Fetch implements port.Fetcher. Only ctx limits its time. Connections are
// not kept.
func (f *Fetcher) Fetch(ctx context.Context, req port.Request) ([]byte, error) {
	u, err := url.Parse(req.URL)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || req.MaxBytes <= 0 {
		return nil, errRequest
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, req.URL, nil)
	if err != nil {
		return nil, errRequest
	}
	transport := &http.Transport{
		Proxy:              nil, // not even one from the environment
		DialContext:        f.dial,
		TLSClientConfig:    &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: f.cas},
		ForceAttemptHTTP2:  true,
		DisableCompression: true,
		// CloseIdleConnections skips an HTTP/2 connection whose cancelled
		// stream is not cleaned up yet; this closes it after that.
		DisableKeepAlives:      true,
		MaxResponseHeaderBytes: maxHeaderBytes,
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Transport: transport,
		CheckRedirect: func(next *http.Request, via []*http.Request) error {
			if len(via) > maxRedirects || !redirectAllowed(next.URL, req.RedirectHosts) {
				return port.ErrRedirect
			}
			// It would tell the next host the last URL, credentials included.
			next.Header.Del("Referer")
			return nil
		},
	}
	resp, err := client.Do(r)
	if err != nil {
		return nil, fetchError(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fetchError(port.ErrHTTPStatus)
	}
	data, err := readBody(resp.Body, resp.ContentLength, req.MaxBytes)
	if err != nil {
		return nil, fetchError(err)
	}
	return data, nil
}

// redirectAllowed reports whether a redirect to u is followed.
func redirectAllowed(u *url.URL, hosts []string) bool {
	if u.Scheme != "https" || u.User != nil || u.Port() != "" && u.Port() != "443" {
		return false
	}
	host := strings.ToLower(u.Hostname())
	for _, h := range hosts {
		if host == h || strings.HasPrefix(h, ".") && len(host) > len(h) && strings.HasSuffix(host, h) {
			return true
		}
	}
	return false
}

// readBody reads body to its end, into a buffer that is allocated once when
// the length is known, or else when the body has limit bytes. length is -1
// when it is not known.
func readBody(body io.Reader, length, limit int64) ([]byte, error) {
	if length > limit {
		return nil, port.ErrTooLarge
	}
	if length < 0 {
		length = limit
	}
	// One more byte tells the end from a body that goes on.
	buf := make([]byte, 0, min(length, maxFirstBuffer)+1)
	for {
		if len(buf) == cap(buf) {
			buf = append(buf, 0)[:len(buf)]
		}
		n, err := body.Read(buf[len(buf):cap(buf)])
		buf = buf[:len(buf)+n]
		switch {
		case int64(len(buf)) > limit:
			return nil, port.ErrTooLarge
		case err == io.EOF:
			return buf, nil
		case err != nil:
			return nil, err
		}
	}
}

// fetchError is an error of Fetch without the texts of net/http and of what
// it calls, which can hold a URL: that of a redirect carries credentials.
// What is left is whether a name was not found or timed out, or the cause.
func fetchError(err error) error {
	var dns *net.DNSError
	if errors.As(err, &dns) && (dns.IsNotFound || dns.IsTimeout) {
		return fmt.Errorf("darwin: download: %w", &net.DNSError{Err: "lookup failed", IsNotFound: dns.IsNotFound, IsTimeout: dns.IsTimeout})
	}
	if c := port.Cause(err); c != nil {
		return fmt.Errorf("darwin: download: %w", c)
	}
	return errors.New("darwin: download failed")
}

// LeafCertificate implements port.Fetcher. It gives up after 5 s, or when
// ctx is done.
func (f *Fetcher) LeafCertificate(ctx context.Context, hostport string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, f.timeout)
	defer cancel()
	d := tls.Dialer{Config: &tls.Config{
		// The caller pins the certificate itself; neither the chain nor the
		// name of a self-signed desktop certificate would verify.
		InsecureSkipVerify: true, //nolint:gosec // pinned by the caller
		MinVersion:         tls.VersionTLS12,
	}}
	conn, err := d.DialContext(ctx, "tcp", hostport)
	if err != nil {
		return nil, fmt.Errorf("darwin: TLS connection: %w", err)
	}
	defer conn.Close()
	certs := conn.(*tls.Conn).ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return nil, ErrNoCertificate
	}
	return bytes.Clone(certs[0].Raw), nil
}
