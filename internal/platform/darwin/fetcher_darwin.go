package darwin

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"time"

	"github.com/blue126/remotecc-client/internal/port"
)

// leafTimeout bounds LeafCertificate: the connection and the handshake.
const leafTimeout = 5 * time.Second

// ErrNoCertificate reports a TLS server that presented no certificate.
var ErrNoCertificate = errors.New("darwin: the server presented no certificate")

// Fetcher is the port.Fetcher of macOS. So far it only reads certificates:
// downloads come with the update stories, and Fetch fails until then.
type Fetcher struct {
	timeout time.Duration
}

var _ port.Fetcher = (*Fetcher)(nil)

// NewFetcher returns a Fetcher.
func NewFetcher() *Fetcher { return &Fetcher{timeout: leafTimeout} }

// Fetch implements port.Fetcher. It is not implemented yet and fails with an
// error that matches errors.ErrUnsupported.
func (*Fetcher) Fetch(context.Context, port.Request) ([]byte, error) {
	return nil, fmt.Errorf("darwin: downloads: %w", errors.ErrUnsupported)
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
