package darwin

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/blue126/remotecc-client/internal/port"
)

func TestLeafCertificate(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()
	hostport := strings.TrimPrefix(srv.URL, "https://")
	der, err := NewFetcher().LeafCertificate(context.Background(), hostport)
	if err != nil {
		t.Fatal(err)
	}
	if want := srv.Certificate().Raw; !bytes.Equal(der, want) {
		t.Errorf("got %d bytes, not the leaf of the server", len(der))
	}
}

func TestLeafCertificateFailures(t *testing.T) {
	// A port that nobody listens on.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := ln.Addr().String()
	_ = ln.Close()
	if _, err := NewFetcher().LeafCertificate(context.Background(), closed); err == nil {
		t.Error("no error without a server")
	}

	// A server that accepts and never speaks TLS.
	silent, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	go func() {
		for {
			c, err := silent.Accept()
			if err != nil {
				return
			}
			defer c.Close()
		}
	}()
	f := &Fetcher{timeout: 100 * time.Millisecond}
	begin := time.Now()
	if _, err := f.LeafCertificate(context.Background(), silent.Addr().String()); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("%v", err)
	}
	if time.Since(begin) > 5*time.Second {
		t.Errorf("took %v", time.Since(begin))
	}
	if NewFetcher().timeout != 5*time.Second {
		t.Error("the timeout is not 5 s")
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := NewFetcher().LeafCertificate(ctx, silent.Addr().String()); !errors.Is(err, context.Canceled) {
		t.Errorf("%v", err)
	}
}

// web is an HTTPS server that every name leads to. It answers as github.com
// and all the other hosts that a test needs, with a certificate for them.
type web struct {
	*httptest.Server
	mu    sync.Mutex
	dials []string
	// referers are the Referer headers of the requests.
	referers []string
}

const releaseHost = "https://github.com"

var releaseHosts = []string{"github.com", ".githubusercontent.com"}

func newWeb(t *testing.T, handler http.HandlerFunc) (*web, *Fetcher) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		DNSNames: []string{"github.com", "*.githubusercontent.com", "*.a.githubusercontent.com", "githubusercontent.com", "*.example", "evilgithub.com", "gist.github.com"},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	w := &web{}
	w.Server = httptest.NewUnstartedServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		w.mu.Lock()
		w.referers = append(w.referers, r.Referer())
		w.mu.Unlock()
		handler(rw, r)
	}))
	w.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}}}
	w.EnableHTTP2 = true
	w.Config.ErrorLog = log.New(io.Discard, "", 0)
	w.StartTLS()
	t.Cleanup(w.Close)
	f := NewFetcher()
	f.cas = x509.NewCertPool()
	f.cas.AddCert(cert)
	f.dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		w.mu.Lock()
		w.dials = append(w.dials, addr)
		w.mu.Unlock()
		return new(net.Dialer).DialContext(ctx, network, w.Listener.Addr().String())
	}
	return w, f
}

func (w *web) dialled() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.Clone(w.dials)
}

func TestFetch(t *testing.T) {
	body := bytes.Repeat([]byte("0123456789"), 20_000)
	var header http.Header
	_, f := newWeb(t, func(w http.ResponseWriter, r *http.Request) {
		header = r.Header.Clone()
		if r.URL.Path == "/chunked" {
			w.WriteHeader(http.StatusOK)
			w.(http.Flusher).Flush() // no Content-Length
		}
		_, _ = w.Write(body)
	})
	// The variable for a proxy is ignored.
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	for _, path := range []string{"/sized", "/chunked"} {
		for limit, want := range map[int]error{len(body) - 1: port.ErrTooLarge, len(body): nil, len(body) + 1: nil} {
			got, err := f.Fetch(context.Background(), port.Request{URL: releaseHost + path, MaxBytes: int64(limit)})
			if !errors.Is(err, want) || want == nil && !bytes.Equal(got, body) || want != nil && got != nil {
				t.Errorf("%s, at most %d: %d bytes, %v", path, limit, len(got), err)
			}
		}
	}
	if v := header.Get("Accept-Encoding"); v != "" {
		t.Errorf("Accept-Encoding: %s", v)
	}
	for _, req := range []port.Request{
		{URL: "http://github.com/", MaxBytes: 1}, {URL: "https://u:p@github.com/", MaxBytes: 1},
		{URL: "https:///x", MaxBytes: 1}, {URL: "%", MaxBytes: 1}, {URL: releaseHost, MaxBytes: 0},
	} {
		if _, err := f.Fetch(context.Background(), req); err != errRequest {
			t.Errorf("%s: %v", req.URL, err)
		}
	}
}

// TestFetchEndsTooLarge: a body without an end is not read further than the
// limit.
func TestFetchEndsTooLarge(t *testing.T) {
	_, f := newWeb(t, func(w http.ResponseWriter, r *http.Request) {
		for r.Context().Err() == nil {
			if _, err := w.Write(make([]byte, 1000)); err != nil {
				return
			}
		}
	})
	if _, err := f.Fetch(t.Context(), port.Request{URL: releaseHost, MaxBytes: 5000}); !errors.Is(err, port.ErrTooLarge) {
		t.Error(err)
	}
}

func TestFetchKeepsTheEncoding(t *testing.T) {
	_, f := newWeb(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		_, _ = io.WriteString(w, "not unpacked")
	})
	if got, err := f.Fetch(t.Context(), port.Request{URL: releaseHost, MaxBytes: 100}); err != nil || string(got) != "not unpacked" {
		t.Errorf("%q, %v", got, err)
	}
}

func TestFetchRedirects(t *testing.T) {
	const secret = "credential"
	for name, tc := range map[string]struct {
		to    string
		hosts []string
		ok    bool
	}{
		"same host":            {"https://github.com/end", releaseHosts, true},
		"relative":             {"/end", releaseHosts, true},
		"subdomain":            {"https://release-assets.githubusercontent.com/end?sig=" + secret, releaseHosts, true},
		"deeper subdomain":     {"https://b.a.githubusercontent.com/end", releaseHosts, true},
		"port 443, upper case": {"https://X.GitHubUserContent.com:443/end", releaseHosts, true},
		"another host":         {"https://cdn.example/end?sig=" + secret, releaseHosts, false},
		"looks alike":          {"https://githubusercontent.com.example/end", releaseHosts, false},
		"same ending":          {"https://evilgithub.com/end", releaseHosts, false},
		"no subdomain":         {"https://githubusercontent.com/end", releaseHosts, false},
		"subdomain of github":  {"https://gist.github.com/end", releaseHosts, false},
		"http":                 {"http://github.com/end", releaseHosts, false},
		"another port":         {"https://github.com:8443/end", releaseHosts, false},
		"user name":            {"https://user@github.com/end", releaseHosts, false},
		"password":             {"https://user:" + secret + "@github.com/end", releaseHosts, false},
		"not a URL":            {"https://github.com:" + secret + "/%zz", releaseHosts, false},
		"none allowed":         {"https://github.com/end", nil, false},
	} {
		w, f := newWeb(t, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/end" {
				_, _ = io.WriteString(w, "body")
				return
			}
			w.Header().Set("Location", tc.to)
			w.WriteHeader(http.StatusFound)
		})
		got, err := f.Fetch(t.Context(), port.Request{URL: releaseHost + "/start?x=" + secret, MaxBytes: 10, RedirectHosts: tc.hosts})
		if tc.ok {
			if err != nil || string(got) != "body" {
				t.Errorf("%s: %q, %v", name, got, err)
			}
		} else {
			if err == nil || name != "not a URL" && !errors.Is(err, port.ErrRedirect) {
				t.Errorf("%s: %q, %v", name, got, err)
			}
			if d := w.dialled(); !slices.Equal(d, []string{"github.com:443"}) {
				t.Errorf("%s: connected to %q", name, d)
			}
		}
		for err := err; err != nil; err = errors.Unwrap(err) {
			if s := fmt.Sprintf("%v %+v", err, err); strings.Contains(s, secret) || strings.Contains(s, "//") {
				t.Errorf("%s: the error holds a URL: %s", name, s)
			}
		}
		if i := slices.IndexFunc(w.referers, func(r string) bool { return r != "" }); i >= 0 {
			t.Errorf("%s: Referer %q", name, w.referers)
		}
	}
}

func TestFetchCountsRedirects(t *testing.T) {
	w, f := newWeb(t, func(w http.ResponseWriter, r *http.Request) {
		n, _ := strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/"))
		if n == 0 {
			_, _ = io.WriteString(w, "body")
			return
		}
		http.Redirect(w, r, fmt.Sprintf("https://github.com/%d", n-1), http.StatusFound)
	})
	get := func(n int) error {
		_, err := f.Fetch(t.Context(), port.Request{URL: fmt.Sprintf("https://github.com/%d", n), MaxBytes: 10, RedirectHosts: releaseHosts})
		return err
	}
	if err := get(5); err != nil {
		t.Errorf("5 redirects: %v", err)
	}
	before := len(w.referers)
	if err := get(6); !errors.Is(err, port.ErrRedirect) {
		t.Errorf("6 redirects: %v", err)
	}
	if n := len(w.referers) - before; n != 6 {
		t.Errorf("%d requests, want 6", n)
	}
}

// closeNotice is a connection that tells when it is closed.
type closeNotice struct {
	net.Conn
	once   sync.Once
	closed chan struct{}
}

func (c *closeNotice) Close() error {
	c.once.Do(func() { close(c.closed) })
	return c.Conn.Close()
}

// TestFetchClosesConnection: a download over HTTP/2 that is cancelled, before
// or after the headers, leaves no connection open, nor does a complete one.
func TestFetchClosesConnection(t *testing.T) {
	entered := make(chan int, 1)
	_, f := newWeb(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/body" {
			_, _ = io.WriteString(w, "x")
			w.(http.Flusher).Flush()
		}
		entered <- r.ProtoMajor
		if r.URL.Path != "/complete" {
			<-r.Context().Done()
		}
	})
	dial := f.dial
	conns := make(chan *closeNotice, 1)
	f.dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := dial(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		n := &closeNotice{Conn: c, closed: make(chan struct{})}
		conns <- n
		return n, nil
	}
	for _, path := range []string{"/headers", "/body", "/complete"} {
		for range 20 {
			ctx, cancel := context.WithCancel(t.Context())
			result := make(chan error, 1)
			go func() {
				_, err := f.Fetch(ctx, port.Request{URL: releaseHost + path, MaxBytes: 100})
				result <- err
			}()
			if v := <-entered; v != 2 {
				t.Fatalf("HTTP/%d", v)
			}
			var want error
			if path != "/complete" {
				cancel()
				want = context.Canceled
			}
			if err := <-result; !errors.Is(err, want) {
				t.Errorf("%s: %v", path, err)
			}
			cancel()
			select {
			case <-(<-conns).closed:
			case <-time.After(5 * time.Second):
				t.Fatalf("%s: the connection is still open", path)
			}
		}
	}
}

func TestFetchFailures(t *testing.T) {
	status := http.StatusOK
	entered := make(chan struct{}, 1)
	w, f := newWeb(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/hang":
			entered <- struct{}{}
			<-r.Context().Done()
		case "/short":
			w.Header().Set("Content-Length", "10")
			_, _ = io.WriteString(w, "abc")
		default:
			w.WriteHeader(status)
		}
	})
	req := func(path string) port.Request { return port.Request{URL: releaseHost + path, MaxBytes: 100} }
	for _, status = range []int{201, 206, 302, 304, 403, 404, 500} { // 302 without a Location
		if _, err := f.Fetch(t.Context(), req("/")); !errors.Is(err, port.ErrHTTPStatus) {
			t.Errorf("%d: %v", status, err)
		}
	}
	if got, err := f.Fetch(t.Context(), req("/short")); err == nil || got != nil {
		t.Errorf("cut short: %q, %v", got, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	go func() { <-entered; cancel() }()
	if _, err := f.Fetch(ctx, req("/hang")); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled: %v", err)
	}
	// The certificate counts.
	untrusted := &Fetcher{dial: f.dial, cas: x509.NewCertPool()}
	if _, err := untrusted.Fetch(t.Context(), req("/")); err == nil {
		t.Error("an unknown CA is trusted")
	}
	if _, err := f.Fetch(t.Context(), port.Request{URL: "https://other.test/", MaxBytes: 1}); err == nil {
		t.Error("a certificate for another name is accepted")
	}
	w.Close()
	if _, err := f.Fetch(t.Context(), req("/")); !errors.Is(err, syscall.ECONNREFUSED) {
		t.Errorf("no server: %v", err)
	}
	f.dial = func(context.Context, string, string) (net.Conn, error) {
		return nil, &net.DNSError{Err: "x", Name: "secret.example", IsNotFound: true}
	}
	var dns *net.DNSError
	if _, err := f.Fetch(t.Context(), req("/")); !errors.As(err, &dns) || !dns.IsNotFound || strings.Contains(err.Error(), "secret") {
		t.Errorf("no such name: %v", err)
	}
}
