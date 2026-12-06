package darwin

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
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

func TestFetchIsNotImplemented(t *testing.T) {
	if _, err := NewFetcher().Fetch(context.Background(), port.Request{URL: "https://example.invalid/", MaxBytes: 1}); !errors.Is(err, errors.ErrUnsupported) {
		t.Errorf("%v", err)
	}
}
