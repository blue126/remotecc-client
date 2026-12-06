package darwin

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/blue126/remotecc-client/internal/port"
)

// socketDir returns a directory whose paths fit a Unix socket address.
func socketDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "cd")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func TestControlDialerConnects(t *testing.T) {
	path := filepath.Join(socketDir(t), "s")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			accepted <- ""
			return
		}
		defer c.Close()
		buf := make([]byte, 5)
		n, _ := c.Read(buf)
		accepted <- string(buf[:n])
	}()
	conn, err := NewControlDialer(path).Dial(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	if got := <-accepted; got != "hello" {
		t.Errorf("server read %q", got)
	}
}

func TestControlDialerErrors(t *testing.T) {
	dir := socketDir(t)

	// A socket that nobody listens on any more.
	stale := filepath.Join(dir, "stale")
	ln, err := net.Listen("unix", stale)
	if err != nil {
		t.Fatal(err)
	}
	ln.(*net.UnixListener).SetUnlinkOnClose(false)
	_ = ln.Close()

	file := filepath.Join(dir, "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}

	// A socket in a directory that the account may not search.
	locked := filepath.Join(dir, "locked")
	if err := os.Mkdir(locked, 0o700); err != nil {
		t.Fatal(err)
	}
	inner := filepath.Join(locked, "s")
	ln2, err := net.Listen("unix", inner)
	if err != nil {
		t.Fatal(err)
	}
	defer ln2.Close()
	if err := os.Chmod(locked, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0o700) })

	cases := []struct {
		name  string
		path  string
		want  error
		errno syscall.Errno
	}{
		{"missing", filepath.Join(dir, "missing"), port.ErrNoEndpoint, syscall.ENOENT},
		{"missing directory", filepath.Join(dir, "nodir", "s"), port.ErrNoEndpoint, syscall.ENOENT},
		{"not a directory", filepath.Join(file, "s"), port.ErrNoEndpoint, syscall.ENOTDIR},
		{"nobody listens", stale, port.ErrNoEndpoint, syscall.ECONNREFUSED},
	}
	if os.Geteuid() != 0 { // root may search any directory
		cases = append(cases, struct {
			name  string
			path  string
			want  error
			errno syscall.Errno
		}{"permission", inner, port.ErrRefused, syscall.EACCES})
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			conn, err := NewControlDialer(tc.path).Dial(context.Background())
			if conn != nil {
				_ = conn.Close()
			}
			var errno syscall.Errno
			if !errors.Is(err, tc.want) || !errors.As(err, &errno) || errno != tc.errno {
				t.Errorf("%v, want %v and %v", err, tc.want, tc.errno)
			}
			other := port.ErrRefused
			if tc.want == port.ErrRefused {
				other = port.ErrNoEndpoint
			}
			if errors.Is(err, other) {
				t.Errorf("%v also matches %v", err, other)
			}
		})
	}
}

func TestControlDialerCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := NewControlDialer(filepath.Join(socketDir(t), "s")).Dial(ctx)
	if err == nil || errors.Is(err, port.ErrRefused) {
		t.Errorf("%v", err)
	}
}
