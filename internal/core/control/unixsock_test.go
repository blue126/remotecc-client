//go:build unix

package control

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/blue126/remotecc-client/internal/core/codes"
	"github.com/blue126/remotecc-client/internal/port"
)

// The tests in this file check that a client reads the refusal of the server
// to the end on a real Unix socket, although the server closes the connection
// without reading what the client sent.

// unixAttempts is how often every combination is tried.
const unixAttempts = 32

// gateListener is a listener whose Accept waits until the test releases it.
type gateListener struct {
	inner  net.Listener // nil: the test hands over the connections
	gate   chan net.Conn
	once   sync.Once
	closed chan struct{}
}

func newGateListener(inner net.Listener) *gateListener {
	return &gateListener{inner: inner, gate: make(chan net.Conn), closed: make(chan struct{})}
}

// Accept returns the connection that release hands over or, when it hands
// over nil, the next one of the inner listener.
func (g *gateListener) Accept() (net.Conn, error) {
	select {
	case c := <-g.gate:
		if c != nil {
			return c, nil
		}
		return g.inner.Accept()
	case <-g.closed:
		return nil, net.ErrClosed
	}
}

// release lets one Accept return conn.
func (g *gateListener) release(t *testing.T, conn net.Conn) {
	t.Helper()
	select {
	case g.gate <- conn:
	case <-time.After(patience):
		t.Fatal("Accept was not called")
	}
}

func (g *gateListener) Close() error {
	err := net.ErrClosed
	g.once.Do(func() {
		close(g.closed)
		err = nil
		if g.inner != nil {
			err = g.inner.Close()
		}
	})
	return err
}

func (g *gateListener) Closed() bool {
	select {
	case <-g.closed:
		return true
	default:
		return false
	}
}

func (g *gateListener) Addr() net.Addr {
	if g.inner != nil {
		return g.inner.Addr()
	}
	return &net.UnixAddr{Net: "unix"}
}

// unixConn checks that c is a real Unix socket connection.
func unixConn(t *testing.T, c net.Conn) *net.UnixConn {
	t.Helper()
	u, ok := c.(*net.UnixConn)
	if !ok {
		t.Fatalf("a %T, want a *net.UnixConn", c)
	}
	return u
}

// transport connects clients to a server through real Unix sockets.
type transport struct {
	ln *gateListener
	// dial connects a client. It returns the server's end when the test
	// hands it over to Accept, and nil when the listener accepts it.
	dial func(t *testing.T) (client *net.UnixConn, server net.Conn)
}

// socketpair returns a transport whose connections are socket pairs.
func socketpair(t *testing.T) transport {
	return transport{
		ln: newGateListener(nil),
		dial: func(t *testing.T) (*net.UnixConn, net.Conn) {
			t.Helper()
			fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
			if err != nil {
				t.Fatal(err)
			}
			conns := make([]*net.UnixConn, 2)
			for i, fd := range fds {
				f := os.NewFile(uintptr(fd), "pair")
				c, err := net.FileConn(f)
				_ = f.Close()
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = c.Close() })
				conns[i] = unixConn(t, c)
			}
			return conns[0], conns[1]
		},
	}
}

// listener returns a transport that listens on a socket in a short
// temporary directory. It skips the test when that is not possible.
func listener(t *testing.T) transport {
	t.Helper()
	dir, err := os.MkdirTemp("", "rcc")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	path := filepath.Join(dir, "s")
	if max := len(syscall.RawSockaddrUnix{}.Path) - 1; len(path) > max {
		t.Skipf("socket path of %d bytes, longer than %d", len(path), max)
	}
	ln, err := net.Listen("unix", path)
	if errors.Is(err, syscall.EPERM) {
		t.Skipf("listen: %v", err)
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	return transport{
		ln: newGateListener(ln),
		dial: func(t *testing.T) (*net.UnixConn, net.Conn) {
			t.Helper()
			c, err := net.Dial("unix", path)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = c.Close() })
			return unixConn(t, c), nil
		},
	}
}

// unixServer is a server behind a transport.
type unixServer struct {
	*harness
	tr       transport
	accepted chan net.Conn
}

func startUnix(t *testing.T, tr transport, identify func(net.Conn) (port.Identity, error)) *unixServer {
	t.Helper()
	accepted := make(chan net.Conn, 1)
	h := start(t, options{
		inner:    tr.ln,
		identify: identify,
		accepted: func(_ *harness, c net.Conn) { accepted <- c },
	})
	return &unixServer{harness: h, tr: tr, accepted: accepted}
}

// admit releases Accept for a connection and returns the server's end of it.
func (s *unixServer) admit(end net.Conn) net.Conn {
	s.t.Helper()
	s.tr.ln.release(s.t, end)
	server := receive(s.t, s.accepted)
	unixConn(s.t, server)
	return server
}

// readToEnd reads until an error.
func readToEnd(c *net.UnixConn) ([]byte, error) {
	if err := c.SetReadDeadline(time.Now().Add(patience)); err != nil {
		return nil, err
	}
	var got []byte
	buf := make([]byte, 2*MaxLine)
	for {
		n, err := c.Read(buf)
		got = append(got, buf[:n]...)
		if err != nil {
			return got, err
		}
	}
}

// order is the order of the client's write and the server's refusal.
type order string

const (
	// clientFirst: the client's line waits unread at the server when the
	// server refuses and closes.
	clientFirst order = "client first"
	// serverFirst: the client writes once the server has refused and
	// closed, then reads.
	serverFirst order = "server first"
)

// refused connects a client in the given order and checks that it reads
// the line of code and then the end. It reports the error of a write that
// came after the close.
func (s *unixServer) refused(o order, code codes.Code, path phase) (writeErr error) {
	s.t.Helper()
	client, end := s.tr.dial(s.t)
	if o == clientFirst {
		if _, err := io.WriteString(client, hello+"\n"); err != nil {
			s.t.Fatalf("write before Accept: %v", err)
		}
	}
	server := s.admit(end)
	if o == serverFirst {
		s.await(server, phaseEnded, 1)
		_ = client.SetWriteDeadline(time.Now().Add(patience))
		_, writeErr = io.WriteString(client, hello+"\n")
		if writeErr != nil && !errors.Is(writeErr, syscall.EPIPE) && !errors.Is(writeErr, syscall.ECONNRESET) {
			s.t.Fatalf("write after the close: %v", writeErr)
		}
	}
	got, err := readToEnd(client)
	// Linux ends the connection with ECONNRESET when the server closed it with
	// the client's line unread. What the server wrote arrives before that.
	ended := errors.Is(err, io.EOF) || o == clientFirst && errors.Is(err, syscall.ECONNRESET)
	if want := failure(nil, code); !bytes.Equal(got, want) || !ended {
		s.t.Fatalf("read %q, %v\nwant %q, then the end", got, err, want)
	}
	s.await(server, phaseEnded, 1)
	if n := s.rec.count(server, path); n != 1 {
		s.t.Errorf("phase %q: seen %d times, want 1", path, n)
	}
	// Otherwise the server did not close with the line unread.
	if n := s.rec.count(server, phaseHandshakeRead); o == clientFirst && n != 0 {
		s.t.Errorf("phase %q: seen %d times, want 0", phaseHandshakeRead, n)
	}
	return writeErr
}

// attempts runs refused unixAttempts times and logs the writes that failed.
func (s *unixServer) attempts(o order, code codes.Code, path phase) {
	s.t.Helper()
	failed := map[syscall.Errno]int{}
	for range unixAttempts {
		if err := s.refused(o, code, path); err != nil {
			var errno syscall.Errno
			errors.As(err, &errno)
			failed[errno]++
		}
	}
	for errno, n := range failed {
		s.t.Logf("%d of %d writes failed with %v", n, unixAttempts, errno)
	}
}

func TestUnixRefusal(t *testing.T) {
	transports := []struct {
		name string
		new  func(*testing.T) transport
	}{
		{"socketpair", socketpair},
		{"listener", listener},
	}
	orders := []order{clientFirst, serverFirst}
	for _, tt := range transports {
		for _, o := range orders {
			t.Run(fmt.Sprintf("%s/denied/%s", tt.name, o), func(t *testing.T) {
				s := startUnix(t, tt.new(t), func(net.Conn) (port.Identity, error) {
					return stranger, nil
				})
				s.attempts(o, codes.NotAuthorized, phaseIdentify)
			})
			t.Run(fmt.Sprintf("%s/busy/%s", tt.name, o), func(t *testing.T) {
				s := startUnix(t, tt.new(t), func(net.Conn) (port.Identity, error) {
					return employee, nil
				})
				// The sessions wait for the handshake.
				for range maxSessions {
					_, end := s.tr.dial(t)
					s.await(s.admit(end), phaseHandshakeRead, 1)
				}
				s.attempts(o, codes.ControlBusy, phaseRefuse)
			})
		}
	}
}
