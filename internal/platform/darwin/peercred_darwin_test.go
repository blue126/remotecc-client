package darwin

import (
	"errors"
	"net"
	"os"
	"runtime"
	"strconv"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/blue126/remotecc-client/internal/port"
)

var _ port.PeerCred = (*PeerCred)(nil)

// unixPair returns both ends of a connected pair of local stream sockets.
func unixPair(t *testing.T) (a, b net.Conn) {
	t.Helper()
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	conns := make([]net.Conn, 2)
	for i, fd := range fds {
		f := os.NewFile(uintptr(fd), "pair")
		c, err := net.FileConn(f)
		_ = f.Close()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		conns[i] = c
	}
	return conns[0], conns[1]
}

// fakeXucred makes getsockoptXucred return x and err for the rest of the
// test.
func fakeXucred(t *testing.T, x *unix.Xucred, err error) {
	t.Helper()
	saved := getsockoptXucred
	t.Cleanup(func() { getsockoptXucred = saved })
	getsockoptXucred = func(fd, level, opt int) (*unix.Xucred, error) {
		if level != unix.SOL_LOCAL || opt != unix.LOCAL_PEERCRED {
			t.Errorf("getsockopt level %d option %d", level, opt)
		}
		return x, err
	}
}

// wantFailure checks that Identify failed with the fixed text of kind and
// gave the zero Identity.
func wantFailure(t *testing.T, id port.Identity, err, kind error) {
	t.Helper()
	if id != (port.Identity{}) {
		t.Errorf("Identify = %+v, want the zero Identity", id)
	}
	if !errors.Is(err, kind) {
		t.Fatalf("Identify error %v, want %v", err, kind)
	}
	if err.Error() != kind.Error() {
		t.Errorf("error text %q, want %q", err.Error(), kind.Error())
	}
}

func TestPeerCredSelf(t *testing.T) {
	a, b := unixPair(t)
	if _, err := b.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	id, err := NewPeerCred().Identify(a)
	if err != nil {
		t.Fatalf("Identify: %v", err)
	}
	want := port.Identity{Kind: port.IdentityUID, Value: strconv.Itoa(os.Getuid())}
	if id != want {
		t.Errorf("Identify = %+v, want %+v", id, want)
	}
	// Identify read nothing.
	buf := make([]byte, 2)
	if err := a.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if n, err := a.Read(buf); n != 1 || buf[0] != 'x' || err != nil {
		t.Errorf("Read = %d %q %v", n, buf[:n], err)
	}
}

// TestPeerCredListener identifies the peer of a connection accepted on a
// real listener, after the peer has closed its end: the kernel recorded
// the credentials when the connection was made.
func TestPeerCredListener(t *testing.T) {
	dir, err := os.MkdirTemp("", "pc")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	ln, err := net.Listen("unix", dir+"/s")
	if errors.Is(err, syscall.EPERM) {
		t.Skip("bind is not permitted here; run outside the sandbox")
	}
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	c, err := net.Dial("unix", dir+"/s")
	if err != nil {
		t.Fatal(err)
	}
	s, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	id, err := NewPeerCred().Identify(s)
	want := port.Identity{Kind: port.IdentityUID, Value: strconv.Itoa(os.Getuid())}
	if err != nil || id != want {
		t.Errorf("Identify = %+v, %v; want %+v", id, err, want)
	}
}

func TestPeerCredClosed(t *testing.T) {
	a, _ := unixPair(t)
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	id, err := NewPeerCred().Identify(a)
	wantFailure(t, id, err, ErrPeerCred)
	if !errors.Is(err, net.ErrClosed) {
		t.Errorf("Identify error %v does not match net.ErrClosed", err)
	}
}

func TestPeerCredNotSocket(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	id, err := NewPeerCred().Identify(a)
	wantFailure(t, id, err, ErrNotSocket)
}

// TestPeerCredTCP refuses a TCP connection, on which the options of the
// query name an option of IP that succeeds with a zero structure.
func TestPeerCredTCP(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if errors.Is(err, syscall.EPERM) {
		t.Skip("bind is not permitted here; run outside the sandbox")
	}
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	s, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	id, err := NewPeerCred().Identify(s)
	wantFailure(t, id, err, ErrPeerCred)
	if !errors.Is(err, unix.EAFNOSUPPORT) {
		t.Errorf("Identify error %v, want errno EAFNOSUPPORT", err)
	}
}

// TestPeerCredDatagram refuses a local socket that is not a stream socket.
func TestPeerCredDatagram(t *testing.T) {
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(fds[1])
	f := os.NewFile(uintptr(fds[0]), "dgram")
	c, err := net.FileConn(f)
	_ = f.Close()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	id, err := NewPeerCred().Identify(c)
	wantFailure(t, id, err, ErrPeerCred)
	if !errors.Is(err, unix.EPROTOTYPE) {
		t.Errorf("Identify error %v, want errno EPROTOTYPE", err)
	}
}

func TestPeerCredGetsockoptFails(t *testing.T) {
	a, _ := unixPair(t)
	// GetsockoptXucred allocates the structure before it asks, so a
	// failure still comes with one, whose uid 0 is root's.
	fakeXucred(t, &unix.Xucred{Version: xucredVersion, Uid: 0}, unix.EINVAL)
	id, err := NewPeerCred().Identify(a)
	wantFailure(t, id, err, ErrPeerCred)
	var errno syscall.Errno
	if !errors.As(err, &errno) || errno != unix.EINVAL {
		t.Errorf("Identify error %v, want errno EINVAL", err)
	}
	if port.Cause(err) != unix.EINVAL {
		t.Errorf("Cause = %v", port.Cause(err))
	}
}

func TestPeerCredNoCredentials(t *testing.T) {
	a, _ := unixPair(t)
	fakeXucred(t, nil, nil)
	id, err := NewPeerCred().Identify(a)
	wantFailure(t, id, err, ErrPeerCred)
}

func TestPeerCredInvalid(t *testing.T) {
	for _, tc := range []struct {
		name string
		cred unix.Xucred
		want error
	}{
		{"version", unix.Xucred{Version: 1, Uid: 501}, ErrCredVersion},
		{"version of root", unix.Xucred{Version: 1, Uid: 0}, ErrCredVersion},
		{"uid", unix.Xucred{Version: xucredVersion, Uid: 0xFFFFFFFF}, ErrCredUID},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, _ := unixPair(t)
			cred := tc.cred
			fakeXucred(t, &cred, nil)
			id, err := NewPeerCred().Identify(a)
			wantFailure(t, id, err, tc.want)
		})
	}
	t.Run("largest uid", func(t *testing.T) {
		a, _ := unixPair(t)
		fakeXucred(t, &unix.Xucred{Version: xucredVersion, Uid: 0xFFFFFFFE}, nil)
		id, err := NewPeerCred().Identify(a)
		if want := (port.Identity{Kind: port.IdentityUID, Value: "4294967294"}); err != nil || id != want {
			t.Errorf("Identify = %+v, %v; want %+v", id, err, want)
		}
	})
}

// TestPeerCredCloseRace runs Identify and Close at the same time, many
// times. Each Identify either gets the uid or reports a closed connection,
// and returns in bounded time.
func TestPeerCredCloseRace(t *testing.T) {
	want := port.Identity{Kind: port.IdentityUID, Value: strconv.Itoa(os.Getuid())}
	pc := NewPeerCred()
	var ok, closed int
	for i := range 200 {
		a, _ := unixPair(t)
		type result struct {
			id  port.Identity
			err error
		}
		done := make(chan result, 1)
		closeDone := make(chan error, 1)
		start := make(chan struct{})
		go func() {
			<-start
			id, err := pc.Identify(a)
			done <- result{id, err}
		}()
		go func() {
			<-start
			for range i % 4 { // vary which one goes first
				runtime.Gosched()
			}
			closeDone <- a.Close()
		}()
		close(start)
		select {
		case r := <-done:
			switch {
			case r.err == nil && r.id == want:
				ok++
			case r.err != nil && errors.Is(r.err, net.ErrClosed) && r.id == (port.Identity{}):
				closed++
			default:
				t.Fatalf("Identify = %+v, %v", r.id, r.err)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("Identify did not return")
		}
		select {
		case err := <-closeDone:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("Close did not return")
		}
	}
	t.Logf("%d identified, %d closed", ok, closed)
}

// TestPeerCredCloseDuringQuery closes the connection while the query runs:
// the descriptor stays valid until the callback returns, and Close waits
// for it.
//
// That Close blocks while the callback runs is behaviour of the Go runtime
// (poll.FD.Close waits for the references that are still held), not a
// documented guarantee: RawConn.Control only documents that fd stays valid
// while f runs. If a Go release changes it, this test fails on the
// "Close returned during the query" check, not Identify.
func TestPeerCredCloseDuringQuery(t *testing.T) {
	a, _ := unixPair(t)
	inside, release := make(chan struct{}), make(chan struct{})
	saved := getsockoptXucred
	t.Cleanup(func() { getsockoptXucred = saved })
	getsockoptXucred = func(fd, level, opt int) (*unix.Xucred, error) {
		close(inside)
		<-release
		return saved(fd, level, opt)
	}
	type result struct {
		id  port.Identity
		err error
	}
	done := make(chan result, 1)
	go func() {
		id, err := NewPeerCred().Identify(a)
		done <- result{id, err}
	}()
	select {
	case <-inside:
	case <-time.After(10 * time.Second):
		t.Fatal("the query did not start")
	}
	closeDone := make(chan error, 1)
	go func() { closeDone <- a.Close() }()
	select {
	case err := <-closeDone:
		t.Fatalf("Close returned during the query: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	want := port.Identity{Kind: port.IdentityUID, Value: strconv.Itoa(os.Getuid())}
	select {
	case r := <-done:
		if r.err != nil || r.id != want {
			t.Errorf("Identify = %+v, %v; want %+v", r.id, r.err, want)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Identify did not return")
	}
	select {
	case err := <-closeDone:
		if err != nil {
			t.Errorf("Close: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Close did not return")
	}
}
