package darwin

import (
	"errors"
	"net"
	"strconv"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/blue126/remotecc-client/internal/port"
)

// xucredVersion is XUCRED_VERSION of <sys/ucred.h>, the only version of
// struct xucred. golang.org/x/sys does not define it.
const xucredVersion = 0

// Errors of PeerCred. Their texts are fixed, and Identify returns the zero
// Identity with each of them. errors.Is matches them; when the connection
// could not be reached or the system refused the query, the error of
// Identify is ErrPeerCred and also matches what the runtime or the system
// gave: net.ErrClosed for a connection that is closed, or a syscall.Errno
// that errors.As reaches.
var (
	// ErrNotSocket reports a connection that is not a syscall.Conn, so it
	// has no socket to ask.
	ErrNotSocket = errors.New("darwin: the control connection is not a socket")
	// ErrPeerCred reports that the credentials of the peer could not be
	// read from the socket.
	ErrPeerCred = errors.New("darwin: cannot read the credentials of the peer")
	// ErrCredVersion reports credentials of a version other than
	// XUCRED_VERSION.
	ErrCredVersion = errors.New("darwin: the credentials of the peer have an unknown version")
	// ErrCredUID reports credentials whose uid is not that of an account.
	ErrCredUID = errors.New("darwin: the credentials of the peer have an invalid uid")
)

// getsockoptXucred is unix.GetsockoptXucred. Tests replace it.
var getsockoptXucred = unix.GetsockoptXucred

// PeerCred is the port.PeerCred of macOS. It asks the socket of a local
// connection for the effective uid of its peer with LOCAL_PEERCRED, which
// the kernel recorded when the connection was made.
type PeerCred struct{}

// NewPeerCred returns a PeerCred.
func NewPeerCred() *PeerCred { return &PeerCred{} }

// Identify returns the effective uid of the peer of conn, which must be a
// stream socket of the local domain, such as a *net.UnixConn.
//
// It reaches the descriptor only through syscall.RawConn.Control and, in
// the callback, while the runtime holds the descriptor so that a concurrent
// Close cannot let it be reused, first checks that it is a local stream
// socket, then asks for the credentials. A socket of another domain fails
// with ErrPeerCred and EAFNOSUPPORT, one of another type with ErrPeerCred
// and EPROTOTYPE. It does not read from or write to conn and keeps nothing
// of it. On a connection that is closed, Control fails at once.
func (*PeerCred) Identify(conn net.Conn) (port.Identity, error) {
	sc, ok := conn.(syscall.Conn)
	if !ok {
		return port.Identity{}, ErrNotSocket
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return port.Identity{}, fail(ErrPeerCred, err)
	}
	var (
		cred   *unix.Xucred
		optErr error
	)
	if err := raw.Control(func(fd uintptr) {
		// SOL_LOCAL and LOCAL_PEERCRED are 0 and 1, which on a socket of
		// another domain name another option, such as IP_OPTIONS of
		// IPPROTO_IP, that may succeed and leave the structure zero.
		if optErr = localStream(int(fd)); optErr != nil {
			return
		}
		cred, optErr = getsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
	}); err != nil {
		return port.Identity{}, fail(ErrPeerCred, err)
	}
	// GetsockoptXucred returns a structure even when getsockopt fails; it
	// holds nothing then, and its zero uid would read as root.
	if optErr != nil {
		return port.Identity{}, fail(ErrPeerCred, optErr)
	}
	if cred == nil {
		return port.Identity{}, ErrPeerCred
	}
	if cred.Version != xucredVersion {
		return port.Identity{}, ErrCredVersion
	}
	id := port.Identity{Kind: port.IdentityUID, Value: strconv.FormatUint(uint64(cred.Uid), 10)}
	if !id.WellFormed() {
		return port.Identity{}, ErrCredUID
	}
	return id, nil
}

// localStream returns nil if fd is a stream socket of the local domain, or
// else a syscall.Errno: what the system gave, EAFNOSUPPORT for a socket of
// another domain, or EPROTOTYPE for one of another type.
func localStream(fd int) error {
	sa, err := unix.Getsockname(fd)
	if err != nil {
		return err
	}
	if _, ok := sa.(*unix.SockaddrUnix); !ok {
		return unix.EAFNOSUPPORT
	}
	typ, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_TYPE)
	if err != nil {
		return err
	}
	if typ != unix.SOCK_STREAM {
		return unix.EPROTOTYPE
	}
	return nil
}
