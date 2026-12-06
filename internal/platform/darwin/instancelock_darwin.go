package darwin

import (
	"errors"
	"fmt"
	"os"
	"sync"

	"golang.org/x/sys/unix"

	"github.com/blue126/remotecc-client/internal/port"
)

// Errors of InstanceLock. Their texts are fixed. ErrHeld is the only error
// that wraps port.ErrInstanceHeld. Every other error of Acquire matches one
// of the others with errors.Is, and also the syscall.Errno that the system
// gave, if any, with errors.As.
var (
	// ErrHeld reports that another open file description, in this or
	// another process, holds the lock.
	ErrHeld = fmt.Errorf("darwin: %w", port.ErrInstanceHeld)
	// ErrLockOpen reports that the lock file could not be opened, made or
	// described, as when it is a symbolic link (ELOOP) or a directory
	// (EISDIR).
	ErrLockOpen = errors.New("darwin: cannot open the instance lock file")
	// ErrLockFile reports a lock file that is not a regular file owned by
	// the effective uid of this process without permissions for its group
	// or for others.
	ErrLockFile = errors.New("darwin: the instance lock file is not a private regular file")
	// ErrLock reports that flock failed for another reason than the lock
	// being held.
	ErrLock = errors.New("darwin: cannot take the instance lock")
)

// The system calls of InstanceLock. Tests replace them.
var (
	lockFstat = unix.Fstat
	lockFlock = unix.Flock
)

var _ port.InstanceLock = (*InstanceLock)(nil)

// InstanceLock is the port.InstanceLock of macOS: an exclusive flock on a
// lock file. The kernel drops the lock when the descriptor is closed,
// including when the process dies, so a lock file left behind by a crash
// does not block the next start. The file is never removed: removing it
// while another process waits to open it would let two processes hold locks
// on two different files of the same name.
type InstanceLock struct {
	path string
}

// NewInstanceLock returns an InstanceLock on the file at path, which the
// application takes from paths.LockFile.
func NewInstanceLock(path string) *InstanceLock { return &InstanceLock{path: path} }

// Acquire opens the lock file, making it with mode 0600 when it is missing,
// without following a symbolic link, and takes an exclusive flock on it
// without waiting. Before the lock it checks that the file is a regular
// file owned by the effective uid of this process without group or other
// permission bits; otherwise it fails with ErrLockFile. When the lock is
// held, by another descriptor of this process too, it fails with ErrHeld.
//
// The release function closes the descriptor, which frees the lock; it may
// be called more than once. On failure the descriptor is closed already.
func (l *InstanceLock) Acquire() (func(), error) {
	fd, err := openLock(l.path)
	if err != nil {
		return nil, fail(ErrLockOpen, err)
	}
	if err := checkLock(fd); err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	for {
		err = lockFlock(fd, unix.LOCK_EX|unix.LOCK_NB)
		if err != unix.EINTR {
			break
		}
	}
	if err != nil {
		_ = unix.Close(fd)
		if err == unix.EWOULDBLOCK {
			return nil, ErrHeld
		}
		return nil, fail(ErrLock, err)
	}
	var once sync.Once
	return func() { once.Do(func() { _ = unix.Close(fd) }) }, nil
}

// openLock opens path for the lock and returns its descriptor or the errno.
func openLock(path string) (int, error) {
	for {
		fd, err := unix.Open(path, unix.O_RDWR|unix.O_CREAT|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
		if err != unix.EINTR {
			return fd, err
		}
	}
}

// checkLock returns nil when fd is a private regular file of this user.
func checkLock(fd int) error {
	var st unix.Stat_t
	if err := lockFstat(fd, &st); err != nil {
		return fail(ErrLockOpen, err)
	}
	if uint32(st.Mode)&unix.S_IFMT != unix.S_IFREG || st.Uid != uint32(os.Geteuid()) || st.Mode&0o077 != 0 {
		return ErrLockFile
	}
	return nil
}
