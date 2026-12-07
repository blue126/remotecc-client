package darwin

import (
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strconv"

	"golang.org/x/sys/unix"

	"github.com/blue126/remotecc-client/internal/port"
)

// sudoUIDVar is the variable in which sudo passes the user ID of the account
// that ran it.
const sudoUIDVar = "SUDO_UID"

// ErrNoInvoker is returned by Env.RegisteredUserSource when the process was
// not started through sudo by an account other than root.
var ErrNoInvoker = errors.New("darwin: no account ran this process through sudo")

// ErrUserRecord reports an account whose IDs or home directory cannot be
// used.
var ErrUserRecord = errors.New("darwin: the account record is unusable")

// The lookups of Env. Tests replace them.
var (
	getenv       = os.Getenv
	geteuid      = os.Geteuid
	lookupUser   = user.Lookup
	lookupUserID = user.LookupId
	isTerminal   = func(fd int) bool {
		_, err := unix.IoctlGetTermios(fd, unix.TIOCGETA)
		return err == nil
	}
)

var _ port.Env = (*Env)(nil)

// Env is the port.Env of macOS.
type Env struct{}

// NewEnv returns an Env.
func NewEnv() *Env { return &Env{} }

// InWSL implements port.Env: macOS is never WSL.
func (*Env) InWSL() bool { return false }

// Elevated implements port.Env: the effective user is root.
func (*Env) Elevated() bool { return geteuid() == 0 }

// RegisteredUserSource implements port.Env with the SUDO_UID variable that
// sudo sets. It returns ErrNoInvoker when it is missing, malformed or 0.
func (*Env) RegisteredUserSource() (port.Identity, error) {
	id := port.Identity{Kind: port.IdentityUID, Value: getenv(sudoUIDVar)}
	if !id.WellFormed() || id.Value == "0" {
		return port.Identity{}, ErrNoInvoker
	}
	return id, nil
}

// LookupUser implements port.Env with os/user, which asks the directory
// services of the system. A decimal nameOrUID is a user ID. The record must
// have numeric IDs and an absolute home directory, or the error matches
// ErrUserRecord.
func (*Env) LookupUser(nameOrUID string) (port.User, error) {
	var u *user.User
	var err error
	if _, perr := strconv.ParseUint(nameOrUID, 10, 32); perr == nil {
		u, err = lookupUserID(nameOrUID)
	} else {
		u, err = lookupUser(nameOrUID)
	}
	var unknownName user.UnknownUserError
	var unknownID user.UnknownUserIdError
	switch {
	case errors.As(err, &unknownName), errors.As(err, &unknownID):
		return port.User{}, fmt.Errorf("darwin: %q: %w", nameOrUID, port.ErrUnknownUser)
	case err != nil:
		return port.User{}, fmt.Errorf("darwin: look up %q: %w", nameOrUID, err)
	}
	uid, uerr := strconv.ParseUint(u.Uid, 10, 32)
	gid, gerr := strconv.ParseUint(u.Gid, 10, 32)
	if uerr != nil || gerr != nil || !filepath.IsAbs(u.HomeDir) {
		return port.User{}, fmt.Errorf("darwin: %q: %w", nameOrUID, ErrUserRecord)
	}
	return port.User{Name: u.Username, UID: uint32(uid), GID: uint32(gid), Home: u.HomeDir}, nil
}

// Interactive implements port.Env: file descriptors 0 and 1 are terminals,
// as the TIOCGETA ioctl tells.
func (*Env) Interactive() bool { return isTerminal(0) && isTerminal(1) }

// IsTerminal reports whether the file descriptor fd is a terminal.
func IsTerminal(fd int) bool { return isTerminal(fd) }

// FindTool implements port.Env with stat, which follows symbolic links: the
// first absolute candidate that is a regular file with an execute bit.
func (*Env) FindTool(candidates []string) (string, bool) {
	for _, c := range candidates {
		if !filepath.IsAbs(c) {
			continue
		}
		fi, err := os.Stat(c)
		if err == nil && fi.Mode().IsRegular() && fi.Mode().Perm()&0o111 != 0 {
			return c, true
		}
	}
	return "", false
}
