package port

import "errors"

// ErrUnknownUser is returned by Env.LookupUser for an account that does not
// exist.
var ErrUnknownUser = errors.New("unknown user account")

// User is an operating-system account as install needs it.
type User struct {
	// Name is the login name.
	Name string
	// UID and GID are the numeric user ID and primary group ID.
	UID, GID uint32
	// Home is the absolute path of the home directory.
	Home string
}

// Env answers questions about the execution environment.
type Env interface {
	// InWSL reports whether the process runs inside Windows Subsystem for
	// Linux.
	InWSL() bool
	// Elevated reports whether the process has root/administrator rights.
	Elevated() bool
	// RegisteredUserSource returns the account that invoked the elevated
	// process (for example via sudo or UAC), which becomes the registered
	// employee.
	RegisteredUserSource() (Identity, error)
	// LookupUser returns the account whose login name, or numeric user ID in
	// decimal, is nameOrUID. An account that does not exist is an error that
	// matches ErrUnknownUser.
	LookupUser(nameOrUID string) (User, error)
}
