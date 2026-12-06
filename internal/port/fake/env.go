package fake

import (
	"fmt"
	"strconv"

	"github.com/blue126/remotecc-client/internal/port"
)

var _ port.Env = (*Env)(nil)

// Env returns fixed environment answers.
type Env struct {
	WSL        bool
	IsElevated bool
	User       port.Identity
	UserErr    error
	// Users are the accounts LookupUser knows; it finds them by name and by
	// user ID.
	Users []port.User
	// LookupErr, when set, is returned by LookupUser.
	LookupErr error
}

// InWSL implements port.Env.
func (e *Env) InWSL() bool { return e.WSL }

// Elevated implements port.Env.
func (e *Env) Elevated() bool { return e.IsElevated }

// RegisteredUserSource implements port.Env.
func (e *Env) RegisteredUserSource() (port.Identity, error) {
	if e.UserErr != nil {
		return port.Identity{}, e.UserErr
	}
	return e.User, nil
}

// LookupUser implements port.Env.
func (e *Env) LookupUser(nameOrUID string) (port.User, error) {
	if e.LookupErr != nil {
		return port.User{}, e.LookupErr
	}
	for _, u := range e.Users {
		if u.Name == nameOrUID || strconv.FormatUint(uint64(u.UID), 10) == nameOrUID {
			return u, nil
		}
	}
	return port.User{}, fmt.Errorf("fake: %q: %w", nameOrUID, port.ErrUnknownUser)
}
