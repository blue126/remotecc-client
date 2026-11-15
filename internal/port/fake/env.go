package fake

import "github.com/blue126/remotecc-client/internal/port"

var _ port.Env = (*Env)(nil)

// Env returns fixed environment answers.
type Env struct {
	WSL        bool
	IsElevated bool
	User       port.Identity
	UserErr    error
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
