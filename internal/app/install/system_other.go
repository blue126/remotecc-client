//go:build !darwin

package install

import "github.com/blue126/remotecc-client/internal/core/codes"

// System is the install role. There are no adapters for this operating
// system yet: it answers UNSUPPORTED_ENVIRONMENT and changes nothing.
func System(string, Request) Result {
	return Result{Code: codes.UnsupportedEnvironment, Detail: "install is not available on this operating system yet"}
}
