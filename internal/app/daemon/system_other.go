//go:build !darwin

package daemon

import "context"

// System is the daemon role. There are no adapters for this operating
// system yet: it returns an error whose code is UNSUPPORTED_ENVIRONMENT.
func System(context.Context, string) error { return unsupported() }
