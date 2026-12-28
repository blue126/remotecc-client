//go:build !darwin

package daemon

import (
	"context"
	"io"

	"github.com/blue126/remotecc-client/internal/core/codes"
)

// System is the daemon role. There are no adapters for this operating
// system yet: it returns an error whose code is UNSUPPORTED_ENVIRONMENT.
func System(context.Context, string) error { return unsupported() }

// TrialSystem is the role TrialRole. It reports UNSUPPORTED_ENVIRONMENT.
func TrialSystem(version string, out io.Writer) int {
	return report(out, version, codes.UnsupportedEnvironment)
}
