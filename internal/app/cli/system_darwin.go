package cli

import (
	"github.com/blue126/remotecc-client/internal/core/paths"
	"github.com/blue126/remotecc-client/internal/platform/darwin"
)

// SystemDeps returns Deps with the adapters of macOS. Version and Daemon are
// left to the caller. Making them touches nothing.
func SystemDeps() Deps {
	return Deps{
		Control: darwin.NewControlDialer(paths.ControlEndpoint()),
		Clock:   systemClock{},
		Fetcher: darwin.NewFetcher(),
		Procs:   darwin.NewProcRunner(),
	}
}
