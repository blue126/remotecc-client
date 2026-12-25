package cli

import (
	"os"

	"github.com/blue126/remotecc-client/internal/core/paths"
	"github.com/blue126/remotecc-client/internal/platform/darwin"
)

// SystemDeps returns Deps with the adapters of macOS. Version, Daemon,
// Install and Stdin are left to the caller. Making them touches nothing.
func SystemDeps() Deps {
	procs := darwin.NewProcRunner()
	return Deps{
		Control:   darwin.NewControlDialer(paths.ControlEndpoint()),
		Clock:     systemClock{},
		Fetcher:   darwin.NewFetcher(),
		Procs:     procs,
		Browser:   darwin.NewBrowser(procs),
		Env:       darwin.NewEnv(),
		LookupEnv: os.LookupEnv,

		StdoutIsTerminal: darwin.IsTerminal(1),
	}
}
