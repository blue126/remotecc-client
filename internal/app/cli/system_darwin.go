package cli

import (
	"os"
	"path/filepath"

	"github.com/blue126/remotecc-client/internal/core/paths"
	"github.com/blue126/remotecc-client/internal/platform/darwin"
)

// SystemDeps returns Deps with the adapters of macOS. Version, Daemon,
// Install and Stdin are left to the caller. Making them touches nothing.
func SystemDeps() Deps {
	procs := darwin.NewProcRunner()
	roots, _ := paths.DefaultRoots() // constants on macOS
	return Deps{
		Control:   darwin.NewControlDialer(paths.ControlEndpoint()),
		Clock:     systemClock{},
		Fetcher:   darwin.NewFetcher(),
		Procs:     procs,
		Browser:   darwin.NewBrowser(procs),
		Env:       darwin.NewEnv(),
		LookupEnv: os.LookupEnv,

		StdoutIsTerminal: darwin.IsTerminal(1),

		Exec:       darwin.Exec,
		PrivFS:     darwin.NewPrivFS(),
		Roots:      roots,
		Executable: executable,
	}
}

// executable returns the path of the running program without symbolic links.
func executable() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(exe)
}
