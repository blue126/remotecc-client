// Command remotecc is the single remotecc binary. The first argument selects
// the role: daemon, install/uninstall, CLI subcommands, or (with no
// arguments) the TUI. The daemon role and CLI subcommands exist so far.
package main

import (
	"context"
	"os"

	"github.com/blue126/remotecc-client/internal/app/cli"
	"github.com/blue126/remotecc-client/internal/app/daemon"
	"github.com/blue126/remotecc-client/internal/buildinfo"
)

func main() {
	os.Exit(cli.Main(os.Args[1:], os.Stdout, os.Stderr, newDeps()))
}

// newDeps returns what the roles take from the system.
func newDeps() cli.Deps {
	return cli.Deps{
		Version: buildinfo.Version,
		Daemon:  func(ctx context.Context) error { return daemon.System(ctx, buildinfo.Version) },
	}
}
