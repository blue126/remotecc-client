// Command remotecc is the single remotecc binary. The first argument selects
// the role: daemon, install/uninstall, CLI subcommands, or (with no
// arguments) the TUI. Only CLI subcommands exist so far.
package main

import (
	"os"

	"github.com/blue126/remotecc-client/internal/app/cli"
	"github.com/blue126/remotecc-client/internal/buildinfo"
)

func main() {
	os.Exit(cli.Main(os.Args[1:], os.Stdout, os.Stderr, cli.Deps{Version: buildinfo.Version}))
}
