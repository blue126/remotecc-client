// Command remotecc is the single remotecc binary. The first argument selects
// the role: daemon, install/uninstall, CLI subcommands, or (with no
// arguments) the TUI. Only the version subcommand exists so far.
package main

import (
	"fmt"
	"io"
	"os"

	"github.com/blue126/remotecc-client/internal/app/cli"
	"github.com/blue126/remotecc-client/internal/buildinfo"
)

const usage = `usage: remotecc <command>

commands:
  version    print the build version as JSON
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run dispatches args to a role and returns the process exit code.
func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		return cli.InvalidArgument(stdout, stderr, "missing command", usage)
	}
	switch args[0] {
	case "version":
		if len(args) > 1 {
			return cli.InvalidArgument(stdout, stderr, "version takes no arguments", usage)
		}
		return cli.Version(stdout, buildinfo.Version)
	default:
		return cli.InvalidArgument(stdout, stderr, fmt.Sprintf("unknown command %q", args[0]), usage)
	}
}
