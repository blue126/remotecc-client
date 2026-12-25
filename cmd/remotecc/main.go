// Command remotecc is the single remotecc binary. The first argument selects
// the role: daemon, install/uninstall, CLI subcommands, or (with no
// arguments) the status screen of the TUI, from which the employee enters
// the workspace. The daemon role, the install and uninstall roles, the CLI
// subcommands (version, status, verify) and the status screen with its
// connection controls, the desktop of the workspace (in the browser) and the
// entry into the workspace (mosh in the foreground) exist so far.
//
// One more role is internal: the child of UserFS (userfschild.Role), which
// root starts as the employee. It is handled before the CLI, so it is not a
// command of it.
package main

import (
	"context"
	"io"
	"os"
	"time"

	"github.com/blue126/remotecc-client/internal/app/cli"
	"github.com/blue126/remotecc-client/internal/app/daemon"
	"github.com/blue126/remotecc-client/internal/app/install"
	"github.com/blue126/remotecc-client/internal/app/tui"
	"github.com/blue126/remotecc-client/internal/app/userfschild"
	"github.com/blue126/remotecc-client/internal/buildinfo"
)

func main() {
	os.Exit(dispatch(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

// dispatch runs the role that args select and returns the exit code.
func dispatch(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) > 0 && args[0] == userfschild.Role {
		return userfschild.Main(args[1:], stdin, stdout, stderr)
	}
	return cli.Main(args, stdout, stderr, newDeps(stdin))
}

// screenDeps returns what the status screen takes from deps. Times on it are
// those of the employee's zone.
func screenDeps(deps cli.Deps) tui.Deps {
	return tui.Deps{
		Control: deps.Control, Clock: deps.Clock, Fetcher: deps.Fetcher, Browser: deps.Browser,
		Location: time.Local, Version: deps.Version,
	}
}

// newDeps returns what the roles take from the system, with stdin as the
// input of the status screen.
func newDeps(stdin io.Reader) cli.Deps {
	deps := cli.SystemDeps()
	deps.Stdin = stdin
	deps.Version = buildinfo.Version
	deps.Screen = screenDeps(deps).Run
	deps.Daemon = func(ctx context.Context) error { return daemon.System(ctx, buildinfo.Version) }
	deps.Install = func(req install.Request) install.Result { return install.System(buildinfo.Version, req) }
	deps.Uninstall = func() install.Result { return install.UninstallSystem(buildinfo.Version) }
	return deps
}
