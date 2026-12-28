// Command remotecc is the single remotecc binary. The first argument selects
// the role: daemon, install/uninstall, CLI subcommands, or (with no
// arguments) the status screen of the TUI, from which the employee enters
// the workspace. The daemon role, the install and uninstall roles, the CLI
// subcommands (version, status, verify, check-update, apply-update) and the status screen with its
// connection controls, the desktop of the workspace (in the browser) and the
// entry into the workspace (mosh, or ssh without it, in the foreground) exist
// so far.
//
// Two more roles are internal: the child of UserFS (userfschild.Role), which
// root starts as the employee, and the trial run of an update
// (daemon.TrialRole), which the daemon of the version before starts. They are
// handled before the CLI, so they are not commands of it. Every other role
// first hands over to the installed program when this one is an older copy of
// it (cli.HandOver).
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
	os.Exit(dispatch(os.Args[1:], os.Stdin, os.Stdout, os.Stderr, newDeps))
}

// dispatch runs the role that args select, with what makeDeps makes for the
// CLI, and returns the exit code. An older copy of the installed program does
// not return from it (cli.HandOver).
func dispatch(args []string, stdin io.Reader, stdout, stderr io.Writer, makeDeps func(io.Reader) cli.Deps) int {
	if len(args) > 0 && args[0] == userfschild.Role {
		return userfschild.Main(args[1:], stdin, stdout, stderr)
	}
	if len(args) > 0 && args[0] == daemon.TrialRole {
		return daemon.TrialSystem(buildinfo.Version, stdout)
	}
	deps := makeDeps(stdin)
	cli.HandOver(args, deps) // returns only when this program is to go on
	return cli.Main(args, stdout, stderr, deps)
}

// screenDeps returns what the status screen takes from deps. Times on it are
// those of the employee's zone.
func screenDeps(deps cli.Deps) tui.Deps {
	return tui.Deps{
		Control: deps.Control, Clock: deps.Clock, Fetcher: deps.Fetcher, Procs: deps.Procs, Browser: deps.Browser,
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
