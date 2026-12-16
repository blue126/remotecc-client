package cli

import (
	"github.com/blue126/remotecc-client/internal/app/install"
	"github.com/blue126/remotecc-client/internal/core/codes"
)

// uninstallUsage is the synopsis of uninstall.
const uninstallUsage = "usage: sudo remotecc uninstall"

// uninstallNextStep is the next step of a failed uninstall: the registry's
// next step of the codes it shares with install says to run install again.
// NEEDS_ADMIN and UNSUPPORTED_ENVIRONMENT keep the registry's: uninstall did
// not run.
const uninstallNextStep = "Deal with what is described above, then run sudo remotecc uninstall again."

// runUninstall runs the uninstall role, which takes no arguments.
func runUninstall(deps Deps, args []string) Result {
	if len(args) > 0 {
		return Result{Code: codes.InvalidArgument, Detail: "uninstall takes no arguments\n" + uninstallUsage}
	}
	if deps.Uninstall == nil {
		return Result{Code: codes.UnsupportedEnvironment, Detail: "uninstall is not available on this operating system yet"}
	}
	res := deps.Uninstall()
	out := Result{Code: res.Code, Fields: res.Fields, Detail: res.Detail, Notes: res.Notes,
		LogPath: res.LogPath, Lines: uninstallLines(res.Fields, res.Legacy),
		// The sudo command in the lines is all the detail says.
		DetailInLines: res.Code == codes.NeedsAdmin}
	e, ok := codes.Lookup(res.Code)
	switch {
	case ok && e.Exit != codes.ExitSuccess && res.Code != codes.NeedsAdmin && res.Code != codes.UnsupportedEnvironment:
		out.NextStep = uninstallNextStep
		if res.NextStep != "" {
			out.NextStep = res.NextStep
		}
		// How to connect again stays in sight beside uninstall's own next
		// step.
		if res.Legacy != nil {
			out.Lines = append(out.Lines, res.Legacy.NextStep)
		}
	case res.Code == codes.OK && res.Legacy != nil:
		out.NextStep = res.Legacy.NextStep
	}
	return out
}

// uninstallLines are the terminal lines of an uninstall result: the command
// to copy, where the files of the employee were archived, and what became of
// the legacy tunnel, if legacy is set.
func uninstallLines(fields map[string]any, legacy *install.LegacyAdvice) []string {
	var out []string
	if s, ok := text(fields["command"]); ok {
		out = append(out, "Run: "+s)
	}
	out = append(out, fieldLines(fields, [2]string{"archive", "Employee files archived to"})...)
	if legacy != nil {
		out = append(out, legacy.Situation)
	}
	return out
}
