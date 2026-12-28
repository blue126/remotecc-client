package cli

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/blue126/remotecc-client/internal/core/codes"
	"github.com/blue126/remotecc-client/internal/core/control"
)

// updateTimeout bounds a command of an update as a whole: SendCommand bounds
// the handshake and the answer, and this the rest.
const updateTimeout = control.UpdateTimeout + 2*control.ClientTimeout

// runCheckUpdate has the daemon check for an update, and then asks for the
// version that waits to be installed, whatever came of the check.
func runCheckUpdate(deps Deps, args []string) Result {
	if res, ok := updateReady(deps, "check-update", args); !ok {
		return res
	}
	return checkUpdate(deps, updateTimeout)
}

func checkUpdate(deps Deps, timeout time.Duration) Result {
	res, answered := sendUpdate(deps, control.CmdCheckUpdate, timeout)
	res.Fields = map[string]any{"version": deps.Version, "pending_update": nil}
	if !answered {
		return res
	}
	s, err := updateStatus(deps)
	switch {
	case err != nil:
		res.Notes = []string{noteNoPending}
	case s.PendingUpdate == nil:
		res.Lines = []string{lineNoPending}
	default:
		res.Fields["pending_update"] = *s.PendingUpdate
		res.Lines = []string{fmt.Sprintf(linePending, *s.PendingUpdate)}
		if res.Code == codes.OK {
			res.NextStep = nextApply
		}
	}
	return res
}

// runApplyUpdate has the daemon install the update that waits. Without one it
// sends nothing, so that nothing is installed that the result does not name.
func runApplyUpdate(deps Deps, args []string) Result {
	if res, ok := updateReady(deps, "apply-update", args); !ok {
		return res
	}
	return applyUpdate(deps, updateTimeout)
}

func applyUpdate(deps Deps, timeout time.Duration) Result {
	fields := map[string]any{"version": deps.Version, "update": nil}
	s, err := updateStatus(deps)
	switch {
	case err != nil:
		return Result{Code: control.CodeOf(err), Fields: fields, Detail: "the daemon did not answer"}
	case s.PendingUpdate == nil:
		return Result{Code: codes.UpdateBusy, Fields: fields, Lines: []string{lineNoPending}}
	}
	fields["update"] = *s.PendingUpdate
	res, _ := sendUpdate(deps, control.CmdApplyUpdate, timeout)
	res.Fields = fields
	if res.Code == codes.OK {
		res.Notes, res.NextStep = []string{fmt.Sprintf(noteRestarting, *s.PendingUpdate)}, nextRestarting
	}
	return res
}

// updateReady checks what both commands need. When it returns false, the
// result is that of the command.
func updateReady(deps Deps, name string, args []string) (Result, bool) {
	switch {
	case len(args) > 0:
		return Result{Code: codes.InvalidArgument, Detail: name + " takes no arguments"}, false
	case deps.Control == nil:
		return Result{Code: codes.UnsupportedEnvironment, Detail: name + " is not available on this operating system yet"}, false
	}
	return Result{}, true
}

// updateStatus asks the daemon for its status.
func updateStatus(deps Deps) (control.StatusData, error) {
	ctx, cancel := context.WithTimeout(context.Background(), connectTimeout)
	defer cancel()
	return control.QueryStatus(ctx, deps.Control)
}

// sendUpdate sends cmd and returns the answer as a result, and whether there
// was one. A command that was written but not answered is UPDATE_BUSY, not
// DAEMON_NOT_RUNNING: the daemon may be at it.
func sendUpdate(deps Deps, cmd string, timeout time.Duration) (Result, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	code, err := control.SendCommand(ctx, deps.Control, cmd, nil)
	var late *control.NoAnswerError
	switch {
	case errors.As(err, &late) && late.Sent:
		return Result{Code: codes.UpdateBusy, Notes: []string{noteNoAnswer}}, false
	case err != nil:
		return Result{Code: control.CodeOf(err), Detail: "the daemon did not answer"}, false
	}
	return Result{Code: code}, true
}
