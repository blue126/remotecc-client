package cli

import (
	"context"
	"slices"
	"time"

	"github.com/blue126/remotecc-client/internal/core/codes"
	"github.com/blue126/remotecc-client/internal/core/control"
	"github.com/blue126/remotecc-client/internal/core/verify"
	"github.com/blue126/remotecc-client/internal/port"
)

// connectTimeout bounds status and verify as a whole. verify needs at most
// the answer of the daemon (10 s), the certificate (5 s) and ssh (30 s).
const connectTimeout = 60 * time.Second

// optLogs makes status show the recent log of the daemon too.
const optLogs = "--logs"

// runStatus asks the daemon for its status, over the control channel alone:
// it never reaches the network. The result is OK whatever the state of the
// tunnel, unless the daemon names a problem that keeps it from connecting:
// then it is that code. An update that was undone shows, and is no such
// problem. With --logs it also asks for the recent log; when not
// all of it arrives, the result has what did, and the code for that unless the
// daemon names a problem.
func runStatus(deps Deps, args []string) Result {
	withLogs := len(args) == 1 && args[0] == optLogs
	if len(args) > 0 && !withLogs {
		return Result{Code: codes.InvalidArgument, Detail: "status takes no arguments but " + optLogs}
	}
	if deps.Control == nil {
		return Result{Code: codes.UnsupportedEnvironment, Detail: "status is not available on this operating system yet"}
	}
	ctx, cancel := context.WithTimeout(context.Background(), connectTimeout)
	defer cancel()
	var s control.StatusData
	var logs control.LogsResult
	var err error
	if withLogs {
		s, logs, err = control.QueryStatusAndLogs(ctx, deps.Control)
	} else {
		s, err = control.QueryStatus(ctx, deps.Control)
	}
	if err != nil {
		return Result{Code: control.CodeOf(err), Fields: map[string]any{"version": deps.Version}, Detail: "the daemon did not answer"}
	}
	fields := statusFields(deps.Version, s)
	fields["tunnel"] = s.Tunnel
	fields["route"] = s.Route
	// These two, problem and update_problem are null with a daemon that does
	// not report them.
	fields["route_active"] = s.RouteActive
	fields["accel_join"] = nil
	if s.AccelJoin != "" {
		fields["accel_join"] = s.AccelJoin
	}
	fields["last_handshake"] = s.LastHandshake
	fields["auto_check"] = s.AutoCheck
	fields["problem"] = s.Problem
	fields["update_problem"] = s.UpdateProblem
	res := Result{Code: codes.OK, Fields: fields, Plain: true, Lines: statusLines(deps.Version, s)}
	if p := verify.Problem(s); p != "" {
		res.Code, res.Plain = p, false
	}
	if withLogs {
		addLogs(&res, logs)
	}
	return res
}

// addLogs adds the log to the result of status: in a terminal line by line
// before the status, which stays in view that way. When the log is not
// complete, a note says so; the code and the next step are about the log only
// when status has no problem of its own to report.
func addLogs(res *Result, logs control.LogsResult) {
	lines := logLines(logs.Lines)
	res.Fields["logs"] = lines
	res.Lines = append(slices.Clone(lines), res.Lines...)
	if logs.Code == codes.OK {
		return
	}
	note, next := noteNoLogs, nextNoLogs
	if len(lines) > 0 {
		note, next = noteLogsCut, nextLogsCut
	}
	res.Notes = []string{note}
	if res.Code == codes.OK {
		res.Code, res.Plain, res.NextStep = logs.Code, false, next
	}
}

// statusFields are the fields of the daemon that both commands show. None is
// secret, and the employee state directory and the pin are left out.
func statusFields(version string, s control.StatusData) map[string]any {
	return map[string]any{
		"version":        version,
		"daemon_version": s.Version,
		"device_id":      s.DeviceID,
		"vm_hostname":    s.VMHostname,
		"desktop_url":    s.DesktopURL,
	}
}

// runVerify checks, in order, the daemon, the tunnel, the handshake, the
// certificate of the desktop entry, the host key and the hostname of the
// workspace, and stops at the first check that fails. It changes nothing.
func runVerify(deps Deps, args []string) Result {
	if len(args) > 0 {
		return Result{Code: codes.InvalidArgument, Detail: "verify takes no arguments"}
	}
	if deps.Control == nil || deps.Clock == nil || deps.Fetcher == nil || deps.Procs == nil || deps.Env == nil {
		return Result{Code: codes.UnsupportedEnvironment, Detail: "verify is not available on this operating system yet"}
	}
	if deps.Env.Elevated() {
		return Result{Code: codes.NotAuthorized, Detail: rootRefusal("verify"), Lines: []string{lineNotRoot}, DetailInLines: true}
	}
	ctx, cancel := context.WithTimeout(context.Background(), connectTimeout)
	defer cancel()
	r := verify.Run(ctx, verify.Deps{Control: deps.Control, Clock: deps.Clock, Fetcher: deps.Fetcher, Procs: deps.Procs})
	fields := map[string]any{"version": deps.Version}
	if r.Status != nil {
		fields = statusFields(deps.Version, *r.Status)
	}
	fields["checks"] = r.Results
	return Result{Code: r.Code, Fields: fields, Detail: r.Detail, Lines: verifyLines(r.Results, fields)}
}

// systemClock is the port.Clock of package time.
type systemClock struct{}

var _ port.Clock = systemClock{}

func (systemClock) Now() time.Time { return time.Now() }

func (systemClock) NewTimer(d time.Duration) port.Timer { return systemTimer{time.NewTimer(d)} }

type systemTimer struct{ t *time.Timer }

func (t systemTimer) C() <-chan time.Time { return t.t.C }
func (t systemTimer) Stop() bool          { return t.t.Stop() }

// rootRefusal is why what runs ssh or mosh refuses root: both read the
// ssh_config in the employee state directory, a file the employee owns and
// ssh does not check when it is given with -F, so as root it would run what
// the employee wrote into it.
func rootRefusal(what string) string {
	return what + " runs ssh with the employee's ssh_config and must not run as root: run it as the registered employee, without sudo"
}
