package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/blue126/remotecc-client/internal/core/codes"
	"github.com/blue126/remotecc-client/internal/core/paths"
	"github.com/blue126/remotecc-client/internal/core/state"
	"github.com/blue126/remotecc-client/internal/core/update"
	"github.com/blue126/remotecc-client/internal/port"
)

// The trial run of an update. The daemon gives up its tunnel and starts the
// new program with TrialRole, which connects once by the code that a daemon
// connects by, takes the tunnel down again and reports. Then the daemon
// connects again. When the new version failed, that shows whether the network
// is to blame.
//
// Two versions take part, so docs/contracts/releases.md holds what is between
// them: TrialRole, trialReport and the times.

// TrialRole is the first argument that selects the trial run, and the only
// one that the daemon gives.
const TrialRole = "__trial"

// trialFormat is the version of trialReport.
const trialFormat = 1

const (
	// trialBudget is how long the daemon lets the new version run.
	trialBudget = 120 * time.Second
	// trialPatience is how long the new version waits for a handshake. The
	// rest of trialBudget is for taking the tunnel down and the report: a
	// Configure under way and a Reset may take 15 s each.
	trialPatience = 90 * time.Second
	// recoveryBudget is how long this version has for a handshake after a
	// failed trial run, for the new one to be to blame.
	recoveryBudget = 120 * time.Second
	// upsetDelay runs from that handshake until the versions are compared. A
	// change of the network is reported up to 5 s late.
	upsetDelay = 6 * time.Second
	// parentInterval is how often the new version looks whether the daemon
	// that started it is still there.
	parentInterval = time.Second
)

// trialReport is what the new version writes to its standard output, as one
// line of JSON.
type trialReport struct {
	Trial   int    `json:"trial"`
	Version string `json:"version"`
	// Code is OK after a handshake, once the tunnel is down again.
	Code codes.Code `json:"code"`
}

// ---- the daemon ----

// trialRun is a trial run for the slot of the operations.
type trialRun struct {
	gen              *generation
	program, version string

	done chan struct{} // closed when the rest is final
	// err is nil when it passed. It matches update.ErrTrialFailed when the new
	// version failed, and update.ErrTrialOffline too when it only did not
	// connect; recovery then waits for a handshake of this one.
	err      error
	recovery *waiter
	upsets   int // of the controller, when it began
}

// end gives t its result.
func (t *trialRun) end(err error) {
	t.err = err
	close(t.done)
}

func trialError(code codes.Code, reason string, cause error) error {
	return &update.Error{Code: code, Where: "trial run", Reason: reason, Err: cause}
}

// errTrialEnded is the result when the employee disconnects, or the daemon
// ends.
var errTrialEnded = trialError(codes.TunnelDown, "the tunnel was disconnected", nil)

// tryUpdate is the trial of update.Updater.Apply, for a command that came in
// g. The slot of the operations is taken for the trial run alone, not while
// this version connects again. The end of g, by down or that of the daemon,
// ends it.
func (c *controller) tryUpdate(g *generation, program, version string) error {
	t := &trialRun{gen: g, program: program, version: version, done: make(chan struct{})}
	c.update(func() {
		if c.stopped || g != c.gen {
			t.end(errTrialEnded)
			return
		}
		c.trial = t
	})
	<-t.done
	if t.recovery == nil {
		return t.err
	}
	timer := c.deps.Clock.NewTimer(recoveryBudget)
	defer timer.Stop()
	if code := c.await(c.ctx, t.recovery, timer); code != codes.OK {
		return trialError(code, "this version cannot connect either", nil)
	}
	late := c.deps.Clock.NewTimer(upsetDelay)
	defer late.Stop()
	select {
	case <-late.C():
	case <-g.ctx.Done():
	}
	err := t.err
	c.update(func() {
		switch {
		case g != c.gen:
			err = errTrialEnded
		case t.upsets != c.upsets:
			err = trialError(codes.NoRecentHandshake, "the network or the route has changed", nil)
		}
	})
	return err
}

// runTrial runs t as the operation. Its tunnel has been retired.
func (c *controller) runTrial(t *trialRun) {
	err := c.runProgram(t)
	c.update(func() {
		c.busy = false
		if errors.Is(err, update.ErrTrialFailed) {
			if t.gen != c.gen || !c.connect {
				err = errTrialEnded // there is nothing to compare with
			} else {
				t.recovery = &waiter{deadline: c.deps.Clock.Now().Add(recoveryBudget), patient: true, done: make(chan struct{})}
				c.waiters = append(c.waiters, t.recovery)
			}
		}
		t.end(err)
	})
}

// runProgram runs the program of t, once nothing is left of the tunnel of
// this version, and judges what comes of it. It returns when the program has
// ended.
func (c *controller) runProgram(t *trialRun) error {
	ctx := t.gen.ctx
	if !c.cleanUp(ctx, false) {
		if ctx.Err() != nil {
			return errTrialEnded
		}
		return trialError(codes.InternalError, "the interface could not be reset", nil)
	}
	limited, cancel := c.within(ctx, trialBudget)
	defer cancel()
	c.log.change(msgTrialStarted, "")
	res, err := c.deps.Procs.Run(limited, port.Cmd{Path: t.program, Args: []string{TrialRole}})
	reason := ""
	switch {
	case ctx.Err() != nil:
		return errTrialEnded
	case err == nil:
		reason = judge(res, t.version)
	case limited.Err() != nil:
		reason = reasonTimeout
	case errors.Is(err, port.ErrOutputLimit), errors.Is(err, port.ErrOutputIncomplete):
		reason = reasonOutput
	default:
		c.log.unlimited(slog.LevelWarn, msgTrialFailed, reasonStart, causeOf(err))
		return trialError(codes.InternalError, "the program could not be started", err)
	}
	if reason == "" {
		c.log.change(msgTrialPassed, "")
		return nil
	}
	c.log.unlimited(slog.LevelWarn, msgTrialFailed, reason, cause{})
	switch reason { // the fault is that of the computer
	case codeReason(codes.RouteConflict):
		return trialError(codes.RouteConflict, "another interface has the addresses", nil)
	case codeReason(codes.InstallPathUnsafe):
		return trialError(codes.InstallPathUnsafe, "the install directory is unsafe", nil)
	// The fault is that of the program, whatever the network does.
	case reasonNoReport, reasonVersion, reasonExit, reasonOutput, codeReason(codes.InternalError):
		return update.ErrTrialFailed
	}
	return update.ErrTrialOffline // it reports so, or the time was up
}

// judge returns why the trial run of version that ended with res did not
// pass, or "". It takes nothing from the output but a registered code.
func judge(res port.Result, version string) string {
	var r trialReport
	if err := json.Unmarshal(res.Stdout, &r); err != nil || r.Trial != trialFormat {
		return reasonNoReport
	}
	_, known := codes.Lookup(r.Code)
	switch {
	case r.Version != version:
		return reasonVersion
	case !known:
		return reasonNoReport
	case r.Code != codes.OK:
		return codeReason(r.Code)
	case res.ExitCode != 0:
		return reasonExit
	}
	return ""
}

// codeReason is the reason for a result code: that in lower case.
func codeReason(c codes.Code) string { return strings.ToLower(string(c)) }

// ---- the new version ----

// Trial is the trial run of this version for the daemon of another one, which
// runs meanwhile without a tunnel: it connects as a daemon does, waits for a
// handshake, disconnects, and writes a trialReport to out. It returns the exit
// code, 0 for OK alone.
//
// It uses the ports for the tunnel alone, and FS for reading only. It takes no
// lock, listens to nobody and writes no log. When parent, which returns the
// process ID of the parent, returns 1, the daemon is gone: Trial then
// disconnects at once.
func Trial(ctx context.Context, deps Deps, parent func() int, out io.Writer) int {
	return trial(ctx, deps, realUp, parent, out)
}

func trial(ctx context.Context, deps Deps, up upFunc, parent func() int, out io.Writer) int {
	return report(out, deps.Version, tryConnecting(ctx, deps, up, parent))
}

// report writes the trialReport, and returns the exit code.
func report(out io.Writer, version string, code codes.Code) int {
	line, err := json.Marshal(trialReport{Trial: trialFormat, Version: version, Code: code})
	if err == nil {
		_, err = out.Write(append(line, '\n'))
	}
	if err != nil {
		return codes.ExitInternal
	}
	return code.ExitCode()
}

func tryConnecting(ctx context.Context, deps Deps, up upFunc, parent func() int) codes.Code {
	w := &waiter{deadline: deps.Clock.Now().Add(trialPatience), patient: true, done: make(chan struct{})}
	timer := deps.Clock.NewTimer(trialPatience)
	defer timer.Stop()
	var watching sync.WaitGroup
	defer watching.Wait()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	watching.Go(func() { watchParent(ctx, deps.Clock, parent, cancel) })

	// The checks of a daemon that starts, in its order.
	deps.FS = readOnlyFS{deps.FS}
	files, err := paths.StateFiles(deps.Roots)
	if err != nil {
		return codes.InternalError
	}
	store, err := state.New(deps.FS, deps.Roots)
	if err != nil {
		return codes.InternalError
	}
	if err := paths.CheckInstall(deps.FS, deps.Roots); err != nil {
		return codes.InstallPathUnsafe
	}
	if _, err := store.State(); err != nil {
		return codes.InternalError
	}

	c := newController(ctx, deps, newLogger(nil, deps.Clock), up, store, files.WGKey.Path, false)
	c.follow(ctx)
	c.update(func() {
		c.waiters = append(c.waiters, w)
		c.request()
	})
	code := c.await(ctx, w, timer)
	c.stop()
	cancel() // the events end before the controller waits for its tasks
	if !c.close() {
		return codes.InternalError
	}
	return code
}

// watchParent calls gone once the parent is process 1, which takes over the
// children of a process that ends. The daemon never is that process.
func watchParent(ctx context.Context, clock port.Clock, parent func() int, gone func()) {
	for {
		if parent() == 1 {
			gone()
			return
		}
		timer := clock.NewTimer(parentInterval)
		select {
		case <-timer.C():
		case <-ctx.Done():
			timer.Stop()
			return
		}
	}
}

// privReader is the part of port.PrivFS that changes nothing.
type privReader interface {
	ReadFile(path string) ([]byte, error)
	ReadRegular(path string, limit int64) ([]byte, error)
	ReadDir(path string) ([]fs.DirEntry, error)
	Lstat(path string) (fs.FileInfo, error)
	Owner(path string) (uid, gid uint32, err error)
	Readlink(path string) (string, error)
}

// readOnlyFS is a port.PrivFS that refuses every write (AD-8).
type readOnlyFS struct{ privReader }

var _ port.PrivFS = readOnlyFS{}

func (readOnlyFS) WriteFileAtomic(string, []byte, fs.FileMode) error { return fs.ErrPermission }
func (readOnlyFS) MkdirAll(string, fs.FileMode) error                { return fs.ErrPermission }
func (readOnlyFS) Remove(string) error                               { return fs.ErrPermission }
func (readOnlyFS) SymlinkAtomic(string, string) error                { return fs.ErrPermission }
func (readOnlyFS) CreateExclusive(string, []byte, fs.FileMode) error { return fs.ErrPermission }
