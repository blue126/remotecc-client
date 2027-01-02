package daemon

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/blue126/remotecc-client/internal/core/codes"
	"github.com/blue126/remotecc-client/internal/core/paths"
	"github.com/blue126/remotecc-client/internal/core/state"
	"github.com/blue126/remotecc-client/internal/port"
	"github.com/blue126/remotecc-client/internal/port/fake"
)

// The writes after a failed trial run: the record, and the three files.
const rejectingWrites = 4

// trialEnv is a daemon on which 1.3.0 waits to be installed. Its trial run
// waits at the gate, which is closed.
type trialEnv struct {
	*updateEnv
	g gate
	// result is that of the trial run, once the gate is open.
	result func() (port.Result, error)
	// online: tunnels of this version have a handshake at once.
	online bool
	// events are the end of the trial run, and what a test adds.
	events []string
	ran    int
}

func reported(line string, exit int) func() (port.Result, error) {
	return func() (port.Result, error) {
		return port.Result{ExitCode: exit, Stdout: []byte(line)}, nil
	}
}

func failing(err error) func() (port.Result, error) {
	return func() (port.Result, error) { return port.Result{}, err }
}

const goodReport = `{"trial":1,"version":"1.3.0","code":"OK"}` + "\n"

// crashed is what is left of a program that panics.
var crashed = func() (port.Result, error) {
	return port.Result{ExitCode: 2, Stderr: []byte("panic: MARKER")}, nil
}

func staged(t *testing.T, edit ...func(*trialEnv)) *trialEnv {
	t.Helper()
	e := &trialEnv{updateEnv: updating(t), online: true, result: reported(goodReport, 0)}
	e.g.close()
	e.newLink = func(l *testLink) {
		if e.online {
			l.handshake = e.clock.Now()
		}
	}
	e.procs.Handler = func(ctx context.Context, _ port.Cmd) (port.Result, error) {
		e.ran++
		e.mu.Lock()
		open := e.open
		e.mu.Unlock()
		if open != 0 || len(e.nc.Interfaces) != 0 {
			t.Errorf("%d interfaces open, configured %v", open, e.nc.Interfaces)
		}
		if !e.lock.Held() {
			t.Error("the lock is not held")
		}
		defer func() { e.events = append(e.events, "trial ended") }()
		if err := e.g.pass(ctx); err != nil {
			return port.Result{}, err
		}
		return e.result()
	}
	for _, f := range edit {
		f(e)
	}
	e.publish("1.3.0")
	e.begin()
	e.do("check-update", "OK")
	e.wantWrites(stagingWrites)
	e.wantPending("1.3.0")
	e.log.reset()
	return e
}

// current puts version into versions/ and points current at it, as install
// does.
func (e *updateEnv) current(version string) {
	e.t.Helper()
	if runtime.GOOS == "windows" {
		e.t.Skip("no current on Windows")
	}
	e.program(version)
	link, target, err := paths.CurrentLink(e.roots, version)
	if err != nil {
		e.t.Fatal(err)
	}
	if err := e.fs.SymlinkAtomic(target, link); err != nil {
		e.t.Fatal(err)
	}
	e.own++
}

// program puts version into versions/.
func (e *updateEnv) program(version string) {
	e.t.Helper()
	dir, err := paths.VersionDir(e.roots, version)
	if err != nil {
		e.t.Fatal(err)
	}
	bin, err := paths.VersionBinary(e.roots, version)
	if err != nil {
		e.t.Fatal(err)
	}
	if err := e.fs.MkdirAll(dir, 0o755); err != nil {
		e.t.Fatal(err)
	}
	e.own++
	e.put(paths.File{Path: bin, Mode: 0o755}, "program "+version)
	e.env.updates = append(e.env.updates, bin) // tree reads it
}

// The writes of a switch: the directory and its three files, the record,
// current, and the three files of staged/.
const switchingWrites = 9

// wantRestart checks that the daemon has ended to be restarted.
func (e *env) wantRestart() {
	e.t.Helper()
	if err := e.returned(); err != ErrRestart {
		e.t.Errorf("Run: %v", err)
	}
	if len(e.nc.Interfaces) != 0 {
		e.t.Errorf("left: %v", e.nc.Interfaces)
	}
}

// apply sends apply-update, whose trial run has to begin.
func (e *trialEnv) apply() *call {
	e.t.Helper()
	before := e.ran
	c := e.send("apply-update")
	c.want("")
	if e.ran != before+1 {
		e.t.Fatalf("%d trial runs", e.ran-before)
	}
	return c
}

func (e *updateEnv) rejected() []string {
	e.t.Helper()
	store, err := state.New(e.fs, e.roots)
	if err != nil {
		e.t.Fatal(err)
	}
	a, err := store.AntiRollback()
	if err != nil {
		e.t.Fatal(err)
	}
	return a.RejectedReleases
}

// wantKept checks that the update still waits, and nothing was written.
func (e *trialEnv) wantKept() {
	e.t.Helper()
	e.wantWrites(0)
	e.wantPending("1.3.0")
	if got := e.rejected(); len(got) != 0 {
		e.t.Errorf("rejected %q", got)
	}
}

// wantBlamed checks that the version was rejected and removed.
func (e *trialEnv) wantBlamed() {
	e.t.Helper()
	e.wantWrites(rejectingWrites)
	e.wantPending("")
	if got := e.rejected(); !slices.Equal(got, []string{"1.3.0"}) {
		e.t.Errorf("rejected %q", got)
	}
	if entries, err := e.fs.ReadDir(e.staged.Dir); err != nil || len(entries) != 0 {
		e.t.Errorf("staged/ holds %v, %v", entries, err)
	}
}

// wantSuspected checks that the version still waits, and that its failure was
// recorded.
func (e *trialEnv) wantSuspected() {
	e.t.Helper()
	e.wantWrites(1)
	e.wantPending("1.3.0")
	if a, err := e.store().AntiRollback(); err != nil || len(a.RejectedReleases) != 0 || !slices.Equal(a.FailedReleases, []string{"1.3.0"}) {
		e.t.Errorf("%+v, %v", a, err)
	}
}

// wantLogged checks that the log has the line.
func (e *trialEnv) wantLogged(line string) {
	e.t.Helper()
	if lines := e.log.lines(); !slices.Contains(lines, line) {
		e.t.Errorf("no %q in the log: %q", line, lines)
	}
}

// R5.1, R5.4, R5.6 to R5.8, R5.10 and R2.5.
func TestTrialPasses(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := staged(t, func(e *trialEnv) { e.current("1.2.3") })
		c := e.apply()
		cmd := e.procs.Calls[0]
		if cmd.Path != e.staged.Program.Path || !slices.Equal(cmd.Args, []string{"__trial"}) || cmd.InheritEnv || len(cmd.Env) != 0 || cmd.Detached || cmd.Interactive || cmd.Cred != nil {
			t.Errorf("ran %+v", cmd)
		}
		e.wantTunnel("connecting")
		e.do("check-update", "UPDATE_BUSY")
		e.do("apply-update", "UPDATE_BUSY")
		e.pass(trialBudget - time.Second)
		c.want("")
		if len(e.tuns) != 1 {
			t.Errorf("%d interfaces during the trial run", len(e.tuns))
		}
		e.g.open()
		c.want("OK")
		e.wantTunnel("up")
		for _, line := range []string{"tunnel_down update_trial", "update_trial_started", "update_trial_passed", "tunnel_up", "update_switched"} {
			e.wantLogged(line)
		}
		e.wantWrites(switchingWrites)
		e.wantPending("")
		if got, want := e.tree(), (map[string]string{"current": "versions/1.3.0", "1.2.3": "program 1.2.3", "1.3.0": "program 1.3.0"}); !maps.Equal(got, want) {
			t.Errorf("versions/ and current: %q", got)
		}
		e.wantRecord(&state.Switch{Phase: state.SwitchTrying, From: "1.2.3", To: "1.3.0"})
		// It restarts a moment later, and does nothing about updates before.
		e.do("check-update", "UPDATE_BUSY")
		e.do("apply-update", "UPDATE_BUSY")
		e.pass(restartDelay - pollInterval/2)
		e.wantTunnel("up")
		e.pass(pollInterval / 2)
		e.wantLogged("daemon_stopped restart")
		e.wantRestart()
	})
}

// R2.4 and R2.5.
func TestApplyUpdateBusy(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := updating(t)
		g := e.hold(e.publish("1.3.0"))
		e.begin()
		e.do("apply-update", "UPDATE_BUSY")
		c := e.send("check-update")
		e.do("apply-update", "UPDATE_BUSY")
		g.open()
		c.want("OK")
		e.wantWrites(stagingWrites)
		if len(e.procs.Calls) != 0 || len(e.tuns) != 1 {
			t.Errorf("%d trial runs, %d interfaces", len(e.procs.Calls), len(e.tuns))
		}
		e.finish()
	})
	// Without a ProcRunner there is no such command.
	bubble(t, func(t *testing.T) {
		e := updating(t)
		e.deps.Procs = nil
		e.begin()
		e.do("apply-update", "COMMAND_REJECTED")
		e.finish()
	})
}

// R2.6 and R2.7: the tunnel stays up.
func TestApplyUpdateVerifiesAgain(t *testing.T) {
	each(t, map[string]struct {
		edit func(e *trialEnv)
		code string
		log  string
	}{
		"program changed": {func(e *trialEnv) { e.put(e.staged.Program, "program 1.3.1") }, "UPDATE_HASH_MISMATCH", "update_hash_mismatch"},
		"rejected": {func(e *trialEnv) {
			store, _ := state.New(e.fs, e.roots)
			if err := store.RejectRelease("1.3.0"); err != nil {
				e.t.Fatal(err)
			}
			e.own++
		}, "UPDATE_DOWNGRADE_REJECTED", "not_needed"},
		"higher version seen": {func(e *trialEnv) {
			store, _ := state.New(e.fs, e.roots)
			if err := store.RaiseHighestRelease("1.4.0", func(string, string) (bool, error) { return true, nil }); err != nil {
				e.t.Fatal(err)
			}
			e.own++
		}, "UPDATE_DOWNGRADE_REJECTED", "update_downgrade_rejected"},
		"expired": {func(e *trialEnv) { e.clock.Sleep(181 * 24 * time.Hour) }, "UPDATE_MANIFEST_EXPIRED", "update_manifest_expired"},
	}, func(t *testing.T, tc struct {
		edit func(e *trialEnv)
		code string
		log  string
	}) {
		e := staged(t)
		tc.edit(e)
		e.do("apply-update", tc.code)
		e.wantWrites(3)
		e.wantPending("")
		e.wantLogged("update_apply_failed " + tc.log)
		if e.ran != 0 || len(e.tuns) != 1 {
			t.Errorf("%d trial runs, %d interfaces", e.ran, len(e.tuns))
		}
		e.wantTunnel("up")
		e.finish()
	})
}

// R5.2: the employee need not be connected, and what they chose stays.
func TestTrialWithoutConnection(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := staged(t, func(e *trialEnv) { e.current("1.2.3") })
		e.do("down", "OK")
		c := e.apply()
		e.wantTunnel("down")
		e.g.open()
		c.want("OK")
		e.wantTunnel("down")
		if len(e.tuns) != 1 {
			t.Errorf("%d interfaces", len(e.tuns))
		}
		e.wantWrites(switchingWrites)
		e.pass(restartDelay)
		e.wantRestart()
	})
	bubble(t, func(t *testing.T) {
		// The switch fails, so that this version goes on.
		e := staged(t, func(e *trialEnv) { e.openErr = errInjected })
		e.wantTunnel("connecting")
		c := e.apply()
		lookups := len(e.res.Lookups())
		e.pass(time.Minute)
		if n := len(e.res.Lookups()); n != lookups {
			t.Errorf("%d attempts during the trial run", n-lookups)
		}
		e.g.open()
		c.want("INTERNAL_ERROR")
		e.wantKept()
		e.openErr = nil
		e.pass(retryDelay)
		e.wantTunnel("up")
		e.finish()
	})
}

// tree returns what is in versions/, and the target of current.
func (e *updateEnv) tree() map[string]string {
	e.t.Helper()
	link, _, err := paths.CurrentLink(e.roots, "1.2.3")
	if err != nil {
		e.t.Fatal(err)
	}
	out := map[string]string{}
	if out["current"], err = e.fs.Readlink(link); err != nil {
		e.t.Fatal(err)
	}
	dir, _ := paths.VersionsDir(e.roots)
	entries, err := e.fs.ReadDir(dir)
	if err != nil {
		e.t.Fatal(err)
	}
	for _, v := range entries {
		bin, _ := paths.VersionBinary(e.roots, v.Name())
		e.env.updates = append(e.env.updates, bin)
		data, err := e.fs.ReadFile(bin)
		if err != nil {
			e.t.Fatal(err)
		}
		out[v.Name()] = string(data)
	}
	return out
}

// R5.5, R6.1 to R6.3 and R6.5: the new version is to blame when this one
// connects.
func TestTrialFails(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no current on Windows")
	}
	each(t, map[string]struct {
		result func() (port.Result, error)
		reason string
	}{
		"crash":          {crashed, "no_report"},
		"no report":      {reported("", 0), "no_report"},
		"no JSON":        {reported("MARKER\n", 0), "no_report"},
		"more output":    {reported(goodReport+goodReport, 0), "no_report"},
		"other format":   {reported(`{"trial":2,"version":"1.3.0","code":"OK"}`, 0), "no_report"},
		"unknown code":   {reported(`{"trial":1,"version":"1.3.0","code":"MARKER"}`, 0), "no_report"},
		"its own error":  {reported(`{"trial":1,"version":"1.3.0","code":"INTERNAL_ERROR"}`, 1), "internal_error"},
		"other version":  {reported(`{"trial":1,"version":"1.3.1","code":"OK"}`, 0), "version_mismatch"},
		"exit status":    {reported(goodReport, 1), "exit_status"},
		"too much":       {failing(port.ErrOutputLimit), "output"},
		"output is held": {failing(port.ErrOutputIncomplete), "output"},
	}, func(t *testing.T, tc struct {
		result func() (port.Result, error)
		reason string
	}) {
		e := staged(t, func(e *trialEnv) { e.current("1.2.3") })
		before := e.tree()
		c := e.apply()
		e.result = tc.result
		e.g.open()
		e.pass(upsetDelay - time.Second)
		c.want("")
		e.pass(time.Second)
		c.want("UPDATE_TRIAL_FAILED")
		if !slices.Equal(e.events, []string{"trial ended"}) {
			t.Errorf("events %q", e.events)
		}
		e.wantBlamed()
		e.wantTunnel("up")
		e.wantLogged("update_trial_failed " + tc.reason)
		e.wantLogged("update_apply_failed update_trial_failed")
		if strings.Contains(e.log.text(), "MARKER") {
			t.Errorf("log: %s", e.log.text())
		}
		if after := e.tree(); !maps.Equal(after, before) {
			t.Errorf("versions/ and current: %q, before %q", after, before)
		}

		// It is not downloaded again.
		e.do("check-update", "OK")
		e.wantWrites(0)
		e.do("apply-update", "UPDATE_BUSY")
		e.finish()
	})
	if trialBudget != 120*time.Second || recoveryBudget != 120*time.Second {
		t.Error("the times are not those of R5.4 and R6.2")
	}
}

// A version that only could not connect may have met an outage of the Hub. It
// is kept the first time, and can be tried again.
func TestTrialFailsTwice(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no current on Windows")
	}
	// fail has a trial run fail; hangs lets its time run out.
	fail := func(e *trialEnv, result func() (port.Result, error)) {
		e.t.Helper()
		e.g.close()
		c := e.apply()
		if result == nil {
			e.events = nil
			e.pass(trialBudget - time.Second)
			c.want("")
			if len(e.events) != 0 {
				e.t.Errorf("events %q", e.events)
			}
			e.pass(time.Second)
		} else {
			e.result = result
			e.g.open()
		}
		e.pass(upsetDelay)
		c.want("UPDATE_TRIAL_FAILED")
		e.wantTunnel("up")
	}
	offline := reported(`{"trial":1,"version":"1.3.0","code":"NO_RECENT_HANDSHAKE"}`, 7)
	each(t, map[string]struct {
		result func() (port.Result, error)
		reason string
	}{
		"no handshake": {offline, "no_recent_handshake"},
		"no tunnel":    {reported(`{"trial":1,"version":"1.3.0","code":"TUNNEL_DOWN"}`, 7), "tunnel_down"},
		"hangs":        {nil, "timeout"},
	}, func(t *testing.T, tc struct {
		result func() (port.Result, error)
		reason string
	}) {
		e := staged(t, func(e *trialEnv) { e.current("1.2.3") })
		fail(e, tc.result)
		e.wantLogged("update_trial_failed " + tc.reason)
		e.wantSuspected()
		fail(e, tc.result)
		e.wantBlamed()
		e.do("check-update", "OK") // it is not downloaded again
		e.wantWrites(0)
		e.finish()
	})
	// The second time it works.
	bubble(t, func(t *testing.T) {
		e := staged(t, func(e *trialEnv) { e.current("1.2.3") })
		fail(e, offline)
		e.wantSuspected()
		e.g.close()
		c := e.apply()
		e.result = reported(goodReport, 0)
		e.g.open()
		c.want("OK")
		e.wantWrites(switchingWrites)
		e.pass(restartDelay)
		e.wantRestart()
	})
}

// R6.4: when this version cannot connect either, nobody is to blame.
func TestTrialFailsWithoutNetwork(t *testing.T) {
	each(t, map[string]struct {
		edit func(e *trialEnv)
		code string
	}{
		"no handshake": {func(e *trialEnv) { e.online = false }, "NO_RECENT_HANDSHAKE"},
		"no interface": {func(e *trialEnv) { e.openErr = errInjected }, "TUNNEL_DOWN"},
		"no lookup":    {func(e *trialEnv) { e.res.Hosts = nil }, "TUNNEL_DOWN"},
		"conflict":     {func(e *trialEnv) { e.nc.SetConflict(true, nil) }, "ROUTE_CONFLICT"},
	}, func(t *testing.T, tc struct {
		edit func(e *trialEnv)
		code string
	}) {
		e := staged(t)
		c := e.apply()
		e.result = crashed
		tc.edit(e)
		e.g.open()
		e.pass(recoveryBudget - time.Second)
		c.want("")
		e.pass(time.Second)
		c.want(tc.code)
		e.wantKept()
		e.finish()
	})
	// The employee is not connected.
	bubble(t, func(t *testing.T) {
		e := staged(t)
		e.do("down", "OK")
		c := e.apply()
		e.result = crashed
		e.g.open()
		c.want("TUNNEL_DOWN")
		e.wantTunnel("down")
		e.wantKept()
		e.finish()
	})
}

// The interface of a program that was killed may go late: that this version
// cannot connect at first ends neither the wait nor the comparison.
func TestRecoveryOutlivesFailures(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := staged(t)
		c := e.apply()
		e.result = crashed
		e.nc.SetConflict(true, nil)
		e.g.open()
		c.want("")
		e.pass(3 * retryDelay)
		c.want("")
		e.nc.SetConflict(false, nil)
		e.openErr = errInjected
		e.pass(retryDelay)
		c.want("")
		// A tunnel that gives way to another interface does not either.
		e.openErr, e.online = nil, false
		e.pass(retryDelay)
		e.wantTunnel("up")
		e.conflict(true)
		e.wantTunnel("connecting")
		c.want("")
		e.nc.SetConflict(false, nil)
		e.online = true
		e.pass(retryDelay + pollInterval + upsetDelay)
		c.want("UPDATE_TRIAL_FAILED")
		e.wantBlamed()
		e.finish()
	})
}

// R6.8: what says nothing about the new version.
func TestTrialSaysNothing(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := staged(t)
		c := e.apply()
		e.result = reported(`{"trial":1,"version":"1.3.0","code":"ROUTE_CONFLICT"}`, 5)
		e.g.open()
		c.want("ROUTE_CONFLICT")
		e.wantTunnel("up")
		e.wantKept()
		e.finish()
	})
	bubble(t, func(t *testing.T) {
		e := staged(t)
		c := e.apply()
		e.result = failing(fmt.Errorf("%w: %w", errInjected, syscall.EACCES))
		e.g.open()
		c.want("INTERNAL_ERROR")
		e.wantLogged(fmt.Sprintf("update_trial_failed start cause=permission_denied errno=%d", syscall.EACCES))
		e.wantTunnel("up")
		e.wantKept()
		e.finish()
	})
}

// A fault of the computer, which the running daemon looks for only when it
// starts.
func TestTrialFindsUnsafeInstall(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := staged(t)
		c := e.apply()
		e.result = reported(`{"trial":1,"version":"1.3.0","code":"INSTALL_PATH_UNSAFE"}`, 3)
		e.g.open()
		c.want("INSTALL_PATH_UNSAFE")
		e.wantLogged("update_trial_failed install_path_unsafe")
		e.wantTunnel("up")
		e.wantKept()
		e.finish()
	})
}

// R6.8: the two versions ran on different routes.
func TestRouteChangesAroundTrial(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := staged(t)
		c := e.apply()
		r := e.route(otherRoute)
		r.want("") // it waits for the trial run
		if got := e.storedRoute(); got != firstRoute {
			t.Errorf("route %s", got)
		}
		e.result = crashed
		e.g.open()
		r.want("ROUTE_CHANGED")
		e.pass(upsetDelay)
		c.want("NO_RECENT_HANDSHAKE")
		e.wantTarget(otherEndpoint, 0)
		e.wantWrites(1) // the route
		e.wantKept()
		e.finish()
	})
	bubble(t, func(t *testing.T) {
		e := staged(t)
		c := e.apply()
		e.result, e.online = crashed, false
		e.g.open()
		e.route(otherRoute).want("ROUTE_CHANGED")
		c.want("")
		e.last().set(e.clock.Now(), nil)
		e.pass(pollInterval + upsetDelay)
		c.want("NO_RECENT_HANDSHAKE")
		e.wantWrites(1)
		e.wantKept()
		e.finish()
	})
	bubble(t, func(t *testing.T) { // there and back
		e := staged(t)
		c := e.apply()
		there, back := e.route(otherRoute), e.route(firstRoute)
		e.result = crashed
		e.g.open()
		there.want("ROUTE_CHANGED")
		back.want("ROUTE_CHANGED")
		if got := e.storedRoute(); got != firstRoute {
			t.Errorf("route %s", got)
		}
		e.pass(upsetDelay)
		c.want("NO_RECENT_HANDSHAKE")
		e.wantWrites(2)
		e.wantKept()
		e.finish()
	})
}

// R6.4: a network that was away during the trial run, and is there for this
// version, says nothing about the new one.
func TestNetworkChangesAroundTrial(t *testing.T) {
	each(t, map[string]struct {
		kind   port.NetEventKind
		during bool // the trial run, or else after the handshake that follows
		code   string
	}{
		"change during":        {port.NetworkChanged, true, "NO_RECENT_HANDSHAKE"},
		"wake during":          {port.Wake, true, "NO_RECENT_HANDSHAKE"},
		"change reported late": {port.NetworkChanged, false, "NO_RECENT_HANDSHAKE"},
		"wake after":           {port.Wake, false, "NO_RECENT_HANDSHAKE"},
		// The trial run causes these itself.
		"routes during": {port.RoutesChanged, true, "UPDATE_TRIAL_FAILED"},
		"routes after":  {port.RoutesChanged, false, "UPDATE_TRIAL_FAILED"},
	}, func(t *testing.T, tc struct {
		kind   port.NetEventKind
		during bool
		code   string
	}) {
		e := staged(t)
		c := e.apply()
		e.result = crashed
		emit := func() {
			e.ev.Emit(port.NetEvent{Kind: tc.kind})
			e.settle()
		}
		if tc.during {
			emit()
		}
		e.g.open()
		e.wantTunnel("up")
		e.pass(upsetDelay - time.Second)
		c.want("")
		if !tc.during {
			emit()
		}
		e.pass(time.Second)
		c.want(tc.code)
		if tc.kind == port.RoutesChanged {
			e.wantBlamed()
		} else {
			e.wantKept()
		}
		e.finish()
	})
	// The events ended, and begin again with the network as it is now.
	bubble(t, func(t *testing.T) {
		f := &flakyEvents{}
		e := staged(t, func(e *trialEnv) { e.deps.NetEvents = f })
		c := e.apply()
		f.end(f.ch)
		e.pass(resubscribeDelay)
		e.result = crashed
		e.g.open()
		e.pass(upsetDelay)
		c.want("NO_RECENT_HANDSHAKE")
		e.wantKept()
		e.finish()
	})
	// What came before the trial run does not count.
	bubble(t, func(t *testing.T) {
		e := staged(t)
		e.ev.Emit(port.NetEvent{Kind: port.NetworkChanged})
		e.settle()
		c := e.apply()
		e.result = crashed
		e.g.open()
		e.pass(upsetDelay)
		c.want("UPDATE_TRIAL_FAILED")
		e.wantBlamed()
		e.finish()
	})
}

// R6.1: up during a trial run waits for its end, and counts for whether the
// employee is connected.
func TestUpDuringTrial(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := staged(t)
		e.do("down", "OK")
		c := e.apply()
		e.pass(time.Second)
		up := e.send("up")
		up.want("")
		e.wantTunnel("connecting")
		e.pass(time.Second)
		if len(e.tuns) != 1 {
			t.Errorf("%d interfaces", len(e.tuns))
		}
		e.result = crashed
		e.g.open()
		up.want("OK")
		e.pass(upsetDelay)
		c.want("UPDATE_TRIAL_FAILED")
		e.wantBlamed()
		e.finish()
	})
	// It gives up after its own time, and the tunnel comes all the same.
	bubble(t, func(t *testing.T) {
		e := staged(t)
		var held gate // the attempt before the trial run takes a while
		held.close()
		e.onOpen = func() { _ = held.pass(e.ctx) }
		e.do("down", "OK")
		up := e.send("up")
		c := e.send("apply-update")
		e.pass(10 * time.Second)
		if e.ran != 0 {
			t.Error("a trial run during an attempt")
		}
		held.open()
		e.settle()
		if e.ran != 1 {
			t.Errorf("%d trial runs", e.ran)
		}
		e.pass(upBudget - 10*time.Second)
		up.want("TUNNEL_DOWN")
		c.want("")
		e.pass(trialBudget - upBudget + 10*time.Second + upsetDelay)
		c.want("UPDATE_TRIAL_FAILED") // timed out
		e.wantTunnel("up")
		e.wantSuspected()
		e.finish()
	})
}

// R6.1: with something left of the old tunnel there is no trial run.
func TestTrialNeedsCleanInterface(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := staged(t)
		e.nc.ResetErr = errInjected
		e.do("apply-update", "INTERNAL_ERROR")
		if e.ran != 0 {
			t.Error("a trial run")
		}
		e.wantKept()
		e.wantTunnel("connecting")
		e.nc.ResetErr = nil
		e.pass(retryDelay)
		e.wantTunnel("up")
		e.finish()
	})
}

// R6.2: the version could not be rejected.
func TestTrialCannotReject(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := staged(t)
		c := e.apply()
		e.result = crashed
		e.fs.FailWrite(e.files.AntiRollback.Path, fs.ErrPermission, false)
		e.g.open()
		e.pass(upsetDelay)
		c.want("INTERNAL_ERROR")
		e.wantWrites(rejectingWrites)
		e.wantPending("")
		e.wantLogged("update_apply_failed internal_error cause=permission_denied")
		e.finish()
	})
}

// R2.8: down ends a trial run, one that waits for its turn, and the
// comparison.
func TestDownDuringTrial(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := staged(t, func(e *trialEnv) { e.current("1.2.3") })
		var held gate // the program takes a while to end
		held.close()
		run := e.procs.Handler
		e.procs.Handler = func(ctx context.Context, cmd port.Cmd) (port.Result, error) {
			res, err := run(ctx, cmd)
			_ = held.pass(e.ctx)
			return res, err
		}
		c := e.apply()
		down := e.send("down")
		down.want("")
		if !slices.Equal(e.events, []string{"trial ended"}) { // by its context
			t.Errorf("events %q", e.events)
		}
		held.open()
		down.want("OK")
		c.want("TUNNEL_DOWN")
		e.pass(time.Minute)
		e.wantTunnel("down")
		e.wantKept()

		// Connected again, it can be tried again.
		e.do("up", "OK")
		c = e.apply()
		e.g.open()
		c.want("OK")
		e.wantWrites(switchingWrites)
		e.pass(restartDelay)
		e.wantRestart()
	})
	bubble(t, func(t *testing.T) { // before it begins
		e := staged(t)
		var held gate
		held.close()
		e.onOpen = func() { _ = held.pass(e.ctx) }
		e.lose()
		e.pass(retryDelay)
		c := e.send("apply-update")
		c.want("")
		down := e.send("down")
		c.want("TUNNEL_DOWN")
		held.open()
		down.want("OK")
		if e.ran != 0 {
			t.Error("a trial run")
		}
		e.wantKept()
		e.finish()
	})
	bubble(t, func(t *testing.T) { // while the files are checked
		var held gate
		e := staged(t, func(e *trialEnv) {
			e.deps.FS = gatedFS{e.fs, e.staged.Program.Path, &held}
		})
		held.close()
		c := e.send("apply-update")
		if held.waiting() != 1 {
			t.Fatal("the program is not read")
		}
		e.do("down", "OK")
		held.open()
		c.want("TUNNEL_DOWN")
		if e.ran != 0 {
			t.Error("a trial run")
		}
		e.wantTunnel("down")
		e.wantKept()
		e.finish()
	})
	bubble(t, func(t *testing.T) { // between the handshake and the verdict
		e := staged(t)
		c := e.apply()
		e.result = crashed
		e.g.open()
		e.wantTunnel("up")
		e.pass(upsetDelay - time.Second)
		c.want("")
		e.do("down", "OK")
		c.want("TUNNEL_DOWN")
		e.wantKept()
		e.finish()
	})
	bubble(t, func(t *testing.T) { // after it
		e := staged(t)
		c := e.apply()
		e.result, e.online = crashed, false
		e.g.open()
		c.want("")
		e.do("down", "OK")
		c.want("TUNNEL_DOWN")
		e.wantKept()
		e.finish()
	})
}

// A trial that comes once the daemon stops must not hold that up.
func TestTrialAfterStop(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := newEnv(t)
		procs := &fake.ProcRunner{}
		e.deps.Procs = procs
		store, err := state.New(e.fs, e.roots)
		if err != nil {
			t.Fatal(err)
		}
		c := newController(e.ctx, e.deps, newLogger(nil, e.clock), e.up, store, e.files.WGKey.Path, false)
		c.stop()
		result, closed := make(chan error, 1), make(chan bool, 1)
		c.tasks.Go(func() { result <- c.tryUpdate(c.gen, "/p/x", "1.3.0") })
		go func() { closed <- c.close() }()
		e.settle()
		select {
		case err := <-result:
			if !errors.Is(err, errTrialEnded) {
				t.Errorf("%v", err)
			}
		default:
			t.Error("tryUpdate does not return")
		}
		select {
		case clean := <-closed:
			if !clean {
				t.Error("something is left")
			}
		default:
			t.Error("close does not return")
		}
		if len(procs.Calls) != 0 {
			t.Errorf("ran %v", procs.Calls)
		}
	})
}

// R6.6: the end of the daemon ends the trial run before the lock is released,
// and nothing is written.
func TestStopDuringTrial(t *testing.T) {
	each(t, map[string]func(e *trialEnv) *call{
		"during": func(e *trialEnv) *call { return e.apply() },
		"after": func(e *trialEnv) *call {
			c := e.apply()
			e.result, e.online = crashed, false
			e.g.open()
			c.want("")
			return c
		},
		"before the verdict": func(e *trialEnv) *call {
			c := e.apply()
			e.result = crashed
			e.g.open()
			e.wantTunnel("up")
			e.pass(upsetDelay - time.Second)
			c.want("")
			return c
		},
	}, func(t *testing.T, begin func(e *trialEnv) *call) {
		e := staged(t, func(e *trialEnv) {
			e.deps.Lock = releaseLock{e.lock, func() { e.events = append(e.events, "released") }}
		})
		c := begin(e)
		e.finish()
		c.wantAbort("TUNNEL_DOWN")
		if !slices.Equal(e.events, []string{"trial ended", "released"}) {
			t.Errorf("events %q", e.events)
		}
		if got := e.rejected(); len(got) != 0 {
			t.Errorf("rejected %q", got)
		}
		if n := len(e.fs.Writes()) - e.own - 1; n != 0 {
			t.Errorf("%d writes", n)
		}
	})
}

// R2.5: a request ends after 10 minutes; what it asked for goes on.
func TestApplyUpdateOutlivesRequest(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := staged(t)
		var held gate // an attempt that hangs
		held.close()
		e.onOpen = func() { _ = held.pass(e.ctx) }
		e.lose()
		e.pass(retryDelay)
		c := e.send("apply-update")
		e.let(10*time.Minute - time.Second)
		c.want("")
		e.let(time.Second)
		c.want("UPDATE_BUSY")
		e.result = crashed
		e.g.open()
		held.open()
		e.settle()
		if e.ran != 1 {
			t.Errorf("%d trial runs", e.ran)
		}
		e.pass(upsetDelay)
		e.wantBlamed()
		e.finish()
	})
}

// ---- the new version ----

// child is a trial run in an env, whose daemon does not run.
type child struct {
	*env
	parent atomic.Int64
	out    bytes.Buffer
	exit   chan int
}

// tried starts a trial run.
func tried(t *testing.T, edit ...func(*child)) *child {
	t.Helper()
	c := &child{env: newEnv(t), exit: make(chan int, 1)}
	c.parent.Store(4711)
	for _, f := range edit {
		f(c)
	}
	c.deps.Lock = nil // which it must not touch
	c.deps.Peers = nil
	go func() {
		c.exit <- trial(c.ctx, c.deps, c.up, func() int { return int(c.parent.Load()) }, &c.out)
	}()
	c.settle()
	return c
}

// want checks how the trial run has ended, and that nothing is left of it.
func (c *child) want(code codes.Code) {
	c.t.Helper()
	c.settle()
	select {
	case exit := <-c.exit:
		if exit != code.ExitCode() {
			c.t.Errorf("exit %d, want %d", exit, code.ExitCode())
		}
	default:
		c.t.Fatal("it goes on")
	}
	if want := `{"trial":1,"version":"1.2.3","code":"` + string(code) + `"}` + "\n"; c.out.String() != want {
		c.t.Errorf("reported %q, want %q", c.out.String(), want)
	}
	if c.open != 0 || c.most > 1 {
		c.t.Errorf("%d interfaces open, %d at a time", c.open, c.most)
	}
	if n := len(c.fs.Writes()); n != c.own+1 { // and the directory
		c.t.Errorf("%d writes", n-c.own-1)
	}
	if len(c.lis.Calls()) != 0 || c.log.text() != "" {
		c.t.Errorf("listener %v, log %q", c.lis.Calls(), c.log.text())
	}
}

func (c *child) wantRunning() {
	c.t.Helper()
	c.settle()
	if len(c.exit) != 0 {
		c.t.Fatalf("it has ended: %s", c.out.String())
	}
}

// R5.3 and R5.4.
func TestTrialOfThisVersion(t *testing.T) {
	bubble(t, func(t *testing.T) {
		c := tried(t)
		c.wantRunning()
		if len(c.links) != 1 || c.last().endpoint != firstEndpoint {
			t.Fatalf("%d tunnels", len(c.links))
		}
		c.pass(time.Minute)
		c.wantRunning()
		c.last().set(c.clock.Now(), nil)
		c.pass(pollInterval)
		c.want(codes.OK)
		if len(c.nc.Interfaces) != 0 {
			t.Errorf("left %v", c.nc.Interfaces)
		}
	})
	// It gives up in time to clean up before the daemon ends it.
	bubble(t, func(t *testing.T) {
		c := tried(t)
		c.pass(trialPatience - time.Second)
		c.wantRunning()
		c.pass(time.Second)
		c.want(codes.NoRecentHandshake)
	})
	if d := trialBudget - trialPatience; d < 30*time.Second {
		t.Errorf("%v to clean up", d)
	}
}

func TestTrialOfThisVersionWithConflict(t *testing.T) {
	bubble(t, func(t *testing.T) {
		c := tried(t, func(c *child) { c.nc.SetConflict(true, nil) })
		c.pass(trialPatience - time.Second)
		c.wantRunning()
		c.pass(time.Second)
		c.want(codes.RouteConflict)
		if len(c.tuns) != 0 {
			t.Errorf("%d interfaces", len(c.tuns))
		}
	})
	bubble(t, func(t *testing.T) { // that ends
		c := tried(t, func(c *child) {
			c.nc.SetConflict(true, nil)
			c.handshake = c.clock.Now()
		})
		c.pass(retryDelay - time.Second)
		c.nc.SetConflict(false, nil)
		c.pass(time.Second)
		c.want(codes.OK)
	})
	// It comes once the tunnel is up.
	given := func(t *testing.T) *child {
		c := tried(t)
		c.pass(10 * time.Second)
		if c.open != 1 {
			t.Fatalf("%d interfaces", c.open)
		}
		c.conflict(true)
		c.wantRunning()
		if c.open != 0 {
			t.Errorf("%d interfaces", c.open)
		}
		return c
	}
	bubble(t, func(t *testing.T) {
		c := given(t)
		c.pass(trialPatience - 10*time.Second)
		c.want(codes.RouteConflict)
	})
	bubble(t, func(t *testing.T) {
		c := given(t)
		c.nc.SetConflict(false, nil)
		c.pass(retryDelay)
		c.wantRunning()
		c.last().set(c.clock.Now(), nil)
		c.pass(pollInterval)
		c.want(codes.OK)
	})
}

func TestTrialOfThisVersionFails(t *testing.T) {
	bubble(t, func(t *testing.T) { // to clean up
		tried(t, func(c *child) {
			c.handshake = c.clock.Now()
			c.nc.ResetErr = errInjected
		}).want(codes.InternalError)
	})
	bubble(t, func(t *testing.T) {
		tried(t, func(c *child) { c.remove(c.files.State) }).want(codes.InternalError)
	})
	bubble(t, func(t *testing.T) {
		tried(t, func(c *child) { c.deps.Roots = paths.Roots{} }).want(codes.InternalError)
	})
	if runtime.GOOS != "windows" {
		bubble(t, func(t *testing.T) {
			c := tried(t, func(c *child) {
				if err := c.fs.Chmod(c.roots.Data, 0o777); err != nil {
					t.Fatal(err)
				}
			})
			c.want(codes.InstallPathUnsafe)
			if len(c.tuns) != 0 || len(c.readFiles()) != 0 {
				t.Errorf("%d interfaces, read %v", len(c.tuns), c.readFiles())
			}
		})
	}
	if exit := report(brokenWriter{}, "1.2.3", codes.OK); exit == 0 {
		t.Error("exit 0 without a report")
	}
}

type brokenWriter struct{}

func (brokenWriter) Write([]byte) (int, error) { return 0, errInjected }

// R6.7: the daemon is gone.
func TestTrialWithoutParent(t *testing.T) {
	bubble(t, func(t *testing.T) {
		c := tried(t)
		c.pass(10 * time.Second)
		c.wantRunning()
		c.parent.Store(1)
		c.pass(parentInterval)
		c.want(codes.TunnelDown)
		if len(c.nc.Interfaces) != 0 {
			t.Errorf("left %v", c.nc.Interfaces)
		}
	})
	bubble(t, func(t *testing.T) { // during a lookup, too
		var g gate
		g.close()
		c := tried(t, func(c *child) {
			c.deps.Resolver = gatedResolver{c.res, &g}
		})
		c.parent.Store(1)
		c.pass(parentInterval)
		c.want(codes.TunnelDown)
		if len(c.tuns) != 0 {
			t.Errorf("%d interfaces", len(c.tuns))
		}
	})
	if parentInterval >= 2*time.Second {
		t.Error("later than R6.7 allows")
	}
}

type gatedResolver struct {
	port.Resolver
	g *gate
}

func (r gatedResolver) LookupIP(ctx context.Context, host string) ([]netip.Addr, error) {
	if err := r.g.pass(ctx); err != nil {
		return nil, err
	}
	return r.Resolver.LookupIP(ctx, host)
}

func TestReadOnlyFS(t *testing.T) {
	inner := fake.NewPrivFS()
	f := readOnlyFS{inner}
	for name, err := range map[string]error{
		"WriteFileAtomic": f.WriteFileAtomic("/a", nil, 0o600),
		"MkdirAll":        f.MkdirAll("/a", 0o700),
		"Remove":          f.Remove("/a"),
		"SymlinkAtomic":   f.SymlinkAtomic("x", "/a"),
		"CreateExclusive": f.CreateExclusive("/a", nil, 0o600),
	} {
		if !errors.Is(err, fs.ErrPermission) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if len(inner.Writes()) != 0 {
		t.Errorf("wrote %v", inner.Writes())
	}
}

// The role takes the ports of the system, but only as root.
func TestTrialSystem(t *testing.T) {
	roots := defaultRoots(t)
	bubble(t, func(t *testing.T) {
		e := newEnvAt(t, roots)
		e.handshake = e.clock.Now()
		o := &observed{}
		h := e.systemHost(501, o, nil)
		h.parent = func() int { return 4711 }
		h.trial = func(ctx context.Context, d Deps, parent func() int, out io.Writer) int {
			return trial(ctx, d, e.up, parent, out)
		}
		var out bytes.Buffer
		if exit := trialOn("1.2.3", &out, h); exit != codes.NeedsAdmin.ExitCode() || out.String() != `{"trial":1,"version":"1.2.3","code":"NEEDS_ADMIN"}`+"\n" {
			t.Errorf("exit %d, %q", exit, out.String())
		}
		if o.ports != 0 || len(e.fs.Reads()) != 0 {
			t.Errorf("%+v, read %v", o, e.fs.Reads())
		}

		h.euid = func() int { return 0 }
		out.Reset()
		if exit := trialOn("1.2.3", &out, h); exit != 0 || out.String() != `{"trial":1,"version":"1.2.3","code":"OK"}`+"\n" {
			t.Errorf("exit %d, %q", exit, out.String())
		}
		if o.ports != 1 || o.roots != roots || o.opened != 0 || len(e.lis.Calls()) != 0 || e.lock.Held() {
			t.Errorf("%+v, listener %v", o, e.lis.Calls())
		}
	})
}

// The report in the contract is one that passes, as this version writes it.
func TestTrialReportInContract(t *testing.T) {
	doc, err := os.ReadFile("../../../docs/contracts/releases.md")
	if err != nil {
		t.Fatal(err)
	}
	_, rest, ok := strings.Cut(strings.ReplaceAll(string(doc), "\r\n", "\n"), "<!-- sample:trial -->\n```json\n")
	sample, _, ok2 := strings.Cut(rest, "```")
	if !ok || !ok2 {
		t.Fatal("no sample")
	}
	if reason := judge(port.Result{Stdout: []byte(sample)}, "1.3.0"); reason != "" {
		t.Errorf("refused: %s", reason)
	}
	var out bytes.Buffer
	if exit := report(&out, "1.3.0", codes.OK); exit != 0 || out.String() != sample {
		t.Errorf("exit %d, wrote %q, the contract has %q", exit, out.String(), sample)
	}
	if reason := judge(port.Result{Stdout: []byte(`{"later":[1],"trial":1,"version":"1.3.0","code":"OK"}`)}, "1.3.0"); reason != "" {
		t.Errorf("an unknown field: %s", reason)
	}
}
