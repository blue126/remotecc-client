package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/blue126/remotecc-client/internal/core/codes"
	"github.com/blue126/remotecc-client/internal/core/control"
	"github.com/blue126/remotecc-client/internal/core/paths"
	"github.com/blue126/remotecc-client/internal/core/state"
	"github.com/blue126/remotecc-client/internal/port"
	"github.com/blue126/remotecc-client/internal/port/fake"
)

// switchEnv is an installation with the versions 1.2.3 and 1.3.0, between
// which an update switches.
type switchEnv struct {
	*updateEnv
	// online: new tunnels have a handshake at once.
	online bool
}

func trying(starts int) *state.Switch {
	return &state.Switch{Phase: state.SwitchTrying, From: "1.2.3", To: "1.3.0", Starts: starts}
}

func returned() *state.Switch {
	return &state.Switch{Phase: state.SwitchReturned, From: "1.2.3", To: "1.3.0", Starts: 1}
}

func judged() *state.Switch {
	sw := returned()
	sw.Judged = true
	return sw
}

// switched returns one that runs version, as current says, and has the record
// sw. Its daemon does not run yet.
func switched(t *testing.T, version string, sw *state.Switch) *switchEnv {
	t.Helper()
	e := &switchEnv{updateEnv: updating(t), online: true}
	e.newLink = func(l *testLink) {
		if e.online {
			l.handshake = e.clock.Now()
		}
	}
	e.program("1.2.3")
	e.program("1.3.0")
	e.current(version)
	e.deps.Version = version
	e.record(sw)
	return e
}

func (e *env) store() *state.Store {
	e.t.Helper()
	store, err := state.New(e.fs, e.roots)
	if err != nil {
		e.t.Fatal(err)
	}
	return store
}

// record writes the record of an update.
func (e *env) record(sw *state.Switch) {
	e.t.Helper()
	before := len(e.fs.Writes())
	if err := e.store().SetSwitch(sw); err != nil {
		e.t.Fatal(err)
	}
	e.own += len(e.fs.Writes()) - before
}

func (e *env) wantRecord(want *state.Switch) {
	e.t.Helper()
	st, err := e.store().State()
	if err != nil {
		e.t.Fatal(err)
	}
	if got := st.Switch; (got == nil) != (want == nil) || got != nil && *got != *want {
		e.t.Errorf("record %+v, want %+v", got, want)
	}
}

// again starts the daemon after it has ended, as the version current points
// at.
func (e *switchEnv) again() {
	e.t.Helper()
	e.renew()
	e.begin()
}

// renew prepares that start.
func (e *switchEnv) renew() {
	e.t.Helper()
	version, ok := strings.CutPrefix(e.tree()["current"], "versions/")
	if !ok {
		e.t.Fatal("no version")
	}
	e.deps.Version = version
	e.lis = &fake.ControlListener{}
	e.deps.Control = e.lis
	e.ended = false
	e.log.reset()
}

// stop asks the daemon to end, which writes writes times.
func (e *switchEnv) stop(writes int) {
	e.t.Helper()
	e.cancel()
	e.wantWrites(writes)
	e.finish()
}

func (e *switchEnv) wantCurrent(version string) {
	e.t.Helper()
	if got := e.tree()["current"]; got != "versions/"+version {
		e.t.Errorf("current -> %s, want %s", got, version)
	}
}

func (e *switchEnv) wantRejected(want ...string) {
	e.t.Helper()
	if got := e.rejected(); !slices.Equal(got, want) {
		e.t.Errorf("rejected %q, want %q", got, want)
	}
}

// wantUndone checks whether the status tells of an update that was undone.
func (e *switchEnv) wantUndone(want bool) {
	e.t.Helper()
	var s control.StatusData
	if err := json.Unmarshal([]byte(e.status()), &s); err != nil {
		e.t.Fatal(err)
	}
	if got := s.UpdateProblem != nil && *s.UpdateProblem == codes.UpdateRolledBack; got != want || !got && s.UpdateProblem != nil {
		e.t.Errorf("update_problem %v, want %v", s.UpdateProblem, want)
	}
}

func (e *switchEnv) wantLogged(line string) {
	e.t.Helper()
	if lines := e.log.lines(); !slices.Contains(lines, line) {
		e.t.Errorf("no %q in the log: %q", line, lines)
	}
}

// wantBusy checks whether updates are refused. No release is published.
func (e *switchEnv) wantBusy(busy bool) {
	e.t.Helper()
	if busy {
		e.do("check-update", "UPDATE_BUSY")
		e.do("apply-update", "UPDATE_BUSY")
		return
	}
	e.do("check-update", "UPDATE_FETCH_FAILED")
}

// R6.9.
func TestSelfCheckPasses(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := switched(t, "1.3.0", trying(0))
		e.program("1.0.0")
		e.online = false
		e.begin()
		e.wantRecord(trying(1))
		e.wantBusy(true)
		e.pass(checkBudget - time.Second)
		e.wantBusy(true)
		e.last().set(e.clock.Now(), nil)
		e.pass(pollInterval)
		e.wantLogged("update_self_check_passed")
		e.wantRecord(nil)
		if got, want := e.tree(), (map[string]string{"current": "versions/1.3.0", "1.2.3": "program 1.2.3", "1.3.0": "program 1.3.0"}); !maps.Equal(got, want) {
			t.Errorf("versions/ and current: %q", got)
		}
		e.wantWrites(4) // the start, the record, and 1.0.0
		e.wantBusy(false)
		e.wantUndone(false)
		e.pass(checkBudget)
		e.wantTunnel("up")
		e.finish()
	})
	if checkBudget != 120*time.Second || restartDelay != time.Second {
		t.Error("the times are not those of R6.9 and the plan")
	}
}

// failedOnce has version have failed before.
func (e *env) failedOnce(version string) {
	e.t.Helper()
	if rejected, err := e.store().FailRelease(version); rejected || err != nil {
		e.t.Fatalf("%v, %v", rejected, err)
	}
	e.own++
}

// The first time that a new version does not connect, the Hub may have been
// away. The previous one is back, says so, and finds the new one again.
func TestSelfCheckFailsOnce(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := switched(t, "1.2.3", returned())
		e.begin()
		e.pass(upsetDelay)
		e.wantLogged("update_suspected")
		e.wantRejected()
		e.wantUndone(true)
		e.wantBusy(false)
		e.wantWrites(2) // the record, and the failure
		e.publish("1.3.0")
		e.do("check-update", "OK")
		e.wantPending("1.3.0")
		e.wantUndone(false)
		e.wantWrites(stagingWrites + 1)
		e.finish()
	})
}

// R6.10, R6.13 and R6.14: whatever keeps the new version from connecting, the
// previous one is back, and rejects it the second time.
func TestSelfCheckFails(t *testing.T) {
	each(t, map[string]func(e *switchEnv, broken bool){
		"no handshake": func(e *switchEnv, broken bool) { e.online = !broken },
		"no interface": func(e *switchEnv, broken bool) {
			e.openErr = nil
			if broken {
				e.openErr = errInjected
			}
		},
	}, func(t *testing.T, set func(e *switchEnv, broken bool)) {
		e := switched(t, "1.3.0", trying(0))
		e.failedOnce("1.3.0")
		set(e, true)
		e.begin()
		e.pass(checkBudget + upsetDelay - time.Second)
		e.wantCurrent("1.3.0")
		e.wantBusy(true)
		e.pass(time.Second)
		e.wantLogged("update_self_check_failed no_handshake")
		e.wantLogged("update_rolled_back")
		e.wantLogged("daemon_stopped restart")
		e.wantWrites(3) // the start, the return and current
		e.wantRestart()
		e.wantCurrent("1.2.3")
		e.wantRecord(returned())

		set(e, false)
		e.again()
		e.wantRecord(judged())
		e.wantTunnel("up")
		e.wantUndone(true)
		e.pass(upsetDelay - time.Second)
		e.wantBusy(true)
		e.wantRejected()
		e.pass(time.Second)
		e.wantRejected("1.3.0")
		e.wantLogged("update_rejected")
		e.wantWrites(2) // the record, and the rejection
		e.wantBusy(false)
		// It shows whether there is a tunnel or not, and after a restart.
		e.do("down", "OK")
		e.wantUndone(true)
		e.finish()
		e.again()
		e.wantUndone(true)
		e.wantBusy(false)
		// Another update waits: it does not show any more.
		e.publish("1.4.0")
		e.do("check-update", "OK")
		e.wantPending("1.4.0")
		e.wantUndone(false)
		e.wantRecord(nil)
		e.wantWrites(stagingWrites + 1)
		e.finish()
	})
}

// Another interface that holds the addresses is the fault of neither version:
// it returns, and is not rejected.
func TestSelfCheckConflict(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := switched(t, "1.3.0", trying(0))
		e.nc.SetConflict(true, nil)
		e.begin()
		e.pass(checkBudget + upsetDelay)
		e.wantWrites(3)
		e.wantRestart()
		e.wantCurrent("1.2.3")
		upset := returned()
		upset.Upset = true
		e.wantRecord(upset)
		e.nc.SetConflict(false, nil)
		e.again()
		e.wantTunnel("up")
		e.pass(checkBudget)
		e.wantRejected()
		e.finish()
	})
}

// A handshake after the deadline, while the daemon still waits for a late
// report, is as good as one before.
func TestSelfCheckPassesLate(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := switched(t, "1.3.0", trying(0))
		e.online = false
		e.begin()
		e.pass(checkBudget + upsetDelay - time.Second)
		e.last().set(e.clock.Now(), nil)
		e.pass(time.Second)
		e.wantLogged("update_self_check_passed")
		e.wantRecord(nil)
		e.wantCurrent("1.3.0")
		e.wantWrites(2)
		e.wantBusy(false)
		e.finish()
	})
}

// R6.10: there is no way back, or no record of it.
func TestSelfCheckCannotReturn(t *testing.T) {
	each(t, map[string]func(e *switchEnv){
		"current stays": func(e *switchEnv) {
			link, _, _ := paths.CurrentLink(e.roots, "1.2.3")
			e.fs.FailWrite(link, fs.ErrPermission, false)
		},
		"no previous version": func(e *switchEnv) {
			bin, _ := paths.VersionBinary(e.roots, "1.2.3")
			e.remove(paths.File{Path: bin})
		},
	}, func(t *testing.T, edit func(e *switchEnv)) {
		e := switched(t, "1.3.0", trying(0))
		edit(e)
		e.online = false
		e.begin()
		e.pass(checkBudget + upsetDelay)
		if !slices.ContainsFunc(e.log.lines(), func(l string) bool { return strings.HasPrefix(l, "update_rollback_failed cause=") }) {
			t.Errorf("log %q", e.log.lines())
		}
		e.wantRecord(nil)
		e.wantBusy(false)
		e.last().set(e.clock.Now(), nil)
		e.do("up", "OK")
		e.own = len(e.fs.Writes()) - 1
		e.finish()
	})
	bubble(t, func(t *testing.T) {
		e := switched(t, "1.3.0", trying(0))
		e.online = false
		e.begin()
		e.fs.FailWrite(e.files.State.Path, fs.ErrPermission, false)
		e.pass(checkBudget + upsetDelay)
		e.wantLogged("update_record_failed cause=permission_denied")
		e.wantWrites(3)
		e.wantRestart()
		e.wantCurrent("1.2.3")
		e.wantRecord(trying(1))
		// It passes for a switch that did not take place.
		e.fs.FailWrite(e.files.State.Path, nil, false)
		e.online = true
		e.again()
		e.wantRecord(nil)
		e.wantUndone(false)
		e.pass(upsetDelay)
		e.wantBusy(false)
		e.wantRejected()
		e.wantWrites(1)
		e.finish()
	})
}

// R6.11: before there is a tunnel.
func TestFourthStartReturns(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := switched(t, "1.3.0", trying(0))
		e.online = false
		for i := range 3 { // it fails each time, without being asked to end
			if i > 0 {
				e.renew()
			}
			e.lis.OnListen = func(context.Context) error { return errInjected }
			e.begin()
			e.wantRecord(trying(i + 1))
			e.wantWrites(1)
			if err := e.returned(); Code(err) != codes.InternalError {
				t.Errorf("Run: %v", err)
			}
		}
		opened := len(e.tuns)
		e.again()
		e.wantLog("update_self_check_failed too_many_starts", "update_rolled_back", "daemon_stopped restart")
		e.wantWrites(2)
		e.wantRestart()
		if len(e.tuns) != opened || len(e.lis.Calls()) != 0 {
			t.Errorf("%d interfaces, listener %v", len(e.tuns)-opened, e.lis.Calls())
		}
		e.online = true
		e.again()
		e.pass(upsetDelay)
		e.wantRejected("1.3.0")
		e.wantUndone(true)
		e.wantWrites(2)
		e.finish()
	})
	// A return that was interrupted goes on.
	bubble(t, func(t *testing.T) {
		e := switched(t, "1.3.0", returned())
		e.begin()
		e.wantLog("update_rolled_back", "daemon_stopped restart")
		e.wantWrites(1)
		e.wantRestart()
		e.wantCurrent("1.2.3")
		if len(e.tuns) != 0 {
			t.Errorf("%d interfaces", len(e.tuns))
		}
	})
	// One that fails leaves this version connected.
	bubble(t, func(t *testing.T) {
		e := switched(t, "1.3.0", trying(3))
		link, _, _ := paths.CurrentLink(e.roots, "1.2.3")
		e.fs.FailWrite(link, fs.ErrPermission, false)
		e.begin()
		e.wantTunnel("up")
		e.wantRecord(nil)
		e.wantBusy(false)
		e.wantWrites(3)
		e.finish()
	})
}

// Stops and reboots that were asked for do not count.
func TestStopsDoNotCount(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := switched(t, "1.3.0", trying(0))
		e.online = false
		for i := range 5 {
			if i > 0 {
				e.renew()
			}
			if i == 4 { // even before it listens
				e.lis.OnListen = func(ctx context.Context) error { e.cancel(); return ctx.Err() }
				e.begin()
			} else {
				e.begin()
				e.wantRecord(trying(1))
				e.pass(time.Minute)
			}
			e.stop(2)
			e.wantRecord(trying(0))
			e.wantCurrent("1.3.0")
		}
		// That it cannot be recorded goes to the log alone.
		e.again()
		e.fs.FailWrite(e.files.State.Path, fs.ErrPermission, false)
		e.stop(2)
		e.wantLogged("update_record_failed cause=permission_denied")
		e.wantRecord(trying(1))
	})
}

// R6.12, also while the network may still be to blame; and R5.11: the end of
// the daemon is no verdict.
func TestSelfCheckEndsEarly(t *testing.T) {
	each(t, map[string]time.Duration{"before": time.Minute, "at the end": checkBudget + upsetDelay - time.Second}, func(t *testing.T, after time.Duration) {
		e := switched(t, "1.3.0", trying(0))
		e.online = false
		e.begin()
		e.pass(after)
		e.do("down", "OK")
		e.wantLogged("update_self_check_ended disconnect")
		e.wantRecord(nil)
		e.wantWrites(2)
		e.wantBusy(false)
		e.pass(2 * checkBudget)
		e.wantCurrent("1.3.0")
		e.finish()
	})
	each(t, map[string]time.Duration{"stop before": time.Minute, "stop at the end": checkBudget + upsetDelay - time.Second}, func(t *testing.T, after time.Duration) {
		e := switched(t, "1.3.0", trying(0))
		e.online = false
		e.begin()
		e.pass(after)
		e.stop(2) // the start, which is taken back
		e.wantRecord(trying(0))
		e.wantCurrent("1.3.0")
		e.online = true
		e.again()
		e.pass(pollInterval)
		e.wantRecord(nil)
		e.wantWrites(2)
		e.finish()
	})
}

// upsetting are the ways in which the network or the route changes.
var upsetting = map[string]func(e *switchEnv){
	"network": func(e *switchEnv) { e.ev.Emit(port.NetEvent{Kind: port.NetworkChanged}); e.settle() },
	"wake":    func(e *switchEnv) { e.ev.Emit(port.NetEvent{Kind: port.Wake}); e.settle() },
	"route": func(e *switchEnv) {
		e.route(otherRoute).want("ROUTE_CHANGED")
		e.wantWrites(1)
	},
}

// R6.13: the network or the route changed, during the self-check or during
// the judgement.
func TestNotToBlameAfterChange(t *testing.T) {
	for _, late := range []bool{false, true} {
		each(t, upsetting, func(t *testing.T, change func(e *switchEnv)) {
			e := switched(t, "1.3.0", trying(0))
			e.online = false
			e.begin()
			e.wantWrites(1)
			if late { // it is reported late
				e.pass(checkBudget + upsetDelay/2)
			}
			change(e)
			e.pass(checkBudget + upsetDelay)
			e.wantWrites(2)
			e.wantRestart()
			upset := returned()
			upset.Upset = true
			e.wantRecord(upset)
			e.online = true
			e.again()
			e.wantUndone(true)
			e.wantBusy(false)
			e.pass(checkBudget)
			e.wantRejected()
			e.wantWrites(0)
			e.finish()
		})
		each(t, upsetting, func(t *testing.T, change func(e *switchEnv)) {
			e := switched(t, "1.2.3", returned())
			e.online = late
			e.begin()
			e.wantWrites(1)
			e.pass(time.Second)
			change(e)
			e.last().set(e.clock.Now(), nil)
			e.pass(checkBudget)
			e.wantRejected()
			e.wantBusy(false)
			e.wantUndone(true)
			e.finish()
		})
	}
}

// R6.13: the previous version cannot connect either, or does not get to know.
// It judges once.
func TestNotToBlame(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := switched(t, "1.2.3", returned())
		e.online = false
		e.begin()
		e.pass(checkBudget - time.Second)
		e.wantBusy(true)
		e.pass(time.Second)
		e.wantBusy(false)
		e.last().set(e.clock.Now(), nil)
		e.pass(checkBudget)
		e.wantRejected()
		e.wantUndone(true)
		e.wantWrites(1)
		e.finish()
	})
	each(t, map[string]func(e *switchEnv){
		"down": func(e *switchEnv) { e.do("down", "OK"); e.wantBusy(false); e.finish() },
		"stop": func(e *switchEnv) { e.finish() },
	}, func(t *testing.T, end func(e *switchEnv)) {
		e := switched(t, "1.2.3", returned())
		e.begin()
		e.wantTunnel("up")
		e.pass(upsetDelay - time.Second)
		e.wantWrites(1)
		end(e)
		e.again()
		e.wantUndone(true)
		e.wantBusy(false)
		e.pass(checkBudget)
		e.wantRejected()
		e.wantWrites(0)
		e.finish()
	})
	// That it judges cannot be recorded: it does not.
	bubble(t, func(t *testing.T) {
		e := switched(t, "1.2.3", returned())
		e.fs.FailWrite(e.files.State.Path, fs.ErrPermission, false)
		e.begin()
		e.wantBusy(false)
		e.wantUndone(true)
		e.pass(checkBudget)
		e.wantRejected()
		e.wantWrites(1)
		e.finish()
	})
	// The rejection cannot be written.
	bubble(t, func(t *testing.T) {
		e := switched(t, "1.2.3", returned())
		e.fs.FailWrite(e.files.AntiRollback.Path, fs.ErrPermission, false)
		e.begin()
		e.pass(upsetDelay)
		e.wantLogged("update_reject_failed cause=permission_denied")
		e.wantRejected()
		e.wantBusy(false)
		e.wantWrites(2)
		e.finish()
	})
}

// R5.11: without a switch the record goes, and nothing else happens.
func TestRecordOfNoSwitch(t *testing.T) {
	each(t, map[string]*state.Switch{
		"current did not change": trying(0),
		"other versions":         {Phase: state.SwitchReturned, From: "1.0.0", To: "1.1.0"},
	}, func(t *testing.T, sw *state.Switch) {
		e := switched(t, "1.2.3", sw)
		e.begin()
		e.wantRecord(nil)
		e.wantWrites(1)
		e.wantUndone(false)
		e.wantBusy(false)
		e.wantTunnel("up")
		e.finish()
	})
}

// R5.12.
func TestStartRemovesTemporaryFiles(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := switched(t, "1.2.3", nil)
		const suffix = ".tmp-0123456789abcdef"
		temps := []string{paths.EntryOf(e.roots.Data, ".state.json"+suffix), paths.EntryOf(e.roots.Program, ".x"+suffix)}
		for _, p := range temps {
			e.put(paths.File{Path: p, Mode: 0o600}, "x")
		}
		other := paths.File{Path: paths.EntryOf(e.roots.Data, ".x"), Mode: 0o600}
		e.put(other, "x")
		e.begin()
		for _, p := range temps {
			if _, err := e.fs.Lstat(p); err == nil {
				t.Errorf("%s is there", p)
			}
		}
		if _, err := e.fs.Lstat(other.Path); err != nil {
			t.Error(err)
		}
		e.wantWrites(2)
		e.finish()
	})
}

// stuckFS is a PrivFS that does not remove path.
type stuckFS struct {
	port.PrivFS
	path string
}

func (f stuckFS) Remove(path string) error {
	if path == f.path {
		return fs.ErrPermission
	}
	return f.PrivFS.Remove(path)
}

// R5.12: a temporary file that stays goes to the log alone.
func TestStartKeepsTemporaryFile(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := switched(t, "1.2.3", nil)
		temp := paths.EntryOf(e.roots.Data, ".state.json.tmp-0123456789abcdef")
		e.put(paths.File{Path: temp, Mode: 0o600}, "x")
		e.deps.FS = stuckFS{e.fs, temp}
		e.begin()
		e.wantTunnel("up")
		e.wantLogged("temporary_files_failed cause=permission_denied")
		e.finish()
	})
}

// The restart fails: the process ends with an error, for the service manager
// to start it again.
func TestSystemCannotRestart(t *testing.T) {
	roots := defaultRoots(t)
	e := newEnvAt(t, roots)
	h := e.systemHost(0, &observed{}, &logFile{})
	h.run = func(context.Context, Deps) error { return ErrRestart }
	h.restart = func() error { return errInjected }
	err := runOn(e.ctx, "1.2.3", h)
	wantCode(t, err, codes.InternalError, codes.ExitInternal)
	if !errors.Is(err, errInjected) {
		t.Errorf("%v", err)
	}
}

// R5.8: the daemon answers, takes its interface down, closes the log and
// releases the lock, and then restarts itself.
func TestSystemRestarts(t *testing.T) {
	roots := defaultRoots(t)
	bubble(t, func(t *testing.T) {
		e := newUpdating(t, newEnvAt(t, roots))
		e.current("1.2.3")
		e.publish("1.3.0")
		e.procs.Handler = func(context.Context, port.Cmd) (port.Result, error) { return reported(goodReport, 0)() }
		var events []string
		w := &logFile{}
		e.nc.OnReset = func(string) error { events = append(events, "reset"); return nil }
		lock := e.deps.Lock
		e.deps.Lock = releaseLock{lock, func() { events = append(events, "released") }}
		h := e.systemHost(0, &observed{}, w)
		h.restart = func() error {
			if e.lock.Held() || w.closed.Load() != 1 || len(e.nc.Interfaces) != 0 || e.open != 0 {
				t.Errorf("restarted with the lock held %v, the log closed %d times, interfaces %v", e.lock.Held(), w.closed.Load(), e.nc.Interfaces)
			}
			events = append(events, "restarted")
			return nil
		}
		ctx, cancel := context.WithCancel(e.ctx)
		e.cancel, e.result = cancel, make(chan error, 1)
		go func() { e.result <- runOn(ctx, "1.2.3", h) }()
		e.settle()
		e.do("check-update", "OK")
		e.do("apply-update", "OK")
		events = append(events, "answered")
		e.settle()
		e.pass(restartDelay)
		e.wantWrites(stagingWrites + switchingWrites)
		if err := e.returned(); err != nil {
			t.Errorf("%v", err)
		}
		// The first is that before the trial run.
		if want := []string{"reset", "answered", "reset", "released", "restarted"}; !slices.Equal(events, want) {
			t.Errorf("events %q, want %q", events, want)
		}
	})
	// A daemon that was asked to stop does not restart.
	bubble(t, func(t *testing.T) {
		e := staged(t, func(e *trialEnv) { e.current("1.2.3") })
		c := e.apply()
		e.g.open()
		c.want("OK")
		e.wantWrites(switchingWrites)
		e.finish()
	})
}
