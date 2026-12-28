package daemon

import (
	"context"
	"encoding/json"
	"io/fs"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/blue126/remotecc-client/internal/buildinfo"
	"github.com/blue126/remotecc-client/internal/core/bundle"
	"github.com/blue126/remotecc-client/internal/core/control"
	"github.com/blue126/remotecc-client/internal/core/paths"
	"github.com/blue126/remotecc-client/internal/core/state"
	"github.com/blue126/remotecc-client/internal/core/trust"
	"github.com/blue126/remotecc-client/internal/port"
	"github.com/blue126/remotecc-client/internal/port/fake"
	"github.com/blue126/remotecc-client/test/e2e/fakerelease"
)

// updateEnv is an env whose daemon has updates.
type updateEnv struct {
	*env
	web    *fake.Fetcher
	procs  *fake.ProcRunner
	signer fakerelease.Signer
	staged paths.StagedSet
	seen   int // requests that were looked at
}

// updating returns an env with updates, whose daemon does not run yet. No
// release is published.
func updating(t *testing.T) *updateEnv {
	t.Helper()
	return newUpdating(t, newEnv(t))
}

// newUpdating gives base updates.
func newUpdating(t *testing.T, base *env) *updateEnv {
	t.Helper()
	e := &updateEnv{env: base, web: &fake.Fetcher{}, procs: &fake.ProcRunner{}, signer: fakerelease.NewSigner(1, 1)}
	key, err := trust.ParsePublicKey(e.signer.Public())
	if err != nil {
		t.Fatal(err)
	}
	if e.deps.UpdateKeys, err = trust.NewReleaseKeys(key); err != nil {
		t.Fatal(err)
	}
	if e.staged, err = paths.Staged(e.roots); err != nil {
		t.Fatal(err)
	}
	e.deps.Fetcher, e.deps.Procs = e.web, e.procs
	e.env.updates = []string{e.files.AntiRollback.Path, e.staged.Dir, e.staged.Program.Path, e.staged.Manifest.Path, e.staged.Signature.Path}
	return e
}

func (e *updateEnv) publish(version string) fakerelease.Release {
	now := e.clock.Now()
	r := fakerelease.Release{Version: version, Issued: now.Add(-time.Hour), Expires: now.Add(180 * 24 * time.Hour), Program: []byte("program " + version)}
	e.web.Serve(r.Bodies(e.signer))
	return r
}

// let lets time go by in steps of a minute.
func (e *updateEnv) let(d time.Duration) {
	e.settle()
	for d > 0 {
		step := min(d, time.Minute)
		e.clock.Advance(step)
		d -= step
		e.settle()
	}
}

// wantChecks checks how many times the manifest was asked for since the last
// call.
func (e *updateEnv) wantChecks(want int) {
	e.t.Helper()
	e.settle()
	n, all := 0, e.web.Fetched()
	for _, r := range all[e.seen:] {
		if r.URL == fakerelease.ManifestURL {
			n++
		}
	}
	e.seen = len(all)
	if n != want {
		e.t.Errorf("%d checks, want %d", n, want)
	}
}

func (e *updateEnv) wantPending(want string) {
	e.t.Helper()
	var s control.StatusData
	if err := json.Unmarshal([]byte(e.status()), &s); err != nil {
		e.t.Fatal(err)
	}
	got := ""
	if s.PendingUpdate != nil {
		got = *s.PendingUpdate
	}
	if got != want {
		e.t.Errorf("pending_update %q, want %q", got, want)
	}
}

// down disconnects the tunnel, whose timers would only take time.
func (e *updateEnv) down() {
	e.t.Helper()
	e.do("down", "OK")
	e.log.reset()
}

// hold makes the download of the program of r wait at the gate returned.
func (e *updateEnv) hold(r fakerelease.Release) *gate {
	g := &gate{}
	g.close()
	e.web.OnFetch = func(ctx context.Context, req port.Request) error {
		if req.URL == r.ProgramURL() {
			return g.pass(ctx)
		}
		return nil
	}
	return g
}

// The writes of one update: the record, the directory and three files.
const stagingWrites = 5

// R4.1 and R4.2.
func TestAutomaticChecks(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := updating(t)
		e.begin()
		e.down()
		e.let(firstCheck - time.Second)
		e.wantChecks(0)
		e.let(time.Second)
		e.wantChecks(1)
		e.wantLog("update_check_failed update_fetch_failed") // there is no release
		for range 2 {
			e.let(checkInterval - time.Second)
			e.wantChecks(0)
			e.let(time.Second)
			e.wantChecks(1)
		}
		e.finish()
	})
	if firstCheck != 5*time.Minute || checkInterval != 6*time.Hour {
		t.Error("the times are not those of R4.1 and R4.2")
	}
}

// The waits go by the wall clock: timers stand still while the computer
// sleeps.
func TestAutomaticChecksAfterSleep(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := updating(t)
		e.begin()
		e.down()
		e.let(firstCheck)
		e.wantChecks(1)

		e.clock.Sleep(checkInterval)
		e.settle()
		e.wantChecks(0) // no timer has fired
		e.let(checkStep)
		e.wantChecks(1)
		// Once, and the next one is an interval later.
		e.let(checkInterval - time.Second)
		e.wantChecks(0)
		e.let(time.Second)
		e.wantChecks(1)

		// Set back by a day, it counts from when that is noticed.
		e.clock.Sleep(-24 * time.Hour)
		e.let(checkStep)
		e.wantChecks(0)
		e.let(checkInterval - time.Second)
		e.wantChecks(0)
		e.let(time.Second)
		e.wantChecks(1)
		e.finish()
	})
}

// R4.3 and R2.1: no requests while they are off, but for check-update.
func TestAutomaticChecksOff(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := updating(t)
		e.install(func(_ *bundle.Bundle, st *state.State) { st.AutoCheck = false })
		e.begin()
		e.down()
		e.publish("1.3.0")
		e.let(24 * time.Hour)
		if n := e.web.Calls(); n != 0 {
			t.Errorf("%d requests", n)
		}
		e.do("check-update", "OK")
		e.wantChecks(1)
		e.wantWrites(stagingWrites)
		e.wantPending("1.3.0")
		e.wantLog("update_checked", "update_staged")
		e.let(24 * time.Hour)
		e.wantChecks(0)
		e.finish()
	})
}

func TestAutomaticChecksSwitched(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := updating(t)
		e.begin()
		e.down()
		e.let(firstCheck)
		e.wantChecks(1)
		e.let(time.Hour)
		e.setAutoCheck(control.SwitchOff).want("OK")
		e.let(24 * time.Hour)
		e.wantChecks(0)
		e.setAutoCheck(control.SwitchOn).want("OK")
		e.let(firstCheck - time.Second)
		e.wantChecks(0)
		// On again changes nothing.
		e.setAutoCheck(control.SwitchOn).want("OK")
		e.let(time.Second)
		e.wantChecks(1)
		e.let(checkInterval - time.Second)
		e.wantChecks(0)
		e.let(time.Second)
		e.wantChecks(1)
		// Off and on again starts anew.
		e.setAutoCheck(control.SwitchOff).want("OK")
		e.setAutoCheck(control.SwitchOn).want("OK")
		e.let(firstCheck)
		e.wantChecks(1)
		e.let(checkInterval)
		e.wantChecks(1)
		e.wantWrites(4)
		e.finish()
	})
}

// Turned off during a download, that goes on.
func TestSwitchedOffDuringDownload(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := updating(t)
		r := e.publish("1.3.0")
		g := e.hold(r)
		e.begin()
		e.down()
		e.let(firstCheck)
		if g.waiting() != 1 {
			t.Fatal("no download")
		}
		e.setAutoCheck(control.SwitchOff).want("OK")
		g.open()
		e.wantPending("1.3.0")
		e.wantWrites(stagingWrites + 1)
		e.finish()
	})
}

// A development build and one without a Fetcher have no updates.
func TestNoUpdates(t *testing.T) {
	each(t, map[string]func(e *updateEnv){
		"development build": func(e *updateEnv) { e.deps.Version = buildinfo.DevVersion },
		"no Fetcher":        func(e *updateEnv) { e.deps.Fetcher = nil },
	}, func(t *testing.T, edit func(e *updateEnv)) {
		e := updating(t)
		e.publish("1.3.0")
		edit(e)
		e.env.updates = nil // not even read
		e.begin()
		e.do("check-update", "COMMAND_REJECTED")
		e.do("apply-update", "COMMAND_REJECTED")
		e.down()
		e.let(24 * time.Hour)
		if n := e.web.Calls(); n != 0 {
			t.Errorf("%d requests", n)
		}
		e.wantWrites(0)
		e.finish()
	})
}

// R2.2: the answer is the result of the check.
func TestCheckUpdateResults(t *testing.T) {
	each(t, map[string]struct {
		edit   func(e *updateEnv, r fakerelease.Release)
		code   string
		writes int
		log    string
	}{
		"up to date":     {func(e *updateEnv, _ fakerelease.Release) { e.publish("1.2.3") }, "OK", 1, "update_checked"},
		"no such file":   {func(e *updateEnv, _ fakerelease.Release) { e.web.Err = port.ErrHTTPStatus }, "UPDATE_FETCH_FAILED", 0, "update_check_failed update_fetch_failed cause=http_status"},
		"other redirect": {func(e *updateEnv, _ fakerelease.Release) { e.web.Err = port.ErrRedirect }, "UPDATE_FETCH_FAILED", 0, "update_check_failed update_fetch_failed cause=redirect_refused"},
		"signature": {func(e *updateEnv, r fakerelease.Release) { e.web.Serve(r.Bodies(fakerelease.NewSigner(1, 2))) },
			"UPDATE_SIGNATURE_INVALID", 0, "update_check_failed update_signature_invalid"},
		"too large": {func(e *updateEnv, r fakerelease.Release) {
			e.web.Serve(map[string][]byte{r.ProgramURL(): append(slices.Clone(r.Program), 'x')})
		}, "UPDATE_TOO_LARGE", 1, "update_check_failed update_too_large cause=too_large"},
		"record": {func(e *updateEnv, _ fakerelease.Release) {
			e.fs.FailWrite(e.files.AntiRollback.Path, fs.ErrPermission, false)
		}, "INTERNAL_ERROR", 1, "update_check_failed internal_error cause=permission_denied"},
	}, func(t *testing.T, tc struct {
		edit   func(e *updateEnv, r fakerelease.Release)
		code   string
		writes int
		log    string
	}) {
		e := updating(t)
		tc.edit(e, e.publish("1.3.0"))
		e.begin()
		e.down()
		e.do("check-update", tc.code)
		e.wantWrites(tc.writes)
		e.wantLog(tc.log)
		e.wantPending("")
		e.finish()
	})
}

// R2.3; and neither the tunnel nor other commands wait for a check.
func TestCheckUpdateBusy(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := updating(t)
		g := e.hold(e.publish("1.3.0"))
		e.begin()
		first := e.send("check-update")
		first.want("")
		requests := e.web.Calls()
		e.do("check-update", "UPDATE_BUSY")
		// The automatic check is skipped, and the next one is not.
		e.let(firstCheck)
		if n := e.web.Calls(); n != requests {
			t.Errorf("%d requests, want %d", n, requests)
		}
		e.wantPending("")
		e.do("down", "OK")
		e.handshake = e.clock.Now()
		e.do("up", "OK")
		first.want("")
		g.open()
		first.want("OK")
		e.wantPending("1.3.0")
		e.wantWrites(stagingWrites)
		e.do("down", "OK")
		e.wantChecks(1)
		e.let(checkInterval)
		e.wantChecks(1)
		e.finish()
	})
}

// heldFS is a PrivFS whose ReadDir of dir waits at a gate.
type heldFS struct {
	port.PrivFS
	dir  string
	gate gate
}

func (f *heldFS) ReadDir(path string) ([]fs.DirEntry, error) {
	if path == f.dir {
		_ = f.gate.pass(context.Background())
	}
	return f.PrivFS.ReadDir(path)
}

// R2.3: staged/ has to be checked before anything else, while the tunnel
// connects.
func TestCheckUpdateWhileLoading(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := updating(t)
		held := &heldFS{PrivFS: e.fs, dir: e.staged.Dir}
		held.gate.close()
		e.deps.FS = held
		e.publish("1.3.0")
		e.begin()
		e.wantTunnel("up")
		e.do("check-update", "UPDATE_BUSY")
		e.wantChecks(0)
		held.gate.open()
		e.do("check-update", "OK")
		e.wantWrites(stagingWrites)
		e.finish()
	})
}

// A request ends after 10 minutes; the download goes on.
func TestCheckUpdateOutlivesRequest(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := updating(t)
		e.install(func(_ *bundle.Bundle, st *state.State) { st.AutoCheck = false })
		g := e.hold(e.publish("1.3.0"))
		e.begin()
		e.down()
		c := e.send("check-update")
		e.let(10*time.Minute - time.Second)
		c.want("")
		e.let(time.Second)
		c.want("UPDATE_BUSY")
		e.wantPending("")
		g.open()
		e.wantPending("1.3.0")
		e.wantWrites(stagingWrites)
		e.finish()
	})
}

// The end of the daemon ends a download, and leaves nothing.
func TestStopDuringDownload(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := updating(t)
		g := e.hold(e.publish("1.3.0"))
		e.begin()
		e.down()
		c := e.send("check-update")
		if g.waiting() != 1 {
			t.Fatal("no download")
		}
		e.wantWrites(1) // the record
		e.finish()      // at once
		c.wantAbort("UPDATE_FETCH_FAILED")
		e.log.want(t, "daemon_stopped requested")
		if entries, err := e.fs.ReadDir(e.staged.Dir); err == nil && len(entries) != 0 {
			t.Errorf("left %v", entries)
		}
	})
}

// R4.15 and R4.19: a pending update is there again after a restart, and one
// that is not good any more is removed.
func TestRestartWithPendingUpdate(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := updating(t)
		e.publish("1.3.0")
		e.begin()
		e.do("check-update", "OK")
		e.wantWrites(stagingWrites)
		e.finish()

		restart := func() {
			e.lis, e.ended = &fake.ControlListener{}, false
			e.deps.Control = e.lis
			e.log.reset()
			e.begin()
			e.down()
		}
		requests := e.web.Calls()
		restart()
		e.wantPending("1.3.0")
		e.wantWrites(0)
		e.finish()

		e.put(e.staged.Program, "program 1.3.1")
		restart()
		e.wantPending("")
		e.wantWrites(3)
		e.finish()
		if n := e.web.Calls(); n != requests {
			t.Errorf("%d requests", n-requests)
		}
	})
}

// The log says why staged/ was cleared.
func TestLogOfDiscardedUpdate(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := updating(t)
		if err := e.fs.MkdirAll(e.staged.Dir, 0o755); err != nil {
			t.Fatal(err)
		}
		e.own++
		e.put(e.staged.Program, "x")
		e.begin()
		e.wantWrites(1)
		if lines := e.log.lines(); !slices.ContainsFunc(lines, func(l string) bool {
			return strings.HasPrefix(l, "update_discarded update_hash_mismatch cause=not_found")
		}) {
			t.Errorf("log: %q", lines)
		}
		e.finish()
	})
}

// R4.20: a pending update waits. Nothing is written, and current stays.
func TestPendingUpdateWaits(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no current on Windows")
	}
	bubble(t, func(t *testing.T) {
		e := updating(t)
		link, target, err := paths.CurrentLink(e.roots, "1.2.3")
		if err != nil {
			t.Fatal(err)
		}
		dir, _ := paths.VersionDir(e.roots, "1.2.3")
		if err := e.fs.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := e.fs.SymlinkAtomic(target, link); err != nil {
			t.Fatal(err)
		}
		e.own += 2
		e.publish("1.3.0")
		e.begin()
		e.down()
		e.let(firstCheck)
		e.wantPending("1.3.0")
		e.wantWrites(stagingWrites)
		e.wantChecks(1)
		requests := e.web.Calls()
		e.let(7 * 24 * time.Hour)
		e.wantChecks(28)
		if n := e.web.Calls() - requests; n != 2*28 { // no program
			t.Errorf("%d requests", n)
		}
		e.wantWrites(0)
		e.wantPending("1.3.0")
		if got, err := e.fs.Readlink(link); err != nil || got != target {
			t.Errorf("current -> %q, %v", got, err)
		}
		e.finish()
	})
}
