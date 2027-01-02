package update

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/blue126/remotecc-client/internal/core/codes"
	"github.com/blue126/remotecc-client/internal/core/paths"
	"github.com/blue126/remotecc-client/internal/core/state"
	"github.com/blue126/remotecc-client/internal/port"
	"github.com/blue126/remotecc-client/internal/port/fake"
)

const (
	oldVersion = "1.2.3"
	newVersion = "1.3.0"
)

func trying(starts int) *state.Switch {
	return &state.Switch{Phase: state.SwitchTrying, From: oldVersion, To: newVersion, Starts: starts}
}

func returned(starts int) *state.Switch {
	s := trying(starts)
	s.Phase = state.SwitchReturned
	return s
}

// installed gives b a state.json with the record sw, and versions/ with both
// versions, of which current points at running.
func (b *bench) installed(running string, sw *state.Switch) {
	b.t.Helper()
	files, err := paths.StateFiles(b.roots)
	if err != nil {
		b.t.Fatal(err)
	}
	b.put(files.State, `{"schema_version":1,"route":"x","auto_check":true,"employee":{"kind":"uid","value":"501"},"employee_state_dir":"/e","later":1}`)
	b.program(oldVersion)
	b.program(newVersion)
	b.current(running)
	if err := b.cfg.Store.SetSwitch(sw); err != nil {
		b.t.Fatal(err)
	}
	b.cfg.Current = running
	b.restart("")
}

// passing returns a bench on which newVersion waits, and oldVersion runs.
func passing(t *testing.T) *bench {
	t.Helper()
	b := staging(t, release(newVersion))
	b.installed(oldVersion, nil)
	// The program comes with the switch.
	bin := b.binary(newVersion).Path
	if err := errors.Join(b.fs.Remove(bin), b.fs.Remove(path.Dir(bin))); err != nil {
		t.Fatal(err)
	}
	return b
}

func passed(context.Context, string, string) error { return nil }

func (b *bench) switchRecord() *state.Switch {
	b.t.Helper()
	st, err := b.cfg.Store.State()
	if err != nil {
		b.t.Fatal(err)
	}
	return st.Switch
}

func (b *bench) wantRecord(want *state.Switch) {
	b.t.Helper()
	got := b.switchRecord()
	if (got == nil) != (want == nil) || got != nil && *got != *want {
		b.t.Errorf("record %+v, want %+v", got, want)
	}
}

// running returns the version current points at, whose program has to be
// there, and complete.
func (b *bench) running() string {
	b.t.Helper()
	link, _, err := paths.CurrentLink(b.roots, oldVersion)
	if err != nil {
		b.t.Fatal(err)
	}
	target, err := b.fs.Readlink(link)
	if err != nil {
		b.t.Fatal(err)
	}
	v, ok := paths.LinkVersion(b.roots, target)
	if !ok || b.raw(b.binary(v).Path) != "program "+v {
		b.t.Errorf("current -> %s", target)
	}
	return v
}

func (b *bench) wantRunning(want string) {
	b.t.Helper()
	if got := b.running(); got != want {
		b.t.Errorf("current is %s, want %s", got, want)
	}
}

func (b *bench) versions() []string {
	b.t.Helper()
	dir, err := paths.VersionsDir(b.roots)
	if err != nil {
		b.t.Fatal(err)
	}
	entries, err := b.fs.ReadDir(dir)
	if err != nil {
		b.t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		out = append(out, e.Name())
	}
	return out
}

func (b *bench) resume(want Duty) {
	b.t.Helper()
	got, err := b.u.Resume(b.switchRecord())
	if got != want || err != nil {
		b.t.Errorf("Resume: %v, %v, want %v", got, err, want)
	}
}

func (b *bench) link() string {
	b.t.Helper()
	link, _, err := paths.CurrentLink(b.roots, oldVersion)
	if err != nil {
		b.t.Fatal(err)
	}
	return link
}

func (b *bench) stateFile() string {
	files, _ := paths.StateFiles(b.roots)
	return files.State.Path
}

// R5.7 and R5.10.
func TestApplySwitches(t *testing.T) {
	b := passing(t)
	before := len(b.fs.Writes())
	b.apply("", passed)
	var got []string
	for _, w := range b.fs.Writes()[before:] {
		got = append(got, w.Op+" "+w.Path)
	}
	manifest, signature := paths.ReleaseFiles(b.binary(newVersion).Path)
	want := []string{
		"MkdirAll " + path.Dir(b.binary(newVersion).Path),
		"WriteFileAtomic " + manifest.Path, "WriteFileAtomic " + signature.Path, "WriteFileAtomic " + b.binary(newVersion).Path,
		"WriteFileAtomic " + b.stateFile(), "SymlinkAtomic " + b.link(),
		"Remove " + b.files.Signature.Path, "Remove " + b.files.Program.Path, "Remove " + b.files.Manifest.Path,
	}
	slices.Sort(got[7:])
	slices.Sort(want[7:])
	if !slices.Equal(got, want) {
		t.Errorf("writes %q\nwant %q", got, want)
	}
	if info, err := b.fs.Lstat(b.binary(newVersion).Path); err != nil || info.Mode() != paths.ProgramMode {
		t.Errorf("%v, %v", info, err)
	}
	for _, f := range []paths.File{manifest, signature} {
		if info, err := b.fs.Lstat(f.Path); err != nil || info.Mode() != 0o644 {
			t.Errorf("%s: %v, %v", f.Path, info, err)
		}
	}
	b.wantRunning(newVersion)
	b.wantVerified(newVersion)
	b.wantRecord(trying(0))
	b.wantNothing()
	b.check(codes.UpdateBusy)
	b.apply(codes.UpdateBusy, passed)
}

// wantVerified checks that install, run from the directory of version, accepts
// the files that the switch left there.
func (b *bench) wantVerified(version string) {
	b.t.Helper()
	bin := b.binary(version).Path
	manifest, signature := paths.ReleaseFiles(bin)
	if _, err := VerifyProgram(b.cfg.Keys, []byte(b.raw(manifest.Path)), []byte(b.raw(signature.Path)), version, b.cfg.OS, b.cfg.Arch,
		func(limit int64) ([]byte, error) { return b.fs.ReadRegular(bin, limit) }); err != nil {
		b.t.Errorf("%s: %v", version, err)
	}
}

// R5.9: this version stays, and the update waits.
func TestApplyCannotSwitch(t *testing.T) {
	releaseFiles := func(b *bench) (manifest, signature string) {
		m, s := paths.ReleaseFiles(b.binary(newVersion).Path)
		return m.Path, s.Path
	}
	for name, edit := range map[string]func(b *bench){
		"manifest":           func(b *bench) { m, _ := releaseFiles(b); b.fs.FailWrite(m, errInjected, false) },
		"manifest, replaced": func(b *bench) { m, _ := releaseFiles(b); b.fs.FailWrite(m, errInjected, true) },
		"signature":          func(b *bench) { _, s := releaseFiles(b); b.fs.FailWrite(s, errInjected, false) },
		"program":            func(b *bench) { b.fs.FailWrite(b.binary(newVersion).Path, errInjected, false) },
		"program, replaced":  func(b *bench) { b.fs.FailWrite(b.binary(newVersion).Path, errInjected, true) },
		"record":             func(b *bench) { b.fs.FailWrite(b.stateFile(), errInjected, false) },
		"link":               func(b *bench) { b.fs.FailWrite(b.link(), errInjected, false) },
		"other version runs": func(b *bench) { b.program("1.2.2"); b.current("1.2.2") },
		"no current":         func(b *bench) { _ = b.fs.Remove(b.link()) },
	} {
		t.Run(name, func(t *testing.T) {
			b := passing(t)
			edit(b)
			target, _ := b.fs.Readlink(b.link())
			b.apply(codes.InternalError, passed)
			b.wantStaged(release(newVersion))
			b.wantRecord(nil)
			b.wantRejected()
			if now, _ := b.fs.Readlink(b.link()); now != target {
				t.Errorf("current -> %s, was %s", now, target)
			}
			b.publish(release(newVersion))
			b.check("") // not busy
		})
	}
	// The program changed during the trial run.
	b := passing(t)
	b.apply(codes.InternalError, func(context.Context, string, string) error {
		b.put(b.files.Program, "program 1.3.1")
		return nil
	})
	b.wantRunning(oldVersion)
	b.wantRecord(nil)
	if got := b.versions(); !slices.Equal(got, []string{oldVersion}) {
		t.Errorf("versions/ holds %q", got)
	}
	// The write of the record failed, but it is there: it goes again.
	b = passing(t)
	b.cfg.FS = &onceFS{PrivFS: b.fs, path: b.stateFile()}
	b.reopen()
	b.apply(codes.InternalError, passed)
	b.wantRunning(oldVersion)
	b.wantRecord(nil)
}

// reopen makes a new Store and Updater, with the FS of cfg.
func (b *bench) reopen() {
	b.t.Helper()
	store, err := state.New(b.cfg.FS, b.roots)
	if err != nil {
		b.t.Fatal(err)
	}
	b.cfg.Store = store
	b.restart("")
}

// onceFS reports an error for the first write of a file, which takes place.
type onceFS struct {
	port.PrivFS
	path string
	done bool
}

func (f *onceFS) WriteFileAtomic(path string, data []byte, perm fs.FileMode) error {
	err := f.PrivFS.WriteFileAtomic(path, data, perm)
	if path == f.path && !f.done {
		f.done = true
		return errInjected
	}
	return err
}

// R5.9: current has changed although the write reports an error, and staged/
// cannot be cleared.
func TestApplySwitchesDespiteErrors(t *testing.T) {
	b := passing(t)
	b.fs.FailWrite(b.link(), errInjected, true)
	b.apply("", passed)
	b.wantRunning(newVersion)
	b.wantRecord(trying(0))

	b = passing(t)
	b.cfg.FS = stuckFS{b.fs}
	b.restart("")
	b.apply("", passed)
	b.wantRunning(newVersion)
	if v := b.u.Pending(); v != "" {
		t.Errorf("pending %q", v)
	}
	b.apply(codes.UpdateBusy, passed)
}

// Nothing is written once the daemon ends.
func TestSwitchIsCancelled(t *testing.T) {
	b := passing(t)
	before := len(b.fs.Writes())
	ctx, cancel := context.WithCancel(t.Context())
	err := b.u.Apply(ctx, func(context.Context, string, string) error { cancel(); return nil })
	if codeOf(t, err) != codes.InternalError || !errors.Is(err, context.Canceled) || len(b.fs.Writes()) != before {
		t.Errorf("%v, %d writes", err, len(b.fs.Writes())-before)
	}
	b.wantStaged(release(newVersion))
}

// crashFS stops the machine after some writes: no later one takes place.
type crashFS struct {
	port.PrivFS
	left int
}

var errCrashed = errors.New("crashed")

func (f *crashFS) write(op func() error) error {
	if f.left <= 0 {
		return errCrashed
	}
	f.left--
	return op()
}

func (f *crashFS) WriteFileAtomic(path string, data []byte, perm fs.FileMode) error {
	return f.write(func() error { return f.PrivFS.WriteFileAtomic(path, data, perm) })
}
func (f *crashFS) MkdirAll(path string, perm fs.FileMode) error {
	return f.write(func() error { return f.PrivFS.MkdirAll(path, perm) })
}
func (f *crashFS) Remove(path string) error {
	return f.write(func() error { return f.PrivFS.Remove(path) })
}
func (f *crashFS) SymlinkAtomic(target, path string) error {
	return f.write(func() error { return f.PrivFS.SymlinkAtomic(target, path) })
}

// crash runs f on a machine that stops after n writes, and starts it again as
// the version current points at. It reports whether f was over before.
func (b *bench) crash(n int, f func()) bool {
	b.t.Helper()
	real, stopped := b.fs, &crashFS{PrivFS: b.fs, left: n}
	b.cfg.FS = stopped
	b.u.cfg.FS = stopped
	store, err := state.New(stopped, b.roots)
	if err != nil {
		b.t.Fatal(err)
	}
	b.u.cfg.Store = store
	f()
	b.cfg.FS, b.cfg.Current = real, b.running()
	u, err := NewUpdater(b.cfg)
	if err != nil {
		b.t.Fatal(err)
	}
	b.u = u
	return stopped.left > 0
}

// R5.11: a crash after any write of a switch.
func TestCrashDuringSwitch(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no current on Windows")
	}
	over := false
	for n := 0; !over; n++ {
		if n > 20 {
			t.Fatal("it does not end")
		}
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			b := passing(t)
			over = b.crash(n, func() { _ = b.u.Apply(t.Context(), passed) })
			// The directory, its three files and the record come before current.
			if n < 6 {
				b.wantRunning(oldVersion)
				b.resume(DutyNone)
				b.wantRecord(nil)
				if err := b.u.Load(); err != nil {
					t.Error(err)
				}
				b.wantStaged(release(newVersion))
				b.apply("", passed) // and again
				b.wantRunning(newVersion)
				b.wantVerified(newVersion)
				return
			}
			b.wantRunning(newVersion)
			b.wantVerified(newVersion)
			b.resume(DutyCheck)
			b.wantRecord(trying(1))
			if err := b.u.Load(); err != nil && !errors.Is(err, ErrNotNeeded) && codeOf(t, err) != codes.UpdateHashMismatch {
				t.Error(err)
			}
			b.wantNothing()
		})
	}
}

// R5.11: a crash after any write of a return.
func TestCrashDuringReturn(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no current on Windows")
	}
	over := false
	for n := 0; !over; n++ {
		if n > 20 {
			t.Fatal("it does not end")
		}
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			b := checking(t)
			over = b.crash(n, func() { _, _ = b.u.Return(true) })
			switch n {
			case 0:
				b.wantRunning(newVersion)
				b.resume(DutyCheck) // anew
				b.wantRecord(trying(2))
				return
			case 1:
				b.wantRunning(newVersion)
				b.resume(DutyReturn)
				if restart, err := b.u.Return(false); !restart || err != nil {
					t.Errorf("Return: %v, %v", restart, err)
				}
				b.cfg.Current = oldVersion
				b.restart("")
			}
			b.wantRunning(oldVersion)
			b.resume(DutyNone) // the network had changed
			want := returned(1)
			want.Upset = true
			b.wantRecord(want)
			if !b.u.RolledBack() {
				t.Error("not rolled back")
			}
		})
	}
}

// What the record and the running version make of a start.
func TestResume(t *testing.T) {
	judged, upset := returned(1), returned(1)
	judged.Judged, upset.Upset = true, true
	other := &state.Switch{Phase: state.SwitchTrying, From: "1.0.0", To: "1.1.0"}
	otherBack := &state.Switch{Phase: state.SwitchReturned, From: "1.0.0", To: "1.1.0"}
	for name, tc := range map[string]struct {
		running    string
		before     *state.Switch
		duty       Duty
		after      *state.Switch
		rolledBack bool
	}{
		"no record":                 {oldVersion, nil, DutyNone, nil, false},
		"current did not change":    {oldVersion, trying(0), DutyNone, nil, false},
		"first start":               {newVersion, trying(0), DutyCheck, trying(1), false},
		"third start":               {newVersion, trying(2), DutyCheck, trying(3), false},
		"fourth start":              {newVersion, trying(3), DutyReturn, trying(3), false},
		"fifth start":               {newVersion, trying(9), DutyReturn, trying(9), false},
		"return was interrupted":    {newVersion, returned(1), DutyReturn, returned(1), false},
		"returned":                  {oldVersion, returned(1), DutyJudge, judged, true},
		"judged":                    {oldVersion, judged, DutyNone, judged, true},
		"returned, network changed": {oldVersion, upset, DutyNone, upset, true},
		"other versions":            {oldVersion, other, DutyNone, nil, false},
		"other versions, returned":  {oldVersion, otherBack, DutyNone, nil, false},
	} {
		t.Run(name, func(t *testing.T) {
			b := newBench(t)
			b.installed(tc.running, tc.before)
			b.resume(tc.duty)
			b.wantRecord(tc.after)
			if got := b.u.RolledBack(); got != tc.rolledBack {
				t.Errorf("rolled back: %v", got)
			}
			want := codes.UpdateFetchFailed // there is no release
			if tc.duty != DutyNone {
				want = codes.UpdateBusy
			}
			b.check(want)
			b.wantRunning(tc.running)
		})
	}

	// The record cannot be written: a start counts all the same, and a
	// judgement that could happen twice does not happen.
	for _, tc := range []struct {
		running string
		before  *state.Switch
		duty    Duty
	}{{newVersion, trying(0), DutyCheck}, {oldVersion, returned(1), DutyNone}, {oldVersion, trying(0), DutyNone}} {
		b := newBench(t)
		b.installed(tc.running, tc.before)
		b.fs.FailWrite(b.stateFile(), errInjected, false)
		if duty, err := b.u.Resume(b.switchRecord()); duty != tc.duty || !errors.Is(err, errInjected) {
			t.Errorf("%s with %+v: %v, %v", tc.running, tc.before, duty, err)
		}
	}
}

// checking returns a bench on which newVersion checks itself.
func checking(t *testing.T) *bench {
	t.Helper()
	b := newBench(t)
	b.installed(newVersion, trying(0))
	b.resume(DutyCheck)
	return b
}

// R6.9 and R6.12.
func TestSelfCheckEnds(t *testing.T) {
	b := checking(t)
	b.program("1.0.0")
	b.program("1.4.0")
	if err := b.u.Pass(); err != nil {
		t.Error(err)
	}
	b.wantRecord(nil)
	if got := b.versions(); !slices.Equal(got, []string{oldVersion, newVersion}) {
		t.Errorf("versions/ holds %q", got)
	}
	b.wantRunning(newVersion)
	b.check(codes.UpdateFetchFailed)

	b = checking(t)
	b.program("1.0.0")
	if err := b.u.Stay(); err != nil {
		t.Error(err)
	}
	b.wantRecord(nil)
	if got := b.versions(); len(got) != 3 {
		t.Errorf("versions/ holds %q", got)
	}
	b.check(codes.UpdateFetchFailed)

	// What cannot be removed is reported, and that is all.
	b = checking(t)
	b.program("1.0.0")
	b.u.cfg.FS = stuckFS{b.fs}
	b.fs.FailWrite(b.stateFile(), fs.ErrPermission, false)
	if err := b.u.Pass(); !errors.Is(err, errInjected) || !errors.Is(err, fs.ErrPermission) {
		t.Errorf("%v", err)
	}
	b.check(codes.UpdateFetchFailed)
}

// A daemon that is asked to end takes back its start, but only during the
// self-check.
func TestInterrupted(t *testing.T) {
	b := checking(t)
	if err := b.u.Interrupted(); err != nil {
		t.Error(err)
	}
	b.wantRecord(trying(0))

	b = checking(t)
	b.fs.FailWrite(b.stateFile(), errInjected, false)
	if err := b.u.Interrupted(); !errors.Is(err, errInjected) {
		t.Errorf("%v", err)
	}

	for name, end := range map[string]func(b *bench){
		"passed":   func(b *bench) { _ = b.u.Pass() },
		"stayed":   func(b *bench) { _ = b.u.Stay() },
		"returned": func(b *bench) { _, _ = b.u.Return(false) },
	} {
		b := checking(t)
		end(b)
		want := b.switchRecord()
		if err := b.u.Interrupted(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		b.wantRecord(want)
	}
}

// R6.10.
func TestReturn(t *testing.T) {
	b := checking(t)
	if restart, err := b.u.Return(false); !restart || err != nil {
		t.Errorf("%v, %v", restart, err)
	}
	b.wantRunning(oldVersion)
	b.wantRecord(returned(1))
	b.check(codes.UpdateBusy) // until it restarts

	// The record cannot be written.
	b = checking(t)
	b.fs.FailWrite(b.stateFile(), errInjected, false)
	if restart, err := b.u.Return(false); !restart || !errors.Is(err, errInjected) {
		t.Errorf("%v, %v", restart, err)
	}
	b.wantRunning(oldVersion)
	b.wantRecord(trying(1))

	// current has changed all the same.
	b = checking(t)
	b.fs.FailWrite(b.link(), errInjected, true)
	if restart, err := b.u.Return(false); !restart || err != nil {
		t.Errorf("%v, %v", restart, err)
	}

	for name, edit := range map[string]func(b *bench){
		"link cannot change":  func(b *bench) { b.fs.FailWrite(b.link(), errInjected, false) },
		"no previous version": func(b *bench) { _ = b.fs.Remove(b.binary(oldVersion).Path) },
		"previous is a link": func(b *bench) {
			_ = b.fs.Remove(b.binary(oldVersion).Path)
			_ = b.fs.Symlink("/x", b.binary(oldVersion).Path)
		},
	} {
		b := checking(t)
		edit(b)
		if restart, err := b.u.Return(false); restart || err == nil {
			t.Errorf("%s: %v, %v", name, restart, err)
		}
		b.wantRunning(newVersion)
		b.wantRecord(nil)
		b.check(codes.UpdateFetchFailed) // it goes on
	}
}

// R6.13.
func TestJudgement(t *testing.T) {
	judging := func() *bench {
		b := newBench(t)
		b.installed(oldVersion, returned(1))
		b.resume(DutyJudge)
		return b
	}
	blame := func(b *bench, want bool) {
		t.Helper()
		if rejected, err := b.u.Blame(); rejected != want || err != nil {
			t.Errorf("%v, %v", rejected, err)
		}
	}
	r := release(newVersion)
	// The first time it is offered again.
	b := judging()
	blame(b, false)
	b.wantRejected()
	b.wantFailed(newVersion)
	if !b.u.RolledBack() {
		t.Error("not rolled back any more")
	}
	b.publish(r)
	b.check("")
	b.wantStaged(r)
	if b.u.RolledBack() {
		t.Error("still rolled back")
	}

	// The second time it is not.
	b = judging()
	b.failedOnce(newVersion)
	blame(b, true)
	b.wantRejected(newVersion)
	b.publish(r)
	b.check("")
	b.wantNothing()
	if !b.u.RolledBack() {
		t.Error("not rolled back any more")
	}

	b = judging()
	b.u.Acquit()
	b.wantRejected()
	b.publish(r)
	b.check("")
	b.wantStaged(r)
	// R6.14: it does not show again.
	if b.u.RolledBack() {
		t.Error("still rolled back")
	}
	b.wantRecord(nil)

	// One that started too often is rejected at once.
	// The last one that checks itself may still have met an outage.
	for starts, duty := range map[int]Duty{maxStarts - 2: DutyCheck, maxStarts - 1: DutyReturn} {
		b = newBench(t)
		b.installed(newVersion, trying(starts))
		b.resume(duty)
		if restart, err := b.u.Return(false); !restart || err != nil {
			t.Errorf("%v, %v", restart, err)
		}
		b.wantRecord(returned(starts + 1))
		b.cfg.Current = oldVersion
		b.restart("")
		b.resume(DutyJudge)
		blame(b, duty == DutyReturn)
	}

	b = judging()
	b.fs.FailWrite(b.record.Path, errInjected, false)
	if rejected, err := b.u.Blame(); rejected || !errors.Is(err, errInjected) {
		t.Errorf("%v, %v", rejected, err)
	}
	b.wantRejected()
	b.publish(r)
	b.check(codes.InternalError) // the record of versions

	// It still waits, as after a crash right after the switch.
	b = staging(t, r)
	b.failedOnce(newVersion)
	b.installed(oldVersion, returned(1))
	u, err := NewUpdater(b.cfg)
	if err != nil {
		t.Fatal(err)
	}
	b.u = u
	b.resume(DutyJudge)
	if err := u.Load(); err != nil {
		t.Error(err)
	}
	b.wantStaged(r)
	judged := returned(1)
	judged.Judged = true
	b.wantRecord(judged)
	if u.RolledBack() {
		t.Error("rolled back while an update waits")
	}
	blame(b, true)
	b.wantNothing()
	b.wantRecord(judged)
	if !u.RolledBack() {
		t.Error("not rolled back after the verdict")
	}
}

// top is the root of an absolute path on this system.
var top = map[bool]string{true: `C:\`, false: "/"}[runtime.GOOS == "windows"]

func TestTrimVersions(t *testing.T) {
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	versions := top + "p/versions"
	f := fake.NewPrivFS()
	for _, v := range []string{"0.8.0", "0.9.0", "1.0.0"} {
		must(f.MkdirAll(versions+"/"+v, 0o755))
		must(f.WriteFileAtomic(versions+"/"+v+"/remotecc", []byte("x"), 0o755))
	}
	must(f.MkdirAll(versions+"/0.7.0/nested", 0o755))
	must(f.WriteFileAtomic(versions+"/stray", []byte("x"), 0o600))
	failed := TrimVersions(f, versions, "1.0.0", "0.9.0")
	entries, err := f.ReadDir(versions)
	must(err)
	var left []string
	for _, e := range entries {
		left = append(left, e.Name())
	}
	if !slices.Equal(left, []string{"0.7.0", "0.9.0", "1.0.0"}) {
		t.Errorf("versions %q", left)
	}
	if len(failed) != 1 || failed[0].Error() != "cannot remove the old version "+paths.EntryOf(versions, "0.7.0")+": holds the directory nested" {
		t.Errorf("%q", failed)
	}
	if failed := TrimVersions(f, top+"p/missing", "1.0.0", ""); len(failed) != 1 || !strings.HasPrefix(failed[0].Error(), "cannot list "+top+"p/missing to remove old versions: ") {
		t.Errorf("missing versions/: %q", failed)
	}
}

// R5.12.
func TestRemoveTemps(t *testing.T) {
	const suffix = ".tmp-0123456789abcdef"
	for _, roots := range []paths.Roots{{Program: top + "p", Data: top + "d"}, {Program: top + "p", Data: top + "p"}} {
		f := fake.NewPrivFS()
		must := func(err error) {
			t.Helper()
			if err != nil {
				t.Fatal(err)
			}
		}
		must(RemoveTemps(f, roots)) // there is nothing yet
		var keep, temps []string
		for _, dir := range slices.Compact([]string{roots.Program, roots.Data}) {
			keep = append(keep, dir+"/state.json", dir+"/.hidden", dir+"/.x.tmp-1", dir+"/logs/.daemon.log"+suffix)
			temps = append(temps, dir+"/.state.json"+suffix, dir+"/.wg.key"+suffix)
		}
		keep = append(keep, top+"p/versions/1.2.3/remotecc", top+"p/staged/.remotecc"+suffix, top+"p/other/.remotecc"+suffix)
		temps = append(temps, top+"p/versions/1.2.3/.remotecc"+suffix, top+"p/versions/1.3.0/.remotecc"+suffix)
		for _, p := range slices.Concat(keep, temps) {
			must(f.MkdirAll(path.Dir(p), 0o755))
			must(f.WriteFileAtomic(p, []byte("x"), 0o600))
		}
		must(f.MkdirAll(top+"p/.dir"+suffix, 0o755))
		must(f.Symlink("versions/1.2.3", top+"p/.current"+suffix))
		must(RemoveTemps(f, roots))
		for _, p := range append(temps, top+"p/.current"+suffix) {
			if _, err := f.Lstat(p); !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("%s: %v", p, err)
			}
		}
		for _, p := range append(keep, top+"p/.dir"+suffix) {
			if _, err := f.Lstat(p); err != nil {
				t.Errorf("%s: %v", p, err)
			}
		}
		must(f.WriteFileAtomic(temps[0], []byte("x"), 0o600))
		if err := RemoveTemps(stuckFS{f}, roots); !errors.Is(err, errInjected) {
			t.Errorf("%v", err)
		}
	}
}
