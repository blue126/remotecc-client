package install

import (
	"errors"
	"io/fs"
	"path"
	"slices"
	"strings"
	"testing"
	"unicode"

	"github.com/blue126/remotecc-client/internal/buildinfo"
	"github.com/blue126/remotecc-client/internal/core/codes"
	"github.com/blue126/remotecc-client/internal/core/paths"
	"github.com/blue126/remotecc-client/internal/core/state"
	"github.com/blue126/remotecc-client/internal/port"
	"github.com/blue126/remotecc-client/internal/port/fake"
)

// bundleKey is wg.key of ok-base.
func bundleKey(t *testing.T) []byte {
	t.Helper()
	b, err := VerifyBundle(readVector(t, "ok-base"))
	if err != nil {
		t.Fatal(err)
	}
	return b.Root.WGKeyFile.Reveal()
}

// wantPrepared checks the install directory after a successful install of
// ok-base as version.
func wantPrepared(t *testing.T, e *testEnv, version string) {
	t.Helper()
	bin := root + "/versions/" + version + "/remotecc"
	if e.read(bin) != program {
		t.Errorf("%s is not the running program", bin)
	}
	if info, err := e.priv.Lstat(bin); err != nil || info.Mode() != 0o755 {
		t.Errorf("%s: %v, %v", bin, info.Mode(), err)
	}
	// The manifest and its signature are beside it, but not those of a
	// development build, which has none.
	want, highest := []string{"remotecc", "remotecc-release.json", "remotecc-release.json.minisig"}, version
	if version == buildinfo.DevVersion {
		want, highest = want[:1], ""
	} else {
		manifest := e.release(version).Manifest()
		for f, data := range map[string]string{want[1]: string(manifest), want[2]: string(e.signer.Sign(manifest))} {
			p := path.Dir(bin) + "/" + f
			if e.read(p) != data {
				t.Errorf("%s is not that of the release", p)
			}
			if info, err := e.priv.Lstat(p); err != nil || info.Mode() != 0o644 {
				t.Errorf("%s: %v, %v", p, info, err)
			}
		}
	}
	if got := e.list(path.Dir(bin)); !slices.Equal(got, want) {
		t.Errorf("%s holds %q, want %q", path.Dir(bin), got, want)
	}
	if target, err := e.priv.Readlink(root + "/current"); err != nil || target != "versions/"+version {
		t.Errorf("current -> %q, %v", target, err)
	}
	if e.read(root+"/wg.key") != string(bundleKey(t)) {
		t.Error("wg.key is not that of the bundle")
	}
	for _, f := range []string{"wg.key", "device.json", "state.json", "antirollback.json"} {
		info, err := e.priv.Lstat(root + "/" + f)
		if err != nil || info.Mode() != 0o600 {
			t.Errorf("%s: %v, %v", f, info, err)
		}
	}
	if strings.Contains(e.read(root+"/device.json"), strings.TrimSpace(string(bundleKey(t)))) {
		t.Error("device.json holds the private key")
	}
	s := e.store()
	d, err := s.Device()
	if err != nil || d.DeviceID != deviceID || d.ClientPublicKey != clientKey {
		t.Errorf("device %+v, %v", d, err)
	}
	st, err := s.State()
	if err != nil || st.Route != "主线路" || !st.AutoCheck || st.Employee.Value != "501" || st.Employee.Kind != port.IdentityUID ||
		st.EmployeeStateDir != home+"/EmployeeWorkspace/remotecc/"+deviceID {
		t.Errorf("state %+v, %v", st, err)
	}
	a, err := s.AntiRollback()
	if err != nil || a.IssuedAt[deviceID] != issuedAt || a.HighestRelease != highest {
		t.Errorf("antirollback %+v, %v", a, err)
	}
	if info, err := e.priv.Lstat(root + "/logs"); err != nil || info.Mode().Perm() != 0o700 {
		t.Errorf("logs: %v, %v", info, err)
	}
	// What install made passes its own check.
	if err := paths.CheckInstall(e.priv, roots); err != nil {
		t.Errorf("CheckInstall after install: %v", err)
	}
	if e.lock.Held() {
		t.Error("install lock still held")
	}
}

// R4 and R1: a clean system, the bundle in the downloads directory.
func TestPrepare(t *testing.T) {
	e := newTestEnv(t)
	before := len(e.priv.Writes()) // of the setup
	zip := downloads + "/device-bundle.zip"
	// Once read, the file on the disk is replaced: only the bytes read
	// count.
	e.ufs.afterRead = func(p string) {
		if p == zip {
			_ = e.home.WriteFileAtomic(zip, []byte("replaced"), 0o600)
		}
	}
	res := Run(e.deps, Request{})
	wantCode(t, res, codes.Installed)
	wantFields(t, res, map[string]any{"user": "alice", "device_id": deviceID, "version": "1.2.3", "bundle": "device-bundle.zip"})
	if _, ok := res.Fields["dev_build"]; ok || slices.Contains(res.Notes, DevBuildWarning) {
		t.Errorf("release build: %v, %q", res.Fields, res.Notes)
	}
	if e.ufs.reads[zip] != 1 || e.ufs.reads[downloads+"/device-bundle.sha256"] != 1 {
		t.Errorf("reads %v", e.ufs.reads)
	}
	wantPrepared(t, e, "1.2.3")
	// Registered by prepare, started by finish.
	wantCalls(t, e.svc, "Status", "Status", "Install", "Start")
	if st, _ := e.svc.Status(); st != port.ServiceRunning {
		t.Errorf("service %s", st)
	}
	if got := e.versions(); !slices.Equal(got, []string{"1.2.3"}) {
		t.Errorf("versions %q", got)
	}
	// Nothing was written outside the install directory through PrivFS.
	for _, w := range e.priv.Writes()[before:] {
		if !strings.HasPrefix(w.Path, root) {
			t.Errorf("wrote %s %s", w.Op, w.Path)
		}
	}
}

// R3: a development build that --allow-dev-build lets through.
func TestPrepareDevBuild(t *testing.T) {
	e := newTestEnv(t)
	e.deps.Version = buildinfo.DevVersion
	res := Run(e.deps, Request{AllowDevBuild: true})
	wantCode(t, res, codes.Installed)
	wantFields(t, res, map[string]any{"dev_build": true, "version": buildinfo.DevVersion})
	if len(res.Notes) == 0 || res.Notes[0] != DevBuildWarning || res.Detail != "" {
		t.Errorf("notes %q, detail %q", res.Notes, res.Detail)
	}
	// install.log is in English: the warning is there in its English form.
	log, _ := e.priv.ReadFile(installLogPath)
	if !strings.Contains(string(log), DevBuildWarning) || strings.ContainsFunc(string(log), func(r rune) bool { return unicode.Is(unicode.Han, r) }) {
		t.Errorf("install.log:\n%s", log)
	}
	wantPrepared(t, e, buildinfo.DevVersion)

	// On a release build the flag changes nothing.
	e = newTestEnv(t)
	res = Run(e.deps, Request{AllowDevBuild: true})
	wantCode(t, res, codes.Installed)
	if _, ok := res.Fields["dev_build"]; ok || slices.Contains(res.Notes, DevBuildWarning) {
		t.Errorf("release build with the flag: %v, %q", res.Fields, res.Notes)
	}
	// A failure keeps the warning, apart from its reason.
	e = newTestEnv(t)
	e.deps.Version = buildinfo.DevVersion
	must(t, e.home.Remove(downloads+"/device-bundle.zip"))
	res = e.runFailing(Request{AllowDevBuild: true})
	if !slices.Equal(res.Notes, []string{DevBuildWarning}) || strings.Contains(res.Detail, DevBuildWarning) || res.Detail == "" || res.Fields["dev_build"] != true {
		t.Errorf("%v, %q, %q", res.Fields, res.Notes, res.Detail)
	}
}

// R7: interrupted after wg.key and before device.json, then run again with
// the same bundle.
func TestPrepareResumes(t *testing.T) {
	e := newTestEnv(t)
	boom := errors.New("disk full")
	e.priv.FailWrite(root+"/device.json", boom, false)
	res := Run(e.deps, Request{})
	wantCode(t, res, codes.InternalError)
	if _, err := e.priv.Lstat(root + "/wg.key"); err != nil {
		t.Fatalf("wg.key was not written before the failure: %v", err)
	}
	if _, err := e.priv.Lstat(root + "/device.json"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("device.json: %v", err)
	}
	wantCalls(t, e.svc, "Status", "Status")
	if e.lock.Held() {
		t.Error("lock kept after a failure")
	}

	e.priv.FailWrite(root+"/device.json", nil, false)
	res = Run(e.deps, Request{})
	wantCode(t, res, codes.Installed)
	wantPrepared(t, e, "1.2.3")
	// wg.key was kept as it was, not written again.
	n := 0
	for _, w := range e.priv.Writes() {
		if w.Path == root+"/wg.key" {
			n++
		}
	}
	if n != 2 { // CreateExclusive twice, the second refused
		t.Errorf("%d writes of wg.key", n)
	}
}

// wg.key of another device is replaced, atomically.
func TestPrepareReplacesOtherKey(t *testing.T) {
	e := newTestEnv(t)
	must(t, e.priv.MkdirAll(root, 0o755))
	must(t, e.priv.WriteFileAtomic(root+"/wg.key", []byte("old key\n"), 0o600))
	wantCode(t, Run(e.deps, Request{}), codes.Installed)
	wantPrepared(t, e, "1.2.3")
	w := e.priv.Writes()
	last := ""
	for _, c := range w {
		if c.Path == root+"/wg.key" {
			last = c.Op
		}
	}
	if last != "WriteFileAtomic" {
		t.Errorf("wg.key last written by %s", last)
	}
}

// R7: reinstalling another version stops the running daemon first, starts
// it after, and keeps two versions.
func TestReinstall(t *testing.T) {
	e := newTestEnv(t)
	e.setVersion("1.0.0")
	wantCode(t, Run(e.deps, Request{}), codes.Installed)

	for i, v := range []string{"1.1.0", "1.2.0"} {
		e.svc = fake.NewInstalledService(true)
		e.deps.Service = e.svc
		e.setVersion(v)
		res := Run(e.deps, Request{})
		wantCode(t, res, codes.Installed)
		wantCalls(t, e.svc, "Status", "Status", "Stop", "Start")
		if st, _ := e.svc.Status(); st != port.ServiceRunning {
			t.Errorf("%s: service %s", v, st)
		}
		wantPrepared(t, e, v)
		want := [][]string{{"1.0.0", "1.1.0"}, {"1.1.0", "1.2.0"}}[i]
		if got := e.versions(); !slices.Equal(got, want) {
			t.Errorf("%s: versions %q, want %q", v, got, want)
		}
	}

	// A stopped daemon is not stopped again; finish starts it.
	e.svc = fake.NewInstalledService(false)
	e.deps.Service = e.svc
	e.setVersion("1.3.0")
	wantCode(t, Run(e.deps, Request{}), codes.Installed)
	wantCalls(t, e.svc, "Status", "Status", "Start")

	// The same version again still trims: current and, since current was
	// already 1.3.0, the highest other version.
	e.svc = fake.NewInstalledService(false)
	e.deps.Service = e.svc
	must(t, e.priv.MkdirAll(root+"/versions/0.9.0", 0o755))
	must(t, e.priv.MkdirAll(root+"/versions/1.2.5", 0o755))
	wantCode(t, Run(e.deps, Request{}), codes.Installed)
	if got := e.versions(); !slices.Equal(got, []string{"1.2.5", "1.3.0"}) {
		t.Errorf("same version: versions %q", got)
	}
}

// An old version that cannot be removed does not fail the install, and the
// detail names it.
func TestReinstallCannotTrim(t *testing.T) {
	e := newTestEnv(t)
	must(t, e.priv.MkdirAll(root+"/versions/0.7.0/nested", 0o755))
	must(t, e.priv.MkdirAll(root+"/versions/0.9.0", 0o755)) // the one to keep
	res := Run(e.deps, Request{})
	wantCode(t, res, codes.Installed)
	if !strings.Contains(res.Detail, "cannot remove the old version "+root+"/versions/0.7.0: ") {
		t.Errorf("detail %q", res.Detail)
	}
}

// A version whose update was undone is installed by hand. The record of that
// goes before current is switched, so that the daemon does not undo the
// install when it is interrupted before state.json is written.
func TestReinstallRemovesSwitchRecord(t *testing.T) {
	setUp := func() *testEnv {
		e := newTestEnv(t)
		e.setVersion("1.0.0")
		wantCode(t, Run(e.deps, Request{}), codes.Installed)
		must(t, e.store().SetSwitch(&state.Switch{Phase: state.SwitchReturned, From: "1.0.0", To: "1.1.0", Starts: 1, Judged: true}))
		e.svc = fake.NewInstalledService(true)
		e.deps.Service = e.svc
		e.setVersion("1.1.0")
		return e
	}
	check := func(e *testEnv, current string, record bool) {
		t.Helper()
		if target, err := e.priv.Readlink(root + "/current"); err != nil || target != "versions/"+current {
			t.Errorf("current -> %q, %v", target, err)
		}
		if st, err := e.store().State(); err != nil || (st.Switch != nil) != record {
			t.Errorf("state %+v, %v", st, err)
		}
	}

	e := setUp()
	e.priv.FailWrite(root+"/device.json", errors.New("disk full"), false)
	wantCode(t, Run(e.deps, Request{}), codes.InternalError)
	check(e, "1.1.0", false)

	// The other way round: current is not switched while the record is there.
	e = setUp()
	e.priv.FailWrite(root+"/state.json", errors.New("disk full"), false)
	wantCode(t, Run(e.deps, Request{}), codes.InternalError)
	wantCalls(t, e.svc, "Status", "Status", "Stop", "Start")
	check(e, "1.0.0", true)
}

// install changes nothing while the daemon runs, which ends the trial run of
// an update before it stops, and needs no way of its own to end one (AD-5).
func TestReinstallWritesAfterTheDaemonHasStopped(t *testing.T) {
	e := newTestEnv(t)
	e.setVersion("1.0.0")
	wantCode(t, Run(e.deps, Request{}), codes.Installed)

	// A daemon that does not stop: nothing is written but the data root,
	// which is there already, and the log.
	e.svc = fake.NewInstalledService(true)
	e.svc.Errs = map[string]error{"Stop": errors.New("injected")}
	e.deps.Service = e.svc
	e.setVersion("1.1.0")
	before := len(e.priv.Writes())
	wantCode(t, Run(e.deps, Request{}), codes.InternalError)
	for _, w := range e.priv.Writes()[before:] {
		if w.Path != root && w.Path != installLogPath && !(w.Op == "MkdirAll" && strings.HasPrefix(installLogPath, w.Path+"/")) {
			t.Errorf("%s of %s", w.Op, w.Path)
		}
	}
	if got := e.versions(); !slices.Equal(got, []string{"1.0.0"}) {
		t.Errorf("versions %q", got)
	}
}

// A reinstall keeps the choices of the employee from state.json: auto_check,
// and the route while the bundle has it; otherwise, or without a valid
// state.json, auto_check is on and the route the first of the bundle.
func TestReinstallKeepsChoices(t *testing.T) {
	e := newTestEnv(t)
	wantCode(t, Run(e.deps, Request{}), codes.Installed)
	s := e.store()
	wantState := func(name, route string, autoCheck bool) {
		t.Helper()
		st, err := s.State()
		if err != nil || st.Route != route || st.AutoCheck != autoCheck || st.Employee.Value != "501" {
			t.Errorf("%s: state %+v, %v", name, st, err)
		}
	}
	reinstall := func(name string) {
		t.Helper()
		e.svc = fake.NewInstalledService(true)
		e.deps.Service = e.svc
		wantCode(t, Run(e.deps, Request{}), codes.Installed)
		wantCalls(t, e.svc, "Status", "Status", "Stop", "Start")
	}

	must(t, s.SetAutoCheck(false))
	must(t, s.SetRoute("备用线路"))
	reinstall("kept")
	wantState("kept", "备用线路", false)

	must(t, s.SetRoute("旧线路")) // not in the bundle
	reinstall("route gone")
	wantState("route gone", "主线路", false)

	must(t, e.priv.WriteFileAtomic(root+"/state.json", []byte("{"), 0o600))
	reinstall("corrupt")
	wantState("corrupt", "主线路", true)

	must(t, s.SetAutoCheck(false))
	must(t, e.priv.Remove(root+"/state.json"))
	reinstall("missing")
	wantState("missing", "主线路", true)
}

// R7: a run that switched current and then failed leaves current as the
// version before it unknown; the run that completes trims versions/ to
// current and the highest other version.
func TestResumeTrimsVersions(t *testing.T) {
	e := newTestEnv(t)
	e.setVersion("1.0.0")
	wantCode(t, Run(e.deps, Request{}), codes.Installed)
	e.setVersion("1.1.0")
	wantCode(t, Run(e.deps, Request{}), codes.Installed)
	e.setVersion("1.2.0")
	e.priv.FailWrite(root+"/device.json", errors.New("disk full"), false)
	wantCode(t, Run(e.deps, Request{}), codes.InternalError)
	if target, _ := e.priv.Readlink(root + "/current"); target != "versions/1.2.0" {
		t.Fatalf("current -> %q", target)
	}
	e.priv.FailWrite(root+"/device.json", nil, false)
	wantCode(t, Run(e.deps, Request{}), codes.Installed)
	if got := e.versions(); !slices.Equal(got, []string{"1.1.0", "1.2.0"}) {
		t.Errorf("versions %q", got)
	}
}

// A failure after the daemon was stopped and before current is switched
// starts it again.
func TestPrepareFailureRestartsDaemon(t *testing.T) {
	e := newTestEnv(t)
	wantCode(t, Run(e.deps, Request{}), codes.Installed)
	e.svc = fake.NewInstalledService(true)
	e.deps.Service = e.svc
	e.setVersion("2.0.0")
	e.priv.FailWrite(root+"/versions/2.0.0/remotecc", errors.New("disk full"), false)
	res := Run(e.deps, Request{})
	wantCode(t, res, codes.InternalError)
	wantCalls(t, e.svc, "Status", "Status", "Stop", "Start")
	if !strings.Contains(res.Detail, "started again") {
		t.Errorf("detail %q", res.Detail)
	}
	if target, _ := e.priv.Readlink(root + "/current"); target != "versions/1.2.3" {
		t.Errorf("current switched to %q despite the failure", target)
	}
}

// R7: a failure after current was switched leaves the daemon stopped, since
// current, wg.key and the state files may not belong together, and says to
// run install again.
func TestPrepareFailureAfterSwitchKeepsDaemonStopped(t *testing.T) {
	for _, failing := range []string{"/wg.key", "/device.json"} {
		e := newTestEnv(t)
		wantCode(t, Run(e.deps, Request{}), codes.Installed)
		must(t, e.priv.WriteFileAtomic(root+"/wg.key", []byte("old key\n"), 0o600)) // forces a rewrite
		e.svc = fake.NewInstalledService(true)
		e.deps.Service = e.svc
		e.setVersion("2.0.0")
		e.priv.FailWrite(root+failing, errors.New("disk full"), false)
		res := Run(e.deps, Request{})
		wantCode(t, res, codes.InternalError)
		wantCalls(t, e.svc, "Status", "Status", "Stop")
		if st, _ := e.svc.Status(); st != port.ServiceStopped {
			t.Errorf("%s: service %s", failing, st)
		}
		if !strings.Contains(res.Detail, "incomplete") || !strings.Contains(res.Detail, "run install again") || strings.Contains(res.Detail, "started again") {
			t.Errorf("%s: detail %q", failing, res.Detail)
		}
		// Running it again completes it and starts the daemon.
		e.priv.FailWrite(root+failing, nil, false)
		e.svc = fake.NewInstalledService(false)
		e.deps.Service = e.svc
		wantCode(t, Run(e.deps, Request{}), codes.Installed)
		wantPrepared(t, e, "2.0.0")
	}
}

// Before anything is written, a failure changes nothing.
func TestPrepareFailsWithoutChange(t *testing.T) {
	e := newTestEnv(t)
	e.deps.Executable, e.deps.Version = "/nowhere/remotecc", buildinfo.DevVersion
	wantCode(t, e.runFailing(Request{AllowDevBuild: true}), codes.InternalError)

	// PrepareInstall refuses state files of a newer schema.
	e = newTestEnv(t)
	must(t, e.priv.MkdirAll(root, 0o755))
	must(t, e.priv.WriteFileAtomic(root+"/antirollback.json", []byte(`{"schema_version":1,"highest_release":"","rejected_releases":[],"issued_at":{}}`), 0o600))
	must(t, e.priv.WriteFileAtomic(root+"/state.json", []byte(`{"schema_version":2}`), 0o600))
	e.startMark()
	wantCode(t, Run(e.deps, Request{}), codes.InstallDowngradeRejected)
	e.noChange("newer schema")
}

// Install and uninstall exclude each other through the install lock.
func TestPrepareLockHeld(t *testing.T) {
	e := newTestEnv(t)
	release, err := e.lock.Acquire()
	must(t, err)
	defer release()
	res := Run(e.deps, Request{})
	wantCode(t, res, codes.InternalError)
	if !strings.Contains(res.Detail, "another install") {
		t.Errorf("detail %q", res.Detail)
	}
	wantCalls(t, e.svc, "Status")
	if _, err := e.priv.Lstat(root + "/wg.key"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("wg.key: %v", err)
	}
	release()
	wantCode(t, Run(e.deps, Request{}), codes.Installed)
}

// The record is checked again under the lock: a release verified meanwhile
// counts.
func TestPrepareRechecksVersionUnderLock(t *testing.T) {
	e := newTestEnv(t)
	p, res := validate(e.deps, Request{})
	if res != nil {
		t.Fatal(res.Detail)
	}
	e.highest("5.0.0")
	wantCode(t, prepare(e.deps, p, func(port.ServiceStatus) Result {
		t.Fatal("prepare went on")
		return Result{}
	}), codes.InstallDowngradeRejected)
	wantCalls(t, e.svc, "Status")
}

// stoppingService runs onStop once the daemon has stopped.
type stoppingService struct {
	*fake.Service
	onStop func()
}

func (s stoppingService) Stop() error {
	err := s.Service.Stop()
	s.onStop()
	return err
}

// The daemon may verify a higher release until it has stopped. The version
// is checked again then; a refusal starts the daemon again and changes
// nothing.
func TestPrepareRechecksVersionAfterStop(t *testing.T) {
	for name, tc := range map[string]struct {
		highest string
		corrupt bool
		want    codes.Code
	}{
		"higher":   {"5.0.0", false, codes.InstallDowngradeRejected},
		"the same": {"2.0.0", false, codes.Installed},
		"corrupt":  {"", true, codes.InternalError},
	} {
		t.Run(name, func(t *testing.T) {
			e := newTestEnv(t)
			wantCode(t, Run(e.deps, Request{}), codes.Installed)
			e.svc = fake.NewInstalledService(true)
			e.deps.Service = stoppingService{e.svc, func() {
				if tc.corrupt {
					must(t, e.priv.WriteFileAtomic(root+"/antirollback.json", []byte("{"), 0o600))
					return
				}
				store := e.store()
				must(t, store.RaiseHighestRelease(tc.highest, func(string, string) (bool, error) { return true, nil }))
			}}
			e.setVersion("2.0.0")
			res := Run(e.deps, Request{})
			wantCode(t, res, tc.want)
			if tc.want == codes.Installed {
				if a, err := e.store().AntiRollback(); err != nil || a.HighestRelease != tc.highest {
					t.Errorf("record %+v, %v", a, err)
				}
				return
			}
			wantCalls(t, e.svc, "Status", "Status", "Stop", "Start")
			if !strings.Contains(res.Detail, "started again") {
				t.Errorf("detail %q", res.Detail)
			}
			if target, _ := e.priv.Readlink(root + "/current"); target != "versions/1.2.3" {
				t.Errorf("current -> %q", target)
			}
			if got := e.versions(); !slices.Equal(got, []string{"1.2.3"}) {
				t.Errorf("versions %q", got)
			}
		})
	}
}

// R2: under the install lock, before anything else changes, install
// removes the temporary configurations of the legacy tunnel that a killed
// run left; detail and install.log say what became of them, and one that
// stays changes neither the result nor the notes (story 3.9).
func TestPrepareRemovesStaleConfigs(t *testing.T) {
	const stale, stale2 = "/private/tmp/remotecc-legacy-x", "/private/tmp/remotecc-legacy-y"
	staleErr := &port.StaleConfigsError{Left: []string{stale2}, Err: errors.New("darwin: " + stale2 + ": operation not permitted")}
	// atRemoval runs at the start of each RemoveStaleConfigs.
	atRemoval := func(e *testEnv, f func()) {
		e.deps.Legacy = staleHook{LegacyTunnel: e.legacy, before: f}
	}
	wantLine := func(t *testing.T, e *testEnv, res Result, line string) {
		t.Helper()
		if !strings.Contains(res.Detail, line) {
			t.Errorf("detail lacks %q: %s", line, res.Detail)
		}
		if log := e.read(installLogPath); !strings.Contains(log, line) {
			t.Errorf("install.log lacks %q: %s", line, log)
		}
		for _, n := range res.Notes {
			if strings.Contains(n, "temporary configuration") {
				t.Errorf("note %q", n)
			}
		}
	}

	t.Run("reinstall: before the daemon is stopped", func(t *testing.T) {
		e := newTestEnv(t)
		e.setVersion("1.0.0")
		wantCode(t, Run(e.deps, Request{}), codes.Installed)
		e.svc = fake.NewInstalledService(true)
		e.deps.Service = e.svc
		e.setVersion("1.1.0")
		e.legacy.Stale = []string{stale}
		n := 0
		atRemoval(e, func() {
			n++
			if c := e.svc.Calls(); !slices.Equal(c, []string{"Status"}) {
				t.Errorf("service calls before the removal %q", c)
			}
			if target, _ := e.priv.Readlink(root + "/current"); target != "versions/1.0.0" {
				t.Errorf("current %q before the removal", target)
			}
		})
		res := Run(e.deps, Request{})
		wantCode(t, res, codes.Installed)
		wantCalls(t, e.svc, "Status", "Status", "Stop", "Start")
		if n != 1 || len(e.legacy.Stale) != 0 {
			t.Errorf("calls %d, left %q", n, e.legacy.Stale)
		}
		wantLine(t, e, res, "temporary configurations of the legacy tunnel: removed "+stale)
	})

	t.Run("migration: before the legacy tunnel is stopped", func(t *testing.T) {
		e := newTestEnv(t)
		e.withMigrationConfig(legacyInclude + "\n")
		e.legacy.Stale = []string{stale}
		res := Run(e.deps, Request{})
		wantCode(t, res, codes.Installed)
		h := e.legacy.History()
		rm, stop := slices.Index(h, "RemoveStaleConfigs"), slices.Index(h, "Stop")
		if rm < 0 || stop < 0 || rm > stop || slices.Index(h[rm+1:], "RemoveStaleConfigs") >= 0 {
			t.Errorf("legacy calls %q", h)
		}
		wantLine(t, e, res, "temporary configurations of the legacy tunnel: removed "+stale)
		wantNoSecrets(t, e, res)
	})

	t.Run("one cannot be removed", func(t *testing.T) {
		e := newTestEnv(t)
		e.legacy.Stale, e.legacy.StaleRemoved, e.legacy.StaleErr = []string{stale, stale2}, []string{stale}, staleErr
		res := Run(e.deps, Request{})
		wantCode(t, res, codes.Installed)
		wantLine(t, e, res, "temporary configurations of the legacy tunnel: removed "+stale)
		wantLine(t, e, res, "temporary configurations of the legacy tunnel: not removed: "+staleErr.Error())
	})

	t.Run("nothing to remove", func(t *testing.T) {
		e := newTestEnv(t)
		res := Run(e.deps, Request{})
		wantCode(t, res, codes.Installed)
		if !slices.Contains(e.legacy.History(), "RemoveStaleConfigs") {
			t.Errorf("legacy calls %q", e.legacy.History())
		}
		if strings.Contains(res.Detail, "temporary configuration") || strings.Contains(e.read(installLogPath), "temporary configuration") {
			t.Errorf("detail %q", res.Detail)
		}
	})

	// A bundle superseded before Commit: the lines once, after the reason.
	t.Run("superseded at commit", func(t *testing.T) {
		e := newTestEnv(t)
		e.legacy.Stale = []string{stale}
		e.deps.Lock = hookLock{InstanceLock: e.lock, before: func() { e.raise("2027-01-01T00:00:00Z") }}
		res := Run(e.deps, Request{})
		wantCode(t, res, codes.InternalError)
		line := "temporary configurations of the legacy tunnel: removed " + stale
		if strings.Count(res.Detail, line) != 1 || !strings.Contains(res.Detail, "was installed meanwhile; the installation is incomplete") {
			t.Errorf("detail %q", res.Detail)
		}
	})

	// Without the lock, or when a check fails, nothing is removed.
	for name, setup := range map[string]func(e *testEnv) (release func()){
		"lock held": func(e *testEnv) func() {
			release, err := e.lock.Acquire()
			must(e.t, err)
			return release
		},
		"validate fails": func(e *testEnv) func() {
			e.legacy.FindErr = errors.New("darwin: the control socket of the tunnel cannot be reached")
			return func() {}
		},
		"version under the lock": func(e *testEnv) func() {
			e.deps.Lock = hookLock{InstanceLock: e.lock, before: func() { e.highest("5.0.0") }}
			return func() {}
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := newTestEnv(t)
			e.legacy.Stale = []string{stale}
			release := setup(e)
			defer release()
			res := Run(e.deps, Request{})
			if res.Code == codes.Installed {
				t.Fatalf("installed: %s", res.Detail)
			}
			if slices.Contains(e.legacy.History(), "RemoveStaleConfigs") || !slices.Equal(e.legacy.Stale, []string{stale}) {
				t.Errorf("legacy calls %q, left %q", e.legacy.History(), e.legacy.Stale)
			}
		})
	}
}
