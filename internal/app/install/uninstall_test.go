package install

import (
	"errors"
	"io/fs"
	"path"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/blue126/remotecc-client/internal/core/codes"
	"github.com/blue126/remotecc-client/internal/core/paths"
	"github.com/blue126/remotecc-client/internal/port"
	"github.com/blue126/remotecc-client/internal/port/fake"
)

const (
	// sshTail is what ~/.ssh/config held before install put the managed
	// block above it.
	sshTail      = "Host other\r\n  User x \n\n# trailing comment"
	employeeArch = home + "/EmployeeWorkspace/remotecc/.archive"
	socket       = root + "/run/remotecc.sock"
)

// uninstallRec records, in one sequence, every call of UserFS and every
// Remove of PrivFS during an uninstall, and fails Remove of the paths in
// failRemove.
type uninstallRec struct {
	mu         sync.Mutex
	seq        []string
	failRemove map[string]error
}

func (r *uninstallRec) add(s string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.seq = append(r.seq, s)
}

// recPrivFS is a PrivFS whose Remove uninstallRec records and may fail.
type recPrivFS struct {
	*fake.PrivFS
	rec *uninstallRec
}

func (f recPrivFS) Remove(p string) error {
	f.rec.add("priv Remove " + p)
	f.rec.mu.Lock()
	err := f.rec.failRemove[p]
	f.rec.mu.Unlock()
	if err != nil {
		return err
	}
	return f.PrivFS.Remove(p)
}

// seqUserFS is a UserFS each call of which uninstallRec records.
type seqUserFS struct {
	port.UserFS
	rec *uninstallRec
}

func (f seqUserFS) ReadFile(p string) ([]byte, error) {
	f.rec.add("user ReadFile " + p)
	return f.UserFS.ReadFile(p)
}

func (f seqUserFS) WriteFileAtomic(p string, data []byte, perm fs.FileMode) error {
	f.rec.add("user WriteFileAtomic " + p)
	return f.UserFS.WriteFileAtomic(p, data, perm)
}

func (f seqUserFS) MkdirAll(p string, perm fs.FileMode) error {
	f.rec.add("user MkdirAll " + p)
	return f.UserFS.MkdirAll(p, perm)
}

func (f seqUserFS) ReadDir(p string) ([]fs.DirEntry, error) {
	f.rec.add("user ReadDir " + p)
	return f.UserFS.ReadDir(p)
}

func (f seqUserFS) Remove(p string) error {
	f.rec.add("user Remove " + p)
	return f.UserFS.Remove(p)
}

func (f seqUserFS) Lstat(p string) (fs.FileInfo, error) {
	f.rec.add("user Lstat " + p)
	return f.UserFS.Lstat(p)
}

func (f seqUserFS) Owner(p string) (uint32, uint32, error) {
	f.rec.add("user Owner " + p)
	return f.UserFS.Owner(p)
}

func (f seqUserFS) Inspect(p string) (port.FileStat, error) {
	f.rec.add("user Inspect " + p)
	return f.UserFS.Inspect(p)
}

func (f seqUserFS) Rename(from, to string) error {
	f.rec.add("user Rename " + from + " -> " + to)
	return f.UserFS.Rename(from, to)
}

// hookLock is an InstanceLock that runs before each time it is taken.
type hookLock struct {
	port.InstanceLock
	before func()
}

func (l hookLock) Acquire() (func(), error) {
	l.before()
	return l.InstanceLock.Acquire()
}

// installedEnv is a machine on which install ran with ok-base: the daemon
// runs, ~/.ssh/config is the managed block followed by sshTail, and the lock
// files, the control endpoint and staged/ exist as on a real Mac.
func installedEnv(t *testing.T) *testEnv {
	t.Helper()
	e := newTestEnv(t)
	must(t, e.home.MkdirAll(sshDir, 0o700))
	must(t, e.home.WriteFileAtomic(sshConfig, []byte(sshTail), 0o644))
	res := Run(e.deps, Request{})
	wantCode(t, res, codes.Installed)
	if e.readHome(sshConfig) != block+sshTail {
		t.Fatalf("~/.ssh/config %q", e.readHome(sshConfig))
	}
	must(t, e.priv.WriteFileAtomic(root+"/install.lock", nil, 0o600))
	must(t, e.priv.WriteFileAtomic(root+"/daemon.lock", nil, 0o600))
	must(t, e.priv.MkdirAll(root+"/run", 0o755))
	must(t, e.priv.Mknod(socket, fs.ModeSocket|0o666))
	must(t, e.priv.MkdirAll(root+"/staged", 0o755))
	must(t, e.priv.WriteFileAtomic(root+"/staged/remotecc-1.2.4", []byte("x"), 0o644))
	e.ufs.writes = nil
	e.userFSFor = nil
	return e
}

// uninstall runs Uninstall with rec, or a new one, recording into it.
func (e *testEnv) uninstall(rec *uninstallRec) (Result, *uninstallRec) {
	e.t.Helper()
	if rec == nil {
		rec = &uninstallRec{}
	}
	deps := e.deps
	deps.PrivFS = recPrivFS{PrivFS: e.priv, rec: rec}
	deps.UserFS = func(u port.User) (port.UserFS, error) {
		e.userFSFor = append(e.userFSFor, u)
		return seqUserFS{UserFS: e.ufs, rec: rec}, nil
	}
	return Uninstall(deps), rec
}

// uninstallFailing runs Uninstall, which must fail with want, and checks it
// changed nothing.
func (e *testEnv) uninstallFailing(want codes.Code) Result {
	e.t.Helper()
	e.startMark()
	res, rec := e.uninstall(nil)
	wantCode(e.t, res, want)
	e.noChange("uninstall")
	if len(rec.seq) != 0 {
		e.t.Errorf("calls %q", rec.seq)
	}
	return res
}

// dataRoot lists the data root.
func (e *testEnv) dataRoot() []string {
	e.t.Helper()
	entries, err := e.priv.ReadDir(root)
	must(e.t, err)
	var out []string
	for _, x := range entries {
		out = append(out, x.Name())
	}
	return out
}

// archiveTarget is where uninstall archives the employee state directory of
// device now.
func (e *testEnv) archiveTarget(device string) string {
	e.t.Helper()
	target, err := paths.EmployeeArchiveTarget(home, device, e.clock.Now())
	must(e.t, err)
	return target
}

// wantStateDirArchived checks that the employee state directory of device
// is at its archive target, 0700 and alice's, without client-key.
func (e *testEnv) wantStateDirArchived(res Result, device string) {
	e.t.Helper()
	target := e.archiveTarget(device)
	if res.Fields["archive"] != target {
		e.t.Errorf("archive %v, want %s", res.Fields["archive"], target)
	}
	if _, err := e.home.Inspect(home + "/EmployeeWorkspace/remotecc/" + device); !errors.Is(err, fs.ErrNotExist) {
		e.t.Errorf("employee state directory still there: %v", err)
	}
	for p, mode := range map[string]fs.FileMode{employeeArch: fs.ModeDir | 0o700, target: fs.ModeDir | 0o700} {
		if st, err := e.home.Inspect(p); err != nil || st.Mode != mode || st.UID != alice.UID {
			e.t.Errorf("%s: %+v, %v", p, st, err)
		}
	}
	if got := e.names(target); !slices.Equal(got, []string{"known_hosts", "ssh_config"}) {
		e.t.Errorf("archive holds %q", got)
	}
	for _, n := range e.names(target) {
		if data, _ := e.home.ReadFile(target + "/" + n); isPrivateKey(data) {
			e.t.Errorf("%s holds a private key", n)
		}
	}
}

// wantOnlyKept checks that the data root holds only antirollback.json, the
// lock files and the extra entries.
func (e *testEnv) wantOnlyKept(extra ...string) {
	e.t.Helper()
	want := append([]string{"antirollback.json", "daemon.lock", "install.lock"}, extra...)
	slices.Sort(want)
	if got := e.dataRoot(); !slices.Equal(got, want) {
		e.t.Errorf("data root %q, want %q", got, want)
	}
}

// R4: a normal uninstall.
func TestUninstall(t *testing.T) {
	e := installedEnv(t)
	record := e.read(root + "/antirollback.json")
	e.startMark()
	res, rec := e.uninstall(nil)
	wantCode(t, res, codes.OK)
	wantFields(t, res, map[string]any{"stage": UninstalledStage})
	if c := e.svc.Calls()[e.svcMark:]; !slices.Equal(c, []string{"Status", "Status", "Status", "Stop", "Uninstall"}) {
		t.Errorf("service calls %q", c)
	}
	if st, _ := e.svc.Status(); st != port.ServiceNotInstalled {
		t.Errorf("service %s", st)
	}
	// The managed block is gone, every other byte stays.
	if got := e.readHome(sshConfig); got != sshTail {
		t.Errorf("~/.ssh/config %q", got)
	}
	if st, err := e.home.Inspect(sshConfig); err != nil || st.Mode.Perm() != 0o644 {
		t.Errorf("~/.ssh/config %+v, %v", st, err)
	}
	e.wantStateDirArchived(res, deviceID)
	// The install directory: antirollback.json byte for byte, the locks.
	e.wantOnlyKept()
	if got := e.read(root + "/antirollback.json"); got != record {
		t.Errorf("antirollback.json %q, was %q", got, record)
	}
	if e.lock.Held() {
		t.Error("install lock held")
	}
	// Every call of UserFS comes before the first removal in the install
	// directory, current and versions/ included.
	firstVersion, lastUser := -1, -1
	for i, s := range rec.seq {
		if strings.HasPrefix(s, "user ") {
			lastUser = i
		}
		if firstVersion < 0 && strings.HasPrefix(s, "priv Remove "+root+"/") {
			firstVersion = i
		}
	}
	if firstVersion < 0 || lastUser < 0 || lastUser > firstVersion {
		t.Errorf("last UserFS call %d, first removal in the install directory %d: %q", lastUser, firstVersion, rec.seq)
	}
	// Nothing of the employee went through PrivFS.
	for _, w := range e.priv.Writes()[e.mark:] {
		if strings.HasPrefix(w.Path, home) {
			t.Errorf("PrivFS %s %s", w.Op, w.Path)
		}
	}
	// state.json goes before device.json, both last.
	var removed []string
	for _, s := range rec.seq {
		if p, ok := strings.CutPrefix(s, "priv Remove "); ok && path.Dir(p) == root {
			removed = append(removed, path.Base(p))
		}
	}
	if want := []string{"current", "versions", "staged", "logs", "run", "wg.key", "state.json", "device.json"}; !slices.Equal(removed, want) {
		t.Errorf("removed %q, want %q", removed, want)
	}
	for _, want := range []string{"service: stopped and removed", "managed block was removed", "archived to " + e.archiveTarget(deviceID), "install directory: removed"} {
		if !strings.Contains(res.Detail, want) {
			t.Errorf("detail lacks %q: %s", want, res.Detail)
		}
	}
	wantNoSecrets(t, e, res)

	// R4: once more, it is already uninstalled.
	e.ufs.writes = nil
	e.startMark()
	res, _ = e.uninstall(nil)
	wantCode(t, res, codes.OK)
	wantFields(t, res, map[string]any{"stage": UninstalledStage})
	if !strings.Contains(res.Detail, "already uninstalled") {
		t.Errorf("detail %q", res.Detail)
	}
	e.noChange("again")
}

// R4: without root, the command to copy and nothing else.
func TestUninstallNeedsAdmin(t *testing.T) {
	e := installedEnv(t)
	e.env.IsElevated = false
	res := e.uninstallFailing(codes.NeedsAdmin)
	wantFields(t, res, map[string]any{"command": "sudo remotecc uninstall"})
	if c := e.svc.Calls()[e.svcMark:]; len(c) != 0 {
		t.Errorf("service calls %q", c)
	}
}

// R4: antirollback.json that cannot be trusted stops everything.
func TestUninstallRecordUnusable(t *testing.T) {
	for name, tc := range map[string]struct {
		change func(e *testEnv)
		want   codes.Code
	}{
		"corrupt": {func(e *testEnv) {
			must(t, e.priv.WriteFileAtomic(root+"/antirollback.json", []byte("{not json"), 0o600))
		}, codes.InternalError},
		"missing beside state.json": {func(e *testEnv) { must(t, e.priv.Remove(root+"/antirollback.json")) }, codes.InternalError},
		"newer schema": {func(e *testEnv) {
			data := `{"schema_version":2,"highest_release":"","rejected_releases":[],"issued_at":{}}` + "\n"
			must(t, e.priv.WriteFileAtomic(root+"/antirollback.json", []byte(data), 0o600))
		}, codes.InstallDowngradeRejected},
	} {
		t.Run(name, func(t *testing.T) {
			e := installedEnv(t)
			tc.change(e)
			e.uninstallFailing(tc.want)
		})
	}
}

// R4: an unsafe install directory stops everything.
func TestUninstallPathUnsafe(t *testing.T) {
	e := installedEnv(t)
	for _, n := range e.list(root + "/logs") {
		must(t, e.priv.Remove(root+"/logs/"+n))
	}
	must(t, e.priv.Remove(root+"/logs"))
	must(t, e.priv.MkdirAll("/private/logs", 0o755))
	must(t, e.priv.Symlink("/private/logs", root+"/logs"))
	e.uninstallFailing(codes.InstallPathUnsafe)
}

// R4: state.json and device.json that cannot be read stop everything.
func TestUninstallStateUnreadable(t *testing.T) {
	for name, change := range map[string]func(e *testEnv){
		"corrupt state.json": func(e *testEnv) {
			must(t, e.priv.WriteFileAtomic(root+"/state.json", []byte(`{"schema_version":1}`), 0o600))
		},
		"no device.json": func(e *testEnv) { must(t, e.priv.Remove(root+"/device.json")) },
		"corrupt device.json": func(e *testEnv) {
			must(t, e.priv.WriteFileAtomic(root+"/device.json", []byte(`[]`), 0o600))
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := installedEnv(t)
			change(e)
			e.uninstallFailing(codes.InternalError)
		})
	}
}

// list lists dir of the install directory.
func (e *testEnv) list(dir string) []string {
	e.t.Helper()
	entries, err := e.priv.ReadDir(dir)
	must(e.t, err)
	var out []string
	for _, x := range entries {
		out = append(out, x.Name())
	}
	return out
}

// R4: an uninstall interrupted after state.json left device.json alone.
func TestUninstallOnlyDeviceLeft(t *testing.T) {
	e := installedEnv(t)
	device := e.read(root + "/device.json")
	res, _ := e.uninstall(nil)
	wantCode(t, res, codes.OK)
	must(t, e.priv.WriteFileAtomic(root+"/device.json", []byte(device), 0o600))
	e.startMark()
	res, rec := e.uninstall(nil)
	wantCode(t, res, codes.OK)
	e.wantOnlyKept()
	if len(e.userFSFor) != 1 { // the first run alone
		t.Errorf("UserFS made for %v", e.userFSFor)
	}
	for _, s := range rec.seq {
		if strings.HasPrefix(s, "user ") {
			t.Errorf("employee touched: %s", s)
		}
	}
	if !strings.Contains(res.Detail, "no state.json") {
		t.Errorf("detail %q", res.Detail)
	}
}

// R4: a first install interrupted before its state files.
func TestUninstallInterruptedFirstInstall(t *testing.T) {
	e := newTestEnv(t)
	must(t, e.priv.MkdirAll(root+"/versions/1.2.3", 0o755))
	must(t, e.priv.WriteFileAtomic(root+"/versions/1.2.3/remotecc", []byte(program), 0o755))
	must(t, e.priv.SymlinkAtomic("versions/1.2.3", root+"/current"))
	must(t, e.priv.CreateExclusive(root+"/wg.key", []byte("key"), 0o600))
	res, rec := e.uninstall(nil)
	wantCode(t, res, codes.OK)
	if got := e.dataRoot(); len(got) != 0 {
		t.Errorf("data root %q", got)
	}
	if len(e.userFSFor) != 0 {
		t.Errorf("UserFS made for %v (%q)", e.userFSFor, rec.seq)
	}
	if !strings.Contains(res.Detail, "no state.json") {
		t.Errorf("detail %q", res.Detail)
	}
	wantCalls(t, e.svc, "Status", "Status", "Status")
}

// R4: nothing installed, or already uninstalled.
func TestUninstallNothing(t *testing.T) {
	e := newTestEnv(t)
	e.startMark()
	res, _ := e.uninstall(nil)
	wantCode(t, res, codes.OK)
	if !strings.Contains(res.Detail, "not installed") {
		t.Errorf("detail %q", res.Detail)
	}
	e.noChange("nothing")

	// A lock file alone is no uninstalled installation.
	must(t, e.priv.MkdirAll(root, 0o755))
	must(t, e.priv.WriteFileAtomic(root+"/install.lock", nil, 0o600))
	e.startMark()
	res, _ = e.uninstall(nil)
	wantCode(t, res, codes.OK)
	if !strings.Contains(res.Detail, "not installed") {
		t.Errorf("lock only: detail %q", res.Detail)
	}
	e.noChange("lock only")

	e.highest("1.2.3")
	e.startMark()
	res, _ = e.uninstall(nil)
	wantCode(t, res, codes.OK)
	if !strings.Contains(res.Detail, "already uninstalled") {
		t.Errorf("detail %q", res.Detail)
	}
	e.noChange("already")
}

// R4: an install that runs holds the lock.
func TestUninstallLockHeld(t *testing.T) {
	e := installedEnv(t)
	release, err := e.lock.Acquire()
	must(t, err)
	defer release()
	e.startMark()
	res, rec := e.uninstall(nil)
	wantCode(t, res, codes.InternalError)
	if !strings.Contains(res.Detail, "another install or uninstall is running") {
		t.Errorf("detail %q", res.Detail)
	}
	if w := e.priv.Writes()[e.mark:]; len(w) != 0 {
		t.Errorf("writes %+v", w)
	}
	if c := e.svc.Calls()[e.svcMark:]; !slices.Equal(c, []string{"Status"}) {
		t.Errorf("service calls %q", c)
	}
	if len(rec.seq) != 0 || len(e.ufs.writes) != 0 {
		t.Errorf("calls %q, %q", rec.seq, e.ufs.writes)
	}
}

// R4: what changed before the lock was free counts: the device read under
// the lock is archived.
func TestUninstallRereadsUnderLock(t *testing.T) {
	e := installedEnv(t)
	const other = "demo2"
	otherDir := home + "/EmployeeWorkspace/remotecc/" + other
	replace := func(p, old, new string) {
		data := e.read(p)
		if !strings.Contains(data, old) {
			t.Fatalf("%s lacks %q: %s", p, old, data)
		}
		must(t, e.priv.WriteFileAtomic(p, []byte(strings.ReplaceAll(data, old, new)), 0o600))
	}
	e.deps.Lock = hookLock{InstanceLock: e.lock, before: func() {
		replace(root+"/device.json", `"device_id":"`+deviceID+`"`, `"device_id":"`+other+`"`)
		replace(root+"/state.json", stateDir+`"`, otherDir+`"`)
		must(t, e.home.Rename(stateDir, otherDir))
		cfg := strings.ReplaceAll(e.readHome(sshConfig), stateDir+"/", otherDir+"/")
		must(t, e.home.WriteFileAtomic(sshConfig, []byte(cfg), 0o644))
	}}
	res, _ := e.uninstall(nil)
	wantCode(t, res, codes.OK)
	e.wantStateDirArchived(res, other)
	if got := e.readHome(sshConfig); got != sshTail {
		t.Errorf("~/.ssh/config %q", got)
	}
	e.wantOnlyKept()
}

// R4: a service that cannot be removed stops everything else.
func TestUninstallServiceNotRemoved(t *testing.T) {
	e := installedEnv(t)
	before := e.dataRoot()
	e.svc.Errs = map[string]error{"Uninstall": errors.New("launchctl: still loaded")}
	res, rec := e.uninstall(nil)
	wantCode(t, res, codes.InternalError)
	if !strings.Contains(res.Detail, "still loaded") {
		t.Errorf("detail %q", res.Detail)
	}
	if got := e.dataRoot(); !slices.Equal(got, before) {
		t.Errorf("data root %q, was %q", got, before)
	}
	if len(rec.seq) != 0 || len(e.ufs.writes) != 0 || len(e.userFSFor) != 0 {
		t.Errorf("calls %q, employee writes %q", rec.seq, e.ufs.writes)
	}
	if e.readHome(sshConfig) != block+sshTail {
		t.Error("~/.ssh/config changed")
	}
	if e.lock.Held() {
		t.Error("lock held")
	}
}

// R4: a failed stop does not keep a removed service from going.
func TestUninstallStopFails(t *testing.T) {
	e := installedEnv(t)
	e.svc.Errs = map[string]error{"Stop": errors.New("launchctl: unload failed")}
	res, _ := e.uninstall(nil)
	wantCode(t, res, codes.OK)
	if !strings.Contains(res.Detail, "unload failed") {
		t.Errorf("detail %q", res.Detail)
	}
	e.wantOnlyKept()
	e.wantStateDirArchived(res, deviceID)
}

// R4: the registered employee no longer exists.
func TestUninstallEmployeeGone(t *testing.T) {
	e := installedEnv(t)
	e.env.Users = []port.User{bob, admin}
	res, rec := e.uninstall(nil)
	wantCode(t, res, codes.OK)
	if !strings.Contains(res.Detail, "no longer exists") {
		t.Errorf("detail %q", res.Detail)
	}
	if len(e.userFSFor) != 0 || slices.ContainsFunc(rec.seq, func(s string) bool { return strings.HasPrefix(s, "user ") }) {
		t.Errorf("UserFS used: %q", rec.seq)
	}
	e.wantOnlyKept()
	if _, ok := res.Fields["archive"]; ok {
		t.Errorf("archive %v", res.Fields["archive"])
	}
}

// wantEmployeeFailed checks a result whose employee side failed: the rest
// of the install directory went, state.json and device.json stay.
func (e *testEnv) wantEmployeeFailed(res Result, code codes.Code) {
	e.t.Helper()
	wantCode(e.t, res, code)
	if _, ok := res.Fields["stage"]; ok {
		e.t.Errorf("stage %v", res.Fields["stage"])
	}
	e.wantOnlyKept("device.json", "state.json")
	if st, _ := e.svc.Status(); st != port.ServiceNotInstalled {
		e.t.Errorf("service %s", st)
	}
	if !strings.Contains(res.Detail, "state.json and device.json kept") {
		e.t.Errorf("detail %q", res.Detail)
	}
}

// R4: an unsafe ~/.ssh/config is left as it is; the rest goes on.
func TestUninstallSSHConfigUnsafe(t *testing.T) {
	t.Run("symlink", func(t *testing.T) {
		e := installedEnv(t)
		must(t, e.home.WriteFileAtomic(sshDir+"/real", []byte(block+sshTail), 0o600))
		must(t, e.home.Remove(sshConfig))
		must(t, e.home.Symlink(sshDir+"/real", sshConfig))
		res, _ := e.uninstall(nil)
		e.wantEmployeeFailed(res, codes.SSHConfigUnsafe)
		if st, err := e.home.Lstat(sshConfig); !errors.Is(err, port.ErrSymlink) {
			t.Errorf("~/.ssh/config %v, %v", st, err)
		}
		if e.readHome(sshDir+"/real") != block+sshTail {
			t.Error("target changed")
		}
		e.wantStateDirArchived(res, deviceID)

	})
	t.Run("edited block", func(t *testing.T) {
		e := installedEnv(t)
		edited := strings.Replace(block, "\n# END", "\n  User root\n# END", 1) + sshTail
		must(t, e.home.WriteFileAtomic(sshConfig, []byte(edited), 0o644))
		e.ufs.writes = nil
		res, _ := e.uninstall(nil)
		e.wantEmployeeFailed(res, codes.SSHConfigUnsafe)
		if e.readHome(sshConfig) != edited || e.sshWrites() != 0 {
			t.Error("~/.ssh/config changed")
		}
		e.wantStateDirArchived(res, deviceID)

		// R4: fixed, a second run completes the employee side alone.
		must(t, e.home.WriteFileAtomic(sshConfig, []byte(block+sshTail), 0o644))
		e.startMark()
		res, rec := e.uninstall(nil)
		wantCode(t, res, codes.OK)
		if e.readHome(sshConfig) != sshTail {
			t.Errorf("~/.ssh/config %q", e.readHome(sshConfig))
		}
		e.wantOnlyKept()
		if c := e.svc.Calls()[e.svcMark:]; !slices.Equal(c, []string{"Status", "Status", "Status"}) {
			t.Errorf("service calls %q", c)
		}
		var removed []string
		for _, s := range rec.seq {
			if p, ok := strings.CutPrefix(s, "priv Remove "); ok {
				removed = append(removed, p)
			}
		}
		if !slices.Equal(removed, []string{root + "/state.json", root + "/device.json"}) {
			t.Errorf("removed %q", removed)
		}
	})
	t.Run("no block", func(t *testing.T) {
		e := installedEnv(t)
		must(t, e.home.WriteFileAtomic(sshConfig, []byte(sshTail), 0o644))
		e.ufs.writes = nil
		res, _ := e.uninstall(nil)
		wantCode(t, res, codes.OK)
		if e.sshWrites() != 0 || !strings.Contains(res.Detail, "has no managed block") {
			t.Errorf("writes %q, detail %q", e.ufs.writes, res.Detail)
		}
	})
	t.Run("no file", func(t *testing.T) {
		e := installedEnv(t)
		must(t, e.home.Remove(sshConfig))
		e.ufs.writes = nil
		res, _ := e.uninstall(nil)
		wantCode(t, res, codes.OK)
		if e.sshWrites() != 0 {
			t.Errorf("writes %q", e.ufs.writes)
		}
	})
}

// R4: a failed write leaves ~/.ssh/config as it was.
func TestUninstallSSHConfigWriteFailed(t *testing.T) {
	e := installedEnv(t)
	e.ufs.failWrite[sshConfig] = errors.New("disk full")
	res, _ := e.uninstall(nil)
	e.wantEmployeeFailed(res, codes.SSHConfigWriteFailed)
	if e.readHome(sshConfig) != block+sshTail {
		t.Error("~/.ssh/config changed")
	}
	e.wantStateDirArchived(res, deviceID)
}

// R4: an unsafe employee state directory stays as it is; the rest goes on.
func TestUninstallStateDirUnsafe(t *testing.T) {
	for name, tc := range map[string]struct {
		change func(e *testEnv)
		// dir is the directory that must not change, stateDir when empty.
		dir string
		// why is in the detail.
		why string
	}{
		"symlink": {change: func(e *testEnv) {
			must(t, e.home.Rename(stateDir, home+"/elsewhere"))
			must(t, e.home.Symlink(home+"/elsewhere", stateDir))
		}, dir: home + "/elsewhere", why: "is or passes through a symbolic link"},
		"subdirectory": {change: func(e *testEnv) { must(t, e.home.MkdirAll(stateDir+"/sub", 0o700)) }, why: "/sub is not a plain file"},
		"mode":         {change: func(e *testEnv) { must(t, e.home.Chmod(stateDir, 0o755)) }, why: stateDir + " has the mode"},
		"large file": {change: func(e *testEnv) {
			must(t, e.home.WriteFileAtomic(stateDir+"/big", make([]byte, maxLegacyFile+1), 0o600))
		}, why: "/big is too large"},
		"path not of the device": {change: func(e *testEnv) {
			const other = home + "/EmployeeWorkspace/remotecc/other"
			data := e.read(root + "/state.json")
			must(t, e.priv.WriteFileAtomic(root+"/state.json", []byte(strings.ReplaceAll(data, stateDir+`"`, other+`"`)), 0o600))
			must(t, e.home.Rename(stateDir, other))
			cfg := strings.ReplaceAll(e.readHome(sshConfig), stateDir+"/", other+"/")
			must(t, e.home.WriteFileAtomic(sshConfig, []byte(cfg), 0o644))
		}, dir: home + "/EmployeeWorkspace/remotecc/other", why: "not that of device demo"},
		"archive mode": {change: func(e *testEnv) { must(t, e.home.MkdirAll(employeeArch, 0o755)) }, why: employeeArch + " has the mode"},
		"archive owner": {change: func(e *testEnv) {
			must(t, e.home.MkdirAll(employeeArch, 0o700))
			must(t, e.home.Chown(employeeArch, 0, 0))
		}, why: employeeArch + " is owned by uid 0"},
		"target exists": {change: func(e *testEnv) { must(t, e.home.MkdirAll(e.archiveTarget(deviceID), 0o700)) }, why: "exists already"},
	} {
		t.Run(name, func(t *testing.T) {
			e := installedEnv(t)
			tc.change(e)
			dir := tc.dir
			if dir == "" {
				dir = stateDir
			}
			before := e.snapshot(dir)
			res, _ := e.uninstall(nil)
			e.wantEmployeeFailed(res, codes.StatePathUnsafe)
			if !strings.Contains(res.Detail, tc.why) {
				t.Errorf("detail lacks %q: %s", tc.why, res.Detail)
			}
			if got := e.snapshot(dir); !slices.Equal(got, before) {
				t.Errorf("%s changed:\n%q\nwas\n%q", dir, got, before)
			}
			if _, ok := res.Fields["archive"]; ok {
				t.Errorf("archive %v", res.Fields["archive"])
			}
			if got := e.readHome(sshConfig); got != sshTail {
				t.Errorf("~/.ssh/config %q", got)
			}
		})
	}
}

// R4: an archive directory that cannot be made leaves the employee state
// directory as it was, client-key included.
func TestUninstallArchiveDirFails(t *testing.T) {
	e := installedEnv(t)
	before := e.snapshot(stateDir)
	e.home.Errs = map[string]error{"MkdirAll": errors.New("permission denied")}
	res, _ := e.uninstall(nil)
	e.wantEmployeeFailed(res, codes.InternalError)
	if got := e.snapshot(stateDir); !slices.Equal(got, before) {
		t.Errorf("%s changed:\n%q\nwas\n%q", stateDir, got, before)
	}
	if _, err := e.home.Inspect(stateDir + "/client-key"); err != nil {
		t.Errorf("client-key: %v", err)
	}
	if !strings.Contains(res.Detail, employeeArch) {
		t.Errorf("detail %q", res.Detail)
	}
}

// R4: both employee steps fail: the code of the first, both in the detail.
func TestUninstallEmployeeBothFail(t *testing.T) {
	e := installedEnv(t)
	must(t, e.home.WriteFileAtomic(sshDir+"/real", []byte(block+sshTail), 0o600))
	must(t, e.home.Remove(sshConfig))
	must(t, e.home.Symlink(sshDir+"/real", sshConfig))
	must(t, e.home.MkdirAll(stateDir+"/sub", 0o700))
	res, _ := e.uninstall(nil)
	e.wantEmployeeFailed(res, codes.SSHConfigUnsafe)
	for _, want := range []string{"~/.ssh/config: ", "employee state directory: " + stateDir + " was not archived"} {
		if !strings.Contains(res.Detail, want) {
			t.Errorf("detail lacks %q: %s", want, res.Detail)
		}
	}
}

// R4: a second run after a failed employee step completes it.
func TestUninstallAgainCompletes(t *testing.T) {
	e := installedEnv(t)
	must(t, e.home.MkdirAll(stateDir+"/sub", 0o700))
	res, _ := e.uninstall(nil)
	e.wantEmployeeFailed(res, codes.StatePathUnsafe)
	must(t, e.home.Remove(stateDir+"/sub"))
	res, _ = e.uninstall(nil)
	wantCode(t, res, codes.OK)
	e.wantStateDirArchived(res, deviceID)
	e.wantOnlyKept()
}

// R4: an entry of the wrong kind, or one that cannot be removed, stays and
// is listed; the others go.
func TestUninstallEntriesLeft(t *testing.T) {
	t.Run("file outside the table in a version", func(t *testing.T) {
		e := installedEnv(t)
		must(t, e.priv.WriteFileAtomic(root+"/versions/1.2.3/notes", []byte("x"), 0o644))
		must(t, e.priv.MkdirAll(root+"/logs/old", 0o700))
		res, _ := e.uninstall(nil)
		wantCode(t, res, codes.InternalError)
		for _, want := range []string{root + "/versions/1.2.3/notes (not part of the installation)", root + "/logs/old (not part of the installation)"} {
			if !strings.Contains(res.Detail, want) {
				t.Errorf("detail lacks %q: %s", want, res.Detail)
			}
		}
		e.wantOnlyKept("logs", "versions")
		if got := e.list(root + "/versions/1.2.3"); !slices.Equal(got, []string{"notes"}) {
			t.Errorf("versions/1.2.3 %q", got)
		}
		e.wantStateDirArchived(res, deviceID)
	})
	t.Run("removal fails", func(t *testing.T) {
		e := installedEnv(t)
		rec := &uninstallRec{failRemove: map[string]error{root + "/staged": errors.New("busy")}}
		res, _ := e.uninstall(rec)
		wantCode(t, res, codes.InternalError)
		if !strings.Contains(res.Detail, root+"/staged (cannot be removed: busy)") {
			t.Errorf("detail %q", res.Detail)
		}
		e.wantOnlyKept("staged")
	})
	t.Run("socket of the wrong kind", func(t *testing.T) {
		e := installedEnv(t)
		must(t, e.priv.Remove(socket))
		must(t, e.priv.WriteFileAtomic(socket, []byte("x"), 0o600))
		res, _ := e.uninstall(nil)
		wantCode(t, res, codes.InternalError)
		if !strings.Contains(res.Detail, socket+" (not part of the installation)") {
			t.Errorf("detail %q", res.Detail)
		}
		e.wantOnlyKept("run")
	})
}

// R4: a file uninstall does not know stays and is listed.
func TestUninstallOutsideTable(t *testing.T) {
	e := installedEnv(t)
	must(t, e.priv.WriteFileAtomic(root+"/notes.txt", []byte("mine"), 0o600))
	res, _ := e.uninstall(nil)
	wantCode(t, res, codes.OK)
	if !strings.Contains(res.Detail, "not part of the installation, kept: "+root+"/notes.txt") {
		t.Errorf("detail %q", res.Detail)
	}
	e.wantOnlyKept("notes.txt")
	if e.read(root+"/notes.txt") != "mine" {
		t.Error("notes.txt changed")
	}
}

// R4: after an uninstall, an older version is refused.
func TestUninstallKeepsHighestRelease(t *testing.T) {
	e := newTestEnv(t)
	e.highest("1.2.3")
	wantCode(t, Run(e.deps, Request{}), codes.Installed)
	res, _ := e.uninstall(nil)
	wantCode(t, res, codes.OK)
	if rec, err := e.store().AntiRollback(); err != nil || rec.HighestRelease != "1.2.3" {
		t.Errorf("record %+v, %v", rec, err)
	}
	e.deps.Version = "1.2.2"
	e.ufs.writes = nil
	res = e.runFailing(Request{})
	wantCode(t, res, codes.InstallDowngradeRejected)
}

// R4: after an uninstall, an older bundle of the device is refused, and the
// recorded one installs again without lowering the record.
func TestUninstallKeepsIssuedAt(t *testing.T) {
	const later = "2026-12-01T00:00:00Z"
	e := installedEnv(t)
	e.raise(later) // as if a newer bundle of the device had been installed
	res, _ := e.uninstall(nil)
	wantCode(t, res, codes.OK)
	e.ufs.writes = nil
	res = e.runFailing(Request{})
	wantCode(t, res, codes.BundleSuperseded)
	at, seen, err := e.store().IssuedAt(deviceID)
	if err != nil || !seen || at.UTC().Format("2006-01-02T15:04:05Z") != later {
		t.Errorf("issued at %v, %v, %v; want %s", at, seen, err, later)
	}

	// The recorded bundle installs again; the record stays.
	e = installedEnv(t)
	res, _ = e.uninstall(nil)
	wantCode(t, res, codes.OK)
	at, seen, err = e.store().IssuedAt(deviceID)
	if err != nil || !seen || at.UTC().Format("2006-01-02T15:04:05Z") != issuedAt {
		t.Errorf("after uninstall: issued at %v, %v, %v", at, seen, err)
	}
	wantCode(t, Run(e.deps, Request{}), codes.Installed)
	at, seen, err = e.store().IssuedAt(deviceID)
	if err != nil || !seen || at.UTC().Format("2006-01-02T15:04:05Z") != issuedAt {
		t.Errorf("issued at %v, %v, %v", at, seen, err)
	}
}
