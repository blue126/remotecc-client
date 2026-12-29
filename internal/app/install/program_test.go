package install

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"path"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/blue126/remotecc-client/internal/buildinfo"
	"github.com/blue126/remotecc-client/internal/core/codes"
	"github.com/blue126/remotecc-client/internal/core/paths"
	"github.com/blue126/remotecc-client/internal/core/state"
	"github.com/blue126/remotecc-client/internal/core/update"
	"github.com/blue126/remotecc-client/internal/port"
	"github.com/blue126/remotecc-client/internal/port/fake"
	"github.com/blue126/remotecc-client/test/e2e/fakerelease"
)

// The release manifest and its signature beside the running program.
const (
	manifestPath  = "/usr/local/bin/remotecc-release.json"
	signaturePath = manifestPath + ".minisig"
)

// put replaces the file at p.
func (e *testEnv) put(p string, data []byte) {
	e.t.Helper()
	must(e.t, e.priv.WriteFileAtomic(p, data, 0o644))
}

// become replaces the file at p by whatever mk makes there.
func (e *testEnv) become(p string, mk func(p string) error) {
	e.t.Helper()
	must(e.t, e.priv.Remove(p))
	must(e.t, mk(p))
}

func (e *testEnv) highestRelease() string {
	e.t.Helper()
	a, err := e.store().AntiRollback()
	must(e.t, err)
	return a.HighestRelease
}

// racingFS runs before and after around each ReadRegular.
type racingFS struct {
	port.PrivFS
	before, after func(p string)
}

func (f racingFS) ReadRegular(p string, limit int64) ([]byte, error) {
	if f.before != nil {
		f.before(p)
	}
	data, err := f.PrivFS.ReadRegular(p, limit)
	if f.after != nil {
		f.after(p)
	}
	return data, err
}

// R1.4 to R1.7 and R1.10: a release build that is not what its signed
// manifest says changes nothing, not even with --allow-dev-build, and before
// it reads the device bundle. The detail says which part it is.
func TestProgramRefused(t *testing.T) {
	other := fakerelease.NewSigner(2, 2)
	sameID := fakerelease.NewSigner(1, 3)
	link := func(e *testEnv) func(string) error {
		return func(p string) error {
			must(e.t, e.priv.MkdirAll("/elsewhere", 0o755))
			must(e.t, e.priv.WriteFileAtomic("/elsewhere/x", e.release("1.2.3").Manifest(), 0o644))
			return e.priv.Symlink("/elsewhere/x", p)
		}
	}
	pipe := func(e *testEnv) func(string) error {
		return func(p string) error { return e.priv.Mknod(p, fs.ModeNamedPipe|0o644) }
	}
	dir := func(e *testEnv) func(string) error {
		return func(p string) error { return e.priv.MkdirAll(p, 0o755) }
	}
	cases := map[string]struct {
		edit   func(e *testEnv)
		detail string
	}{
		"no manifest":  {func(e *testEnv) { must(e.t, e.priv.Remove(manifestPath)) }, "the release manifest is missing: " + manifestPath},
		"no signature": {func(e *testEnv) { must(e.t, e.priv.Remove(signaturePath)) }, "the signature of the release manifest is missing: " + signaturePath},
		"no program":   {func(e *testEnv) { must(e.t, e.priv.Remove(exePath)) }, "the program is missing: " + exePath},
		"another key":  {func(e *testEnv) { e.place(e.release("1.2.3"), other) }, "signature is not valid"},
		"another key with the same id": {func(e *testEnv) { e.place(e.release("1.2.3"), sameID) },
			"signature is not valid"},
		"signature changed": {func(e *testEnv) {
			e.put(signaturePath, bytes.Replace([]byte(e.read(signaturePath)), []byte("comment: c"), []byte("comment: d"), 1))
		}, "signature is not valid"},
		"manifest changed": {func(e *testEnv) { e.put(manifestPath, append([]byte(e.read(manifestPath)), '\n')) }, "signature is not valid"},
		"signed, but no manifest": {func(e *testEnv) {
			e.put(manifestPath, []byte("{}"))
			e.put(signaturePath, e.signer.Sign([]byte("{}")))
		}, "schema_version"},
		"a byte of the program changed": {func(e *testEnv) { e.put(exePath, []byte("PROGRAM-BYTEZ")) }, "size or digest"},
		"a shorter program":             {func(e *testEnv) { e.put(exePath, []byte("PROGRAM")) }, "size or digest"},
		"a larger program":              {func(e *testEnv) { e.put(exePath, []byte(program+"x")) }, "the program cannot be used"},
		"another system": {func(e *testEnv) {
			r := e.release("1.2.3")
			r.OS = "linux"
			e.place(r, e.signer)
		}, "no program for darwin/arm64"},
		"another chip": {func(e *testEnv) {
			r := e.release("1.2.3")
			r.Arch = "amd64"
			e.place(r, e.signer)
		}, "no program for darwin/arm64"},
		"an older release":      {func(e *testEnv) { e.place(e.release("1.2.2"), e.signer) }, "version"},
		"a newer release":       {func(e *testEnv) { e.place(e.release("1.2.4"), e.signer) }, "version"},
		"a pre-release build":   {func(e *testEnv) { e.deps.Version = "1.2.3-rc.1" }, "version"},
		"manifest too large":    {func(e *testEnv) { e.put(manifestPath, make([]byte, 64<<10+1)) }, "larger than allowed"},
		"signature too large":   {func(e *testEnv) { e.put(signaturePath, make([]byte, 4<<10+1)) }, "larger than allowed"},
		"manifest unreadable":   {func(e *testEnv) { e.priv.FailRead(manifestPath, fs.ErrPermission) }, "the release manifest cannot be used"},
		"no key in the program": {func(e *testEnv) { e.deps.UpdateKeys = Deps{}.UpdateKeys }, "signature is not valid"},
	}
	for what, p := range map[string]string{"the release manifest": manifestPath, "the signature of the release manifest": signaturePath, "the program": exePath} {
		for kind, mk := range map[string]func(*testEnv) func(string) error{"link": link, "pipe": pipe, "directory": dir} {
			cases[what+" is a "+kind] = struct {
				edit   func(e *testEnv)
				detail string
			}{func(e *testEnv) { e.become(p, mk(e)) }, what + " cannot be used"}
			// What is there at the moment it is opened counts.
			cases[what+" becomes a "+kind] = struct {
				edit   func(e *testEnv)
				detail string
			}{func(e *testEnv) {
				done := false
				e.deps.PrivFS = racingFS{PrivFS: e.priv, before: func(opened string) {
					if opened == p && !done {
						done = true
						e.become(p, mk(e))
						e.mark = len(e.priv.Writes()) // those of the test
					}
				}}
			}, what + " cannot be used"}
		}
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			e := newTestEnv(t)
			e.highest("1.0.0")
			record := e.read(root + "/antirollback.json")
			tc.edit(e)
			res := e.runFailing(Request{AllowDevBuild: true})
			wantCode(t, res, codes.BinarySignatureInvalid)
			if !strings.Contains(res.Detail, tc.detail) {
				t.Errorf("detail %q, want %q in it", res.Detail, tc.detail)
			}
			// Not that of the code, which has the program deleted.
			for _, want := range []string{"step 1 of the README", "Do not delete anything in the install directory", "administrator"} {
				if !strings.Contains(res.NextStep, want) {
					t.Errorf("next step %q, want %q in it", res.NextStep, want)
				}
			}
			if len(res.Notes) != 0 || res.Fields["dev_build"] != nil {
				t.Errorf("notes %q, fields %v", res.Notes, res.Fields)
			}
			if len(e.ufs.reads) != 0 {
				t.Error("the bundle was read before the program was checked")
			}
			if got := e.read(root + "/antirollback.json"); got != record {
				t.Errorf("antirollback.json %s, was %s", got, record)
			}
		})
	}
}

// R1.3: each of the three files is read once, and what is written is what was
// checked, whatever has become of the files since.
func TestProgramReplacedAfterCheck(t *testing.T) {
	e := newTestEnv(t)
	want := map[string]string{exePath: program, manifestPath: e.read(manifestPath), signaturePath: e.read(signaturePath)}
	reads := map[string]int{}
	e.deps.PrivFS = racingFS{PrivFS: e.priv, after: func(p string) {
		reads[p]++
		e.put(p, []byte("evil"))
	}}
	before := len(e.priv.Reads())
	wantCode(t, Run(e.deps, Request{}), codes.Installed)
	for p, data := range want {
		if got := e.read(root + "/versions/1.2.3/" + path.Base(p)); got != data {
			t.Errorf("installed %s: %q", path.Base(p), got)
		}
		if reads[p] != 1 {
			t.Errorf("%s was read %d times", p, reads[p])
		}
	}
	for _, r := range e.priv.Reads()[before:] {
		if r.Op == "ReadFile" && want[r.Path] != "" {
			t.Errorf("%s was read by path", r.Path)
		}
	}
}

// R1.8 and R1.9: an expired manifest, and a place the employee can change, do
// not matter to a release build.
func TestProgramAccepted(t *testing.T) {
	for name, edit := range map[string]func(e *testEnv){
		"expired": func(e *testEnv) {
			r := e.release("1.2.3")
			r.Issued, r.Expires = e.clock.Now().Add(-300*24*time.Hour), e.clock.Now().Add(-time.Second)
			e.place(r, e.signer)
		},
		"program owned by the employee": func(e *testEnv) { must(t, e.priv.Chown(exePath, 501, 20)) },
		"directory writable by others":  func(e *testEnv) { must(t, e.priv.Chmod("/usr/local/bin", 0o777)) },
		"in the downloads directory": func(e *testEnv) {
			must(t, e.priv.MkdirAll(downloads, 0o700))
			must(t, e.priv.Chown(downloads, 501, 20))
			e.deps.Executable = downloads + "/remotecc_darwin_arm64"
			e.place(e.release("1.2.3"), e.signer)
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := newTestEnv(t)
			edit(e)
			res := Run(e.deps, Request{})
			wantCode(t, res, codes.Installed)
			if strings.Contains(strings.Join(res.Notes, "\n"), "Warning") {
				t.Errorf("notes %q", res.Notes)
			}
			if got := e.read(root + "/versions/1.2.3/remotecc"); got != program {
				t.Errorf("installed %q", got)
			}
		})
	}
}

// R1.13: a development build has no manifest, and only warns when it runs from
// a place another account can change. It does not raise the highest release.
func TestDevProgram(t *testing.T) {
	const warning = "cannot be checked before it is copied"
	for name, tc := range map[string]struct {
		edit func(*testEnv)
		warn bool
	}{
		"safe":                            {func(*testEnv) {}, false},
		"program owned by the employee":   {func(e *testEnv) { must(t, e.priv.Chown(exePath, 501, 20)) }, true},
		"directory writable by others":    {func(e *testEnv) { must(t, e.priv.Chmod("/usr/local/bin", 0o777)) }, true},
		"directory owned by the employee": {func(e *testEnv) { must(t, e.priv.Chown("/usr/local", 501, 20)) }, true},
	} {
		t.Run(name, func(t *testing.T) {
			e := newTestEnv(t)
			tc.edit(e)
			must(t, e.priv.Remove(manifestPath))
			must(t, e.priv.Remove(signaturePath))
			e.deps.Version = buildinfo.DevVersion
			res := Run(e.deps, Request{AllowDevBuild: true})
			wantCode(t, res, codes.Installed)
			if strings.Contains(strings.Join(res.Notes, "\n"), warning) != tc.warn {
				t.Errorf("notes %q", res.Notes)
			}
			if got := e.highestRelease(); got != "" {
				t.Errorf("highest release %q", got)
			}
		})
	}
}

// Only a regular file of a sensible size is read of a development build too.
func TestDevProgramUnreadable(t *testing.T) {
	for name, mk := range map[string]func(e *testEnv) error{
		"link":      func(e *testEnv) error { return e.priv.Symlink("/etc/hosts", exePath) },
		"pipe":      func(e *testEnv) error { return e.priv.Mknod(exePath, fs.ModeNamedPipe|0o755) },
		"too large": func(e *testEnv) error { return e.priv.WriteFileAtomic(exePath, make([]byte, maxDevProgram+1), 0o755) },
	} {
		t.Run(name, func(t *testing.T) {
			e := newTestEnv(t)
			e.deps.Version = buildinfo.DevVersion
			e.become(exePath, func(string) error { return mk(e) })
			res := e.runFailing(Request{AllowDevBuild: true})
			wantCode(t, res, codes.InternalError)
			if !strings.Contains(res.Detail, "cannot read the running program") || res.NextStep != "" {
				t.Errorf("detail %q, next step %q", res.Detail, res.NextStep)
			}
		})
	}
}

// R1.12: the highest release becomes the higher one of the recorded and the
// installed version, in the one write of antirollback.json.
func TestInstallRaisesHighestRelease(t *testing.T) {
	for _, tc := range []struct{ recorded, want string }{
		{"", "1.2.3"}, {"1.2.2", "1.2.3"}, {"1.2.3-rc.1", "1.2.3"}, {"1.2.3", "1.2.3"},
	} {
		e := newTestEnv(t)
		e.highest(tc.recorded)
		before := len(e.priv.Writes())
		wantCode(t, Run(e.deps, Request{}), codes.Installed)
		if got := e.highestRelease(); got != tc.want {
			t.Errorf("recorded %q: now %q, want %q", tc.recorded, got, tc.want)
		}
		n := 0
		for _, w := range e.priv.Writes()[before:] {
			if w.Path == root+"/antirollback.json" {
				n++
			}
		}
		if n != 1 {
			t.Errorf("recorded %q: antirollback.json was written %d times", tc.recorded, n)
		}
	}
}

// R1.17 and R1.11: with a higher release seen, the version current points at
// installs again, and no other lower one.
func TestReinstallCurrentBelowHighest(t *testing.T) {
	e := newTestEnv(t)
	wantCode(t, Run(e.deps, Request{}), codes.Installed)
	// An update to 1.3.0 was undone.
	must(t, e.store().RaiseHighestRelease("1.3.0", update.Higher))
	must(t, e.store().SetSwitch(&state.Switch{Phase: state.SwitchReturned, From: "1.2.3", To: "1.3.0", Judged: true}))
	reinstall := func() Result {
		e.svc = fake.NewInstalledService(true)
		e.deps.Service = e.svc
		e.ufs.writes = nil
		return Run(e.deps, Request{})
	}
	wantCode(t, reinstall(), codes.Installed)
	if got := e.highestRelease(); got != "1.3.0" {
		t.Errorf("highest release %q", got)
	}
	if target, _ := e.priv.Readlink(root + "/current"); target != "versions/1.2.3" {
		t.Errorf("current -> %q", target)
	}

	for _, v := range []string{"1.2.2", "1.2.4"} {
		e.setVersion(v)
		e.svc = fake.NewInstalledService(true)
		e.deps.Service = e.svc
		e.ufs.writes = nil
		wantCode(t, e.runFailing(Request{}), codes.InstallDowngradeRejected)
	}

	// Without current there is no exception.
	e.setVersion("1.2.3")
	must(t, e.priv.Remove(root+"/current"))
	e.ufs.writes = nil
	wantCode(t, e.runFailing(Request{}), codes.InstallDowngradeRejected)
}

// restartingService runs onStatus before the second Status, the one of
// prepare.
type restartingService struct {
	*fake.Service
	asked    *int
	onStatus func()
}

func (s restartingService) Status() (port.ServiceStatus, error) {
	if *s.asked++; *s.asked == 2 {
		s.onStatus()
	}
	return s.Service.Status()
}

// R1.17: the daemon switches to another version while install waits for the
// lock, or for the daemon to stop, or right before it is asked for its state,
// when it has ended to be restarted.
func TestCurrentChangesWhileWaiting(t *testing.T) {
	setUp := func(t *testing.T) (*testEnv, func()) {
		e := newTestEnv(t)
		wantCode(t, Run(e.deps, Request{}), codes.Installed)
		must(t, e.store().RaiseHighestRelease("1.3.0", update.Higher))
		e.svc = fake.NewInstalledService(true)
		e.deps.Service = e.svc
		return e, func() {
			must(t, e.priv.MkdirAll(root+"/versions/1.3.0", 0o755))
			must(t, e.priv.WriteFileAtomic(root+"/versions/1.3.0/remotecc", []byte("new"), 0o755))
			must(t, e.priv.SymlinkAtomic("versions/1.3.0", root+"/current"))
			e.mark = len(e.priv.Writes())
		}
	}
	check := func(t *testing.T, e *testEnv, res Result) {
		t.Helper()
		wantCode(t, res, codes.InstallDowngradeRejected)
		for _, w := range e.priv.Writes()[e.mark:] {
			if w.Path != root && !strings.HasPrefix(w.Path, root+"/logs") {
				t.Errorf("%s of %s", w.Op, w.Path)
			}
		}
		if target, _ := e.priv.Readlink(root + "/current"); target != "versions/1.3.0" {
			t.Errorf("current -> %q", target)
		}
	}
	t.Run("lock", func(t *testing.T) {
		e, change := setUp(t)
		e.deps.Lock = hookLock{InstanceLock: e.lock, before: change}
		check(t, e, Run(e.deps, Request{}))
		wantCalls(t, e.svc, "Status")
	})
	t.Run("restart", func(t *testing.T) {
		e, change := setUp(t)
		e.svc = fake.NewInstalledService(false)
		e.deps.Service = restartingService{e.svc, new(int), change}
		check(t, e, Run(e.deps, Request{}))
		wantCalls(t, e.svc, "Status", "Status")
	})
	t.Run("stop", func(t *testing.T) {
		e, change := setUp(t)
		e.deps.Service = stoppingService{e.svc, change}
		res := Run(e.deps, Request{})
		check(t, e, res)
		wantCalls(t, e.svc, "Status", "Status", "Stop", "Start")
		if !strings.Contains(res.Detail, "started again") {
			t.Errorf("detail %q", res.Detail)
		}
	})
}

// installed returns the files in the directory of a version.
func (e *testEnv) installed(version string) map[string]string {
	e.t.Helper()
	dir := root + "/versions/" + version
	out := map[string]string{}
	for _, name := range e.list(dir) {
		out[name] = e.read(dir + "/" + name)
	}
	return out
}

// R1.14: the installed program installs again, as when an older program on
// PATH hands over to it.
func TestReinstallFromVersionDirectory(t *testing.T) {
	e := newTestEnv(t)
	wantCode(t, Run(e.deps, Request{}), codes.Installed)
	before := e.installed("1.2.3")
	for _, f := range []string{exePath, manifestPath, signaturePath} {
		must(t, e.priv.Remove(f))
	}
	e.deps.Executable = root + "/versions/1.2.3/remotecc"
	e.svc = fake.NewInstalledService(true)
	e.deps.Service = e.svc
	wantCode(t, Run(e.deps, Request{}), codes.Installed)
	wantPrepared(t, e, "1.2.3")
	if after := e.installed("1.2.3"); len(after) != 3 || len(before) != 3 {
		t.Errorf("versions/1.2.3 holds %q, was %q", after, before)
	}
}

// R1.15: so does a program that an update installed.
func TestReinstallAfterUpdate(t *testing.T) {
	e := newTestEnv(t)
	wantCode(t, Run(e.deps, Request{}), codes.Installed)
	next := e.release("1.3.0")
	next.Program = []byte("NEW-PROGRAM")
	web := &fake.Fetcher{}
	web.Serve(next.Bodies(e.signer))
	u, err := update.NewUpdater(update.Config{Current: "1.2.3", OS: e.deps.OS, Arch: e.deps.Arch, Roots: roots,
		Keys: e.deps.UpdateKeys, Store: e.store(), FS: e.priv, Fetcher: web, Clock: e.clock})
	must(t, err)
	must(t, u.Load())
	must(t, u.Check(t.Context()))
	must(t, u.Apply(t.Context(), func(context.Context, string, string) error { return nil }))
	if target, _ := e.priv.Readlink(root + "/current"); target != "versions/1.3.0" {
		t.Fatalf("current -> %q", target)
	}

	e.deps.Version, e.deps.Executable = "1.3.0", root+"/versions/1.3.0/remotecc"
	e.svc = fake.NewInstalledService(true)
	e.deps.Service = e.svc
	wantCode(t, Run(e.deps, Request{}), codes.Installed)
	if got := e.installed("1.3.0"); len(got) != 3 || got["remotecc"] != "NEW-PROGRAM" {
		t.Errorf("versions/1.3.0 holds %q", got)
	}
	if got := e.versions(); !slices.Equal(got, []string{"1.2.3", "1.3.0"}) {
		t.Errorf("versions %q", got)
	}
	// Uninstall leaves none of it (R1.16).
	res, _ := e.uninstall(nil)
	wantCode(t, res, codes.OK)
	if _, err := e.priv.Lstat(root + "/versions"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("versions/ after uninstall: %v", err)
	}
}

// The manifest or its signature cannot be written: current stays, and the
// daemon runs again.
func TestReleaseFilesCannotBeWritten(t *testing.T) {
	for _, name := range []string{"remotecc-release.json", "remotecc-release.json.minisig"} {
		e := newTestEnv(t)
		wantCode(t, Run(e.deps, Request{}), codes.Installed)
		e.setVersion("1.3.0")
		e.svc = fake.NewInstalledService(true)
		e.deps.Service = e.svc
		e.priv.FailWrite(root+"/versions/1.3.0/"+name, errors.New("disk full"), false)
		res := Run(e.deps, Request{})
		wantCode(t, res, codes.InternalError)
		wantCalls(t, e.svc, "Status", "Status", "Stop", "Start")
		if !strings.Contains(res.Detail, "cannot write "+root+"/versions/1.3.0/"+name) {
			t.Errorf("detail %q", res.Detail)
		}
		if target, _ := e.priv.Readlink(root + "/current"); target != "versions/1.2.3" {
			t.Errorf("current -> %q", target)
		}
		if got := e.highestRelease(); got != "1.2.3" {
			t.Errorf("highest release %q", got)
		}
	}
}

// The files that install looks for are those that a release has.
func TestReleaseFileNames(t *testing.T) {
	manifest, signature := paths.ReleaseFiles(exePath)
	if manifest.Path != manifestPath || signature.Path != signaturePath ||
		path.Base(manifestPath) != update.ManifestAsset || path.Base(signaturePath) != update.SignatureAsset {
		t.Errorf("%+v, %+v", manifest, signature)
	}
}
