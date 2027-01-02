package paths

import (
	"errors"
	"path"
	"reflect"
	"runtime"
	"slices"
	"testing"
	"time"
)

func TestVersionPaths(t *testing.T) {
	r := installRoot + "/"
	if got, err := versionsDir("darwin", darwinRoots); err != nil || got != r+"versions" {
		t.Errorf("versions: %q, %v", got, err)
	}
	if got, err := versionDir("darwin", darwinRoots, "1.2.3-rc.1+b"); err != nil || got != r+"versions/1.2.3-rc.1+b" {
		t.Errorf("version dir: %q, %v", got, err)
	}
	if got, err := versionBinary("darwin", darwinRoots, "1.2.3"); err != nil || got != r+"versions/1.2.3/remotecc" {
		t.Errorf("binary: %q, %v", got, err)
	}
	link, target, err := currentLink("darwin", darwinRoots, "1.2.3")
	if err != nil || link != r+"current" || target != "versions/1.2.3" {
		t.Errorf("current: %q %q %v", link, target, err)
	}
	// The link target is what CheckInstall accepts and LinkVersion reads.
	if v, ok := LinkVersion(darwinRoots, target); !ok || v != "1.2.3" {
		t.Errorf("link version: %q %v", v, ok)
	}
	if v, ok := LinkVersion(darwinRoots, r+"versions/0.9.0"); !ok || v != "0.9.0" {
		t.Errorf("absolute link version: %q %v", v, ok)
	}
	for _, bad := range []string{"versions", "versions/../x", "/etc", "versions/a/b", "../versions/1.0.0", ""} {
		if v, ok := LinkVersion(darwinRoots, bad); ok {
			t.Errorf("%q names version %q", bad, v)
		}
	}
	for _, bad := range []string{"", ".", "..", "1/2", `1\2`, "1\x00"} {
		if _, err := versionDir("darwin", darwinRoots, bad); !errors.Is(err, ErrName) {
			t.Errorf("version %q: %v", bad, err)
		}
		if _, _, err := currentLink("darwin", darwinRoots, bad); !errors.Is(err, ErrName) {
			t.Errorf("current for %q: %v", bad, err)
		}
	}
	if _, err := versionsDir("darwin", Roots{Program: "rel", Data: "/x"}); !errors.Is(err, ErrRoots) {
		t.Errorf("relative roots: %v", err)
	}
	win := Roots{Program: `C:\Program Files\remotecc`, Data: `C:\ProgramData\remotecc`}
	if got, err := versionBinary("windows", win, "1.0.0"); err != nil || got != `C:\Program Files\remotecc\versions\1.0.0\remotecc.exe` {
		t.Errorf("windows binary: %q, %v", got, err)
	}
	if _, _, err := currentLink("windows", win, "1.0.0"); !errors.Is(err, ErrNoCurrent) {
		t.Errorf("windows current: %v", err)
	}
}

// The manifest and the signature are beside the program, wherever that is.
func TestReleaseFiles(t *testing.T) {
	for _, tc := range []struct{ goos, program, dir string }{
		{"darwin", "/usr/local/bin/remotecc", "/usr/local/bin/"},
		{"darwin", `/Users/a/x\y/remotecc-1.2.3`, `/Users/a/x\y/`},
		{"linux", "/remotecc", "/"},
		{"windows", `C:\p\versions\1.2.3\remotecc.exe`, `C:\p\versions\1.2.3\`},
		{"windows", `C:/p/remotecc.exe`, `C:/p/`},
	} {
		manifest, signature := releaseFiles(tc.goos, tc.program)
		if manifest != (File{tc.dir + "remotecc-release.json", 0o644}) || signature != (File{tc.dir + "remotecc-release.json.minisig", 0o644}) {
			t.Errorf("%s: %+v, %+v", tc.program, manifest, signature)
		}
	}
}

func TestStaged(t *testing.T) {
	r := installRoot + "/staged"
	got, err := staged("darwin", darwinRoots)
	want := StagedSet{
		Dir:       r,
		Program:   File{Path: r + "/remotecc", Mode: 0o755},
		Manifest:  File{Path: r + "/remotecc-release.json", Mode: 0o644},
		Signature: File{Path: r + "/remotecc-release.json.minisig", Mode: 0o644},
	}
	if err != nil || got != want {
		t.Errorf("%+v, %v", got, err)
	}
	win, err := staged("windows", Roots{Program: `C:\p`, Data: `D:\d`})
	if err != nil || win.Dir != `C:\p\staged` || win.Program.Path != `C:\p\staged\remotecc.exe` || win.Manifest.Path != `C:\p\staged\remotecc-release.json` {
		t.Errorf("windows: %+v, %v", win, err)
	}
	if _, err := staged("darwin", Roots{Program: "rel", Data: "/x"}); !errors.Is(err, ErrRoots) {
		t.Errorf("relative roots: %v", err)
	}

	// The install check and uninstall know the directory; uninstall takes
	// every file in it.
	table, err := installTable("darwin", darwinRoots)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(table, InstallEntry{Path: got.Dir, Kind: KindDir, Mode: StagedDirMode}) {
		t.Error("staged/ is not in the install table")
	}
	entries, err := uninstallEntries("darwin", darwinRoots)
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(entries, func(e UninstallEntry) bool { return e.Path == got.Dir })
	for _, f := range []File{got.Program, got.Manifest, got.Signature} {
		if i < 0 || !entries[i].Contents[0].Matches(path.Base(f.Path), f.Mode) {
			t.Errorf("uninstall does not remove %s", f.Path)
		}
	}
}

func TestInstallLockFile(t *testing.T) {
	f, err := installLockFile("darwin", darwinRoots)
	if err != nil || f.Path != installRoot+"/install.lock" || f.Mode != 0o600 {
		t.Errorf("%+v, %v", f, err)
	}
	if lock, _ := lockFile("darwin", darwinRoots); lock.Path == f.Path {
		t.Error("install shares the lock of the daemon")
	}
	if _, err := installLockFile("darwin", Roots{}); !errors.Is(err, ErrRoots) {
		t.Errorf("%v", err)
	}
}

// The place earlier versions of the client used.
func TestEarlierEmployeePaths(t *testing.T) {
	for goos, want := range map[string][]string{
		"darwin":  {"/Users/alice", "/Users/alice/EmployeeWorkspace", "/Users/alice/EmployeeWorkspace/remotecc", "/Users/alice/EmployeeWorkspace/remotecc/demo"},
		"windows": {`C:\Users\alice`, `C:\Users\alice\EmployeeWorkspace`, `C:\Users\alice\EmployeeWorkspace\remotecc`, `C:\Users\alice\EmployeeWorkspace\remotecc\demo`},
	} {
		home := want[0] + map[string]string{"darwin": "/", "windows": `\`}[goos]
		if got, err := earlierEmployeeStateParents(goos, home); err != nil || !reflect.DeepEqual(got, want[:3]) {
			t.Errorf("%s parents: %q, %v", goos, got, err)
		}
		if got, err := earlierEmployeeStateDir(goos, home, "demo"); err != nil || got != want[3] {
			t.Errorf("%s state dir: %q, %v", goos, got, err)
		}
	}
	if _, err := EarlierEmployeeStateDir("rel", "demo"); !errors.Is(err, ErrRoots) {
		t.Errorf("relative home: %v", err)
	}
	if _, err := EarlierEmployeeStateParents("rel"); !errors.Is(err, ErrRoots) {
		t.Errorf("parents of a relative home: %v", err)
	}
	if _, err := earlierEmployeeStateDir("darwin", "/Users/alice", "a/b"); !errors.Is(err, ErrName) {
		t.Errorf("device a/b: %v", err)
	}
}

func TestEmployeePaths(t *testing.T) {
	if got, err := employeeStateDir("darwin", "/Users/alice/", "demo"); err != nil || got != "/Users/alice/.remotecc/demo" {
		t.Errorf("state dir: %q, %v", got, err)
	}
	got, err := employeeStateParents("darwin", "/Users/alice/")
	if want := []string{"/Users/alice", "/Users/alice/.remotecc"}; err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("parents: %q, %v", got, err)
	}
	if got, err := downloadsDir("darwin", "/Users/alice"); err != nil || got != "/Users/alice/Downloads" {
		t.Errorf("downloads: %q, %v", got, err)
	}
	if got, err := employeeStateDir("windows", `C:\Users\alice\`, "demo"); err != nil || got != `C:\Users\alice\.remotecc\demo` {
		t.Errorf("windows state dir: %q, %v", got, err)
	}
	if got, err := employeeStateParents("windows", `C:\Users\alice\`); err != nil || !reflect.DeepEqual(got, []string{`C:\Users\alice`, `C:\Users\alice\.remotecc`}) {
		t.Errorf("windows parents: %q, %v", got, err)
	}
	for _, home := range []string{"", "Users/alice", "~"} {
		if _, err := employeeStateDir("darwin", home, "demo"); !errors.Is(err, ErrRoots) {
			t.Errorf("home %q: %v", home, err)
		}
		if _, err := downloadsDir("darwin", home); !errors.Is(err, ErrRoots) {
			t.Errorf("downloads of %q: %v", home, err)
		}
		if _, err := employeeStateParents("darwin", home); !errors.Is(err, ErrRoots) {
			t.Errorf("parents of %q: %v", home, err)
		}
	}
	for _, id := range []string{"", "..", "a/b"} {
		if _, err := employeeStateDir("darwin", "/Users/alice", id); !errors.Is(err, ErrName) {
			t.Errorf("device %q: %v", id, err)
		}
	}
}

func TestLegacyPaths(t *testing.T) {
	const legacy = "/Users/alice/EmployeeWorkspace/devices/oci-hub"
	if got, err := legacyStateRoot("darwin", "/Users/alice/"); err != nil || got != legacy {
		t.Errorf("root: %q, %v", got, err)
	}
	if got, err := legacyMarker("darwin", "/Users/alice"); err != nil || got != legacy+"/.workspace-onboarding" {
		t.Errorf("marker: %q, %v", got, err)
	}
	if got, err := legacyDeviceDir("darwin", "/Users/alice", "demo"); err != nil || got != legacy+"/demo" {
		t.Errorf("device dir: %q, %v", got, err)
	}
	if got, err := legacyManifest("darwin", "/Users/alice", "demo"); err != nil || got != legacy+"/demo/manifest.json" {
		t.Errorf("manifest: %q, %v", got, err)
	}
	if got, err := legacyManifest("windows", `C:\Users\alice\`, "demo"); err != nil || got != `C:\Users\alice\EmployeeWorkspace\devices\oci-hub\demo\manifest.json` {
		t.Errorf("windows manifest: %q, %v", got, err)
	}
	for _, home := range []string{"", "Users/alice", "~"} {
		if _, err := legacyStateRoot("darwin", home); !errors.Is(err, ErrRoots) {
			t.Errorf("root of %q: %v", home, err)
		}
		if _, err := legacyMarker("darwin", home); !errors.Is(err, ErrRoots) {
			t.Errorf("marker of %q: %v", home, err)
		}
		if _, err := legacyManifest("darwin", home, "demo"); !errors.Is(err, ErrRoots) {
			t.Errorf("manifest of %q: %v", home, err)
		}
	}
	for _, id := range []string{"", "..", "a/b"} {
		if _, err := legacyManifest("darwin", "/Users/alice", id); !errors.Is(err, ErrName) {
			t.Errorf("device %q: %v", id, err)
		}
		if _, err := legacyDeviceDir("darwin", "/Users/alice", id); !errors.Is(err, ErrName) {
			t.Errorf("device dir %q: %v", id, err)
		}
	}
	if got, err := legacyConf("darwin", "/Users/alice", "demo", "wh-12345678"); err != nil || got != legacy+"/demo/wh-12345678.conf" {
		t.Errorf("conf: %q, %v", got, err)
	}
	if got, err := legacyConf("windows", `C:\Users\alice`, "demo", "wh-1"); err != nil || got != `C:\Users\alice\EmployeeWorkspace\devices\oci-hub\demo\wh-1.conf` {
		t.Errorf("windows conf: %q, %v", got, err)
	}
	if _, err := legacyConf("darwin", "Users/alice", "demo", "wh-1"); !errors.Is(err, ErrRoots) {
		t.Errorf("conf of a relative home: %v", err)
	}
	for _, c := range [][2]string{{"..", "wh-1"}, {"demo", ""}, {"demo", "a/b"}, {"demo", ".."}, {"demo", `a\b`}} {
		if _, err := legacyConf("darwin", "/Users/alice", c[0], c[1]); !errors.Is(err, ErrName) {
			t.Errorf("conf of %q: %v", c, err)
		}
	}
	if got, err := legacyArchiveDir("darwin", "/Users/alice"); err != nil || got != legacy+"/.archive" {
		t.Errorf("archive dir: %q, %v", got, err)
	}
	at := time.Date(2026, 12, 9, 1, 2, 3, 0, time.FixedZone("CST", 8*3600)) // 2026-12-08 17:02:03 UTC
	if got, err := legacyArchiveTarget("darwin", "/Users/alice", "demo", at); err != nil || got != legacy+"/.archive/demo-20261208-170203" {
		t.Errorf("archive target: %q, %v", got, err)
	}
	if _, err := legacyArchiveTarget("darwin", "Users/alice", "demo", at); !errors.Is(err, ErrRoots) {
		t.Errorf("archive target of a relative home: %v", err)
	}
	for _, id := range []string{"", "..", "a/b"} {
		if _, err := legacyArchiveTarget("darwin", "/Users/alice", id, at); !errors.Is(err, ErrName) {
			t.Errorf("archive target of %q: %v", id, err)
		}
	}
	if got, err := LegacyArchiveTarget(home(), "demo", at); err != nil || got == "" {
		t.Errorf("LegacyArchiveTarget: %q, %v", got, err)
	}
	if got, err := LegacyArchiveDir(home()); err != nil || got == "" {
		t.Errorf("LegacyArchiveDir: %q, %v", got, err)
	}
	for name, want := range map[string]bool{
		"alice-20250101-120000":     true,
		"alice-99999999-999999":     true,
		"alice-mac-20250101-120000": false,
		"alice-20250101-12000":      false,
		"alice-20250101-1200000":    false,
		"alice-20250101_120000":     false,
		"alice-2025010a-120000":     false,
		"alice20250101-120000":      false,
		"bob-20250101-120000":       false,
		"alice-20250101-120000/x":   false,
	} {
		if got := IsLegacyArchiveOf(name, "alice"); got != want {
			t.Errorf("IsLegacyArchiveOf(%q, alice) = %v", name, got)
		}
	}
	if IsLegacyArchiveOf("..-20250101-120000", "..") {
		t.Error("a device ID that is not a component")
	}
	if got, err := LegacyConf(home(), "demo", "wh-1"); err != nil || got == "" {
		t.Errorf("LegacyConf: %q, %v", got, err)
	}
	// The public functions are those of this system.
	if got, err := LegacyManifest(home(), "demo"); err != nil || got == "" {
		t.Errorf("LegacyManifest: %q, %v", got, err)
	}
}

// home is a home directory on this system, for the public functions.
func home() string {
	if runtime.GOOS == "windows" {
		return `C:\Users\alice`
	}
	return "/Users/alice"
}

func TestIsTemp(t *testing.T) {
	const hex = "0123456789abcdef"
	for name, want := range map[string]bool{
		".state.json.tmp-" + hex: true, ".current.tmp-" + hex: true, ".x.tmp-" + hex: true, "..x.tmp-" + hex: true,
		".a.tmp-" + hex + ".tmp-" + hex: true,

		"": false, ".": false, "state.json": false, "state.json.tmp-" + hex: false, ".tmp-" + hex: false,
		".state.json.tmp-": false, ".state.json.tmp-" + hex[1:]: false, ".state.json.tmp-0" + hex: false,
		".state.json.tmp-0123456789ABCDEF": false, ".state.json.tmp-0123456789abcdeg": false,
		".state.json.tmp." + hex: false, ".state.json.tmp-" + hex + "~": false,
	} {
		if got := IsTemp(name); got != want {
			t.Errorf("%q: %v", name, got)
		}
	}
}
