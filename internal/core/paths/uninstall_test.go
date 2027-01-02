package paths

import (
	"errors"
	"io/fs"
	"reflect"
	"testing"
	"time"
)

func TestUninstallEntries(t *testing.T) {
	const r = "/Library/Application Support/remotecc"
	got, err := uninstallEntries("darwin", Roots{Program: r, Data: r})
	if err != nil {
		t.Fatal(err)
	}
	var paths []string
	kinds := map[string]Kind{}
	for _, e := range got {
		paths = append(paths, e.Path)
		kinds[e.Path] = e.Kind
	}
	want := []string{r + "/current", r + "/versions", r + "/staged", r + "/logs", r + "/run", r + "/wg.key", r + "/state.json", r + "/device.json"}
	if !reflect.DeepEqual(paths, want) {
		t.Fatalf("paths %q, want %q", paths, want)
	}
	for p, k := range map[string]Kind{r + "/versions": KindDir, r + "/current": KindSymlink, r + "/staged": KindDir, r + "/logs": KindDir,
		r + "/run": KindDir, r + "/wg.key": KindFile, r + "/state.json": KindFile, r + "/device.json": KindFile} {
		if kinds[p] != k {
			t.Errorf("%s: %v, want %v", p, kinds[p], k)
		}
	}
	// What is kept is never in it.
	kept, err := keptFiles("darwin", Roots{Program: r, Data: r})
	if err != nil || !reflect.DeepEqual(kept, []string{r + "/antirollback.json", r + "/install.lock", r + "/daemon.lock"}) {
		t.Errorf("kept %q, %v", kept, err)
	}
	for _, k := range kept {
		for _, p := range paths {
			if p == k {
				t.Errorf("%s is removed", k)
			}
		}
	}
	// versions/<v>/ with the program, its manifest and signature, files in staged/ and logs/, the socket in run/.
	versions := got[1].Contents
	if len(versions) != 1 || !versions[0].Matches("1.2.3", fs.ModeDir|0o755) || versions[0].Matches("1.2.3", 0o755) {
		t.Fatalf("versions %+v", versions)
	}
	var names []string
	for _, c := range versions[0].Contents {
		names = append(names, c.Name)
		if !c.Matches(c.Name, 0o644) || c.Matches("other", 0o644) || c.Matches(c.Name, fs.ModeSymlink) {
			t.Errorf("%+v", c)
		}
	}
	if !reflect.DeepEqual(names, []string{"remotecc", "remotecc-release.json", "remotecc-release.json.minisig"}) {
		t.Errorf("versions/<v>/ %q", names)
	}
	for _, i := range []int{2, 3} {
		c := got[i].Contents
		if len(c) != 1 || !c[0].Matches("anything", 0o600) || c[0].Matches("dir", fs.ModeDir|0o700) || c[0].Matches("link", fs.ModeSymlink) {
			t.Errorf("%s: %+v", got[i].Path, c)
		}
	}
	run := got[4].Contents
	if len(run) != 1 || !run[0].Matches("remotecc.sock", fs.ModeSocket|0o666) || run[0].Matches("remotecc.sock", 0o600) || run[0].Matches("x.sock", fs.ModeSocket) {
		t.Errorf("run %+v", run)
	}

	// Linux: the endpoint is not in the install directory.
	got, err = uninstallEntries("linux", Roots{Program: "/opt/remotecc", Data: "/opt/remotecc"})
	if err != nil || len(got) != 7 {
		t.Errorf("linux: %+v, %v", got, err)
	}
	if _, err := uninstallEntries("windows", Roots{Program: `C:\p`, Data: `C:\d`}); !errors.Is(err, ErrNoCurrent) {
		t.Errorf("windows: %v", err)
	}
	if _, err := uninstallEntries("darwin", Roots{Program: "rel", Data: r}); !errors.Is(err, ErrRoots) {
		t.Errorf("relative: %v", err)
	}
	if _, err := keptFiles("darwin", Roots{}); !errors.Is(err, ErrRoots) {
		t.Errorf("kept, relative: %v", err)
	}
}

func TestKindIs(t *testing.T) {
	for _, tc := range []struct {
		k    Kind
		m    fs.FileMode
		want bool
	}{
		{KindDir, fs.ModeDir, true}, {KindDir, 0, false},
		{KindFile, 0o600, true}, {KindFile, fs.ModeSymlink, false}, {KindFile, fs.ModeSocket, false},
		{KindSymlink, fs.ModeSymlink, true}, {KindSymlink, fs.ModeDir, false},
		{KindSocket, fs.ModeSocket, true}, {KindSocket, 0, false},
		{Kind(0), 0, false},
	} {
		if got := tc.k.Is(tc.m); got != tc.want {
			t.Errorf("%v.Is(%v) = %v", tc.k, tc.m, got)
		}
	}
	if KindSocket.String() != "socket" {
		t.Error(KindSocket.String())
	}
}

// An employee state directory is archived beside itself, wherever it is.
func TestEmployeeArchivePaths(t *testing.T) {
	at := time.Date(2026, 12, 10, 1, 2, 3, 0, time.FixedZone("x", 8*3600))
	for _, tc := range []struct{ goos, stateDir, dir, target string }{
		{"darwin", "/Users/alice/.remotecc/demo", "/Users/alice/.remotecc/.archive", "/Users/alice/.remotecc/.archive/demo-20261209-170203"},
		{"darwin", "/Users/alice/EmployeeWorkspace/remotecc/demo/", "/Users/alice/EmployeeWorkspace/remotecc/.archive", "/Users/alice/EmployeeWorkspace/remotecc/.archive/demo-20261209-170203"},
		{"windows", `C:\Users\alice\.remotecc\demo`, `C:\Users\alice\.remotecc\.archive`, `C:\Users\alice\.remotecc\.archive\demo-20261209-170203`},
	} {
		if got, err := employeeArchiveDir(tc.goos, tc.stateDir); err != nil || got != tc.dir {
			t.Errorf("dir of %s: %q, %v", tc.stateDir, got, err)
		}
		if got, err := employeeArchiveTarget(tc.goos, tc.stateDir, at); err != nil || got != tc.target {
			t.Errorf("target of %s: %q, %v", tc.stateDir, got, err)
		}
	}
	for _, tc := range []struct {
		goos, stateDir string
		want           error
	}{
		{"darwin", "", ErrRoots}, {"darwin", "rel/demo", ErrRoots}, {"darwin", "/", ErrName}, {"windows", `C:\`, ErrName},
	} {
		if _, err := employeeArchiveDir(tc.goos, tc.stateDir); !errors.Is(err, tc.want) {
			t.Errorf("dir of %q: %v", tc.stateDir, err)
		}
		if _, err := employeeArchiveTarget(tc.goos, tc.stateDir, at); !errors.Is(err, tc.want) {
			t.Errorf("target of %q: %v", tc.stateDir, err)
		}
	}
	if _, err := EmployeeArchiveDir("rel"); !errors.Is(err, ErrRoots) {
		t.Errorf("relative dir: %v", err)
	}
	if _, err := EmployeeArchiveTarget("rel", at); !errors.Is(err, ErrRoots) {
		t.Errorf("relative target: %v", err)
	}
}
