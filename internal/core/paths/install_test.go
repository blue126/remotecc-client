package paths

import (
	"errors"
	"io/fs"
	"path"
	"reflect"
	"strings"
	"testing"

	"github.com/blue126/remotecc-client/internal/port"
	"github.com/blue126/remotecc-client/internal/port/fake"
)

const installRoot = "/Library/Application Support/remotecc"

var darwinRoots = Roots{Program: installRoot, Data: installRoot}

func TestInstallTable(t *testing.T) {
	got, err := installTable("darwin", darwinRoots)
	if err != nil {
		t.Fatal(err)
	}
	r := installRoot + "/"
	want := []InstallEntry{
		{Path: r + "versions", Kind: KindDir, Mode: 0o755},
		{Path: r + "current", Kind: KindSymlink},
		{Path: r + "staged", Kind: KindDir, Mode: 0o755},
		{Path: r + "logs", Kind: KindDir, Mode: 0o700},
		{Path: r + "run", Kind: KindDir, Mode: 0o755},
		{Path: r + "state.json", Kind: KindFile, Mode: 0o600, Exact: true},
		{Path: r + "antirollback.json", Kind: KindFile, Mode: 0o600, Exact: true},
		{Path: r + "device.json", Kind: KindFile, Mode: 0o600, Exact: true},
		{Path: r + "wg.key", Kind: KindFile, Mode: 0o600, Exact: true},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("table\n%+v\nwant\n%+v", got, want)
	}
	if path.Dir(controlEndpoint("darwin")) != r+"run" {
		t.Error("the endpoint directory is not run/")
	}
	if _, err := installTable("darwin", Roots{Program: "rel", Data: "/d"}); !errors.Is(err, ErrRoots) {
		t.Errorf("relative roots: %v", err)
	}
	if _, err := installTable("windows", Roots{Program: `C:\p`, Data: `C:\d`}); !errors.Is(err, ErrNoCurrent) {
		t.Errorf("windows: %v", err)
	}
}

// goodInstall returns a complete installation in a fake file system.
func goodInstall(t *testing.T) *fake.PrivFS {
	t.Helper()
	f := fake.NewPrivFS()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	r := installRoot + "/"
	must(f.MkdirAll(r+"versions/1.0.0", 0o755))
	must(f.MkdirAll(r+"staged", 0o755))
	must(f.MkdirAll(r+"run", 0o755))
	must(f.MkdirAll(r+"logs", 0o700))
	must(f.Symlink("versions/1.0.0", r+"current"))
	must(f.WriteFileAtomic(r+"versions/1.0.0/remotecc", []byte("bin"), 0o755))
	for _, n := range []string{"state.json", "antirollback.json", "device.json", "wg.key"} {
		must(f.WriteFileAtomic(r+n, []byte("x"), 0o600))
	}
	return f
}

func TestCheckInstallAccepts(t *testing.T) {
	for name, change := range map[string]func(*testing.T, *fake.PrivFS){
		"complete": func(*testing.T, *fake.PrivFS) {},
		"partly missing": func(t *testing.T, f *fake.PrivFS) {
			for _, n := range []string{"staged", "wg.key", "current", "run"} {
				if err := f.Remove(installRoot + "/" + n); err != nil {
					t.Fatal(err)
				}
			}
		},
		"absolute current": func(t *testing.T, f *fake.PrivFS) {
			_ = f.Remove(installRoot + "/current")
			if err := f.Symlink(installRoot+"/versions/1.0.0", installRoot+"/current"); err != nil {
				t.Fatal(err)
			}
		},
		"narrower modes": func(t *testing.T, f *fake.PrivFS) {
			_ = f.Chmod(installRoot+"/run", 0o711)
			_ = f.Chmod(installRoot+"/logs", 0o500)
			_ = f.Chmod("/Library", 0o700)
		},
		"group not root": func(t *testing.T, f *fake.PrivFS) {
			_ = f.Chown("/Library", 0, 80) // root:admin, as on macOS
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := goodInstall(t)
			change(t, f)
			writes := len(f.Writes())
			if err := checkInstall("darwin", f, darwinRoots); err != nil {
				t.Fatal(err)
			}
			if len(f.Writes()) != writes {
				t.Error("the check wrote")
			}
		})
	}
	t.Run("nothing installed", func(t *testing.T) {
		if err := checkInstall("darwin", fake.NewPrivFS(), darwinRoots); err != nil {
			t.Fatal(err)
		}
	})
}

func TestCheckInstallRefuses(t *testing.T) {
	r := installRoot + "/"
	relink := func(target string) func(*testing.T, *fake.PrivFS) {
		return func(t *testing.T, f *fake.PrivFS) {
			if err := f.Remove(r + "current"); err != nil {
				t.Fatal(err)
			}
			if err := f.Symlink(target, r+"current"); err != nil {
				t.Fatal(err)
			}
		}
	}
	chmod := func(p string, m fs.FileMode) func(*testing.T, *fake.PrivFS) {
		return func(t *testing.T, f *fake.PrivFS) {
			if err := f.Chmod(p, m); err != nil {
				t.Fatal(err)
			}
		}
	}
	chown := func(p string, uid uint32) func(*testing.T, *fake.PrivFS) {
		return func(t *testing.T, f *fake.PrivFS) {
			if err := f.Chown(p, uid, 20); err != nil {
				t.Fatal(err)
			}
		}
	}
	// replace makes p a symbolic link to a copy elsewhere that passes on its
	// own.
	replace := func(p string) func(*testing.T, *fake.PrivFS) {
		return func(t *testing.T, f *fake.PrivFS) {
			moved := goodInstallAt(t, f, "/Users/Shared/evil")
			removeTree(t, f, p)
			if err := f.Symlink(moved, p); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, tc := range []struct {
		name   string
		change func(*testing.T, *fake.PrivFS)
		path   string
		rule   string
	}{
		{"ancestor group-writable", chmod("/Library", 0o775), "/Library", "writable"},
		{"ancestor writable by others", chmod("/Library/Application Support", 0o757), "/Library/Application Support", "writable"},
		{"root directory writable", chmod("/", 0o1777), "/", "writable"},
		{"ancestor not root", chown("/Library", 501), "/Library", "not root"},
		{"install directory not root", chown(installRoot, 501), installRoot, "not root"},
		{"install directory writable", chmod(installRoot, 0o775), installRoot, "writable"},
		{"install directory a link", replace(installRoot), installRoot, "symbolic link"},
		{"ancestor a link", replace("/Library/Application Support"), "/Library/Application Support", "symbolic link"},
		{"wg.key 0644", chmod(r+"wg.key", 0o644), r + "wg.key", "is not 0600"},
		{"wg.key 0400", chmod(r+"wg.key", 0o400), r + "wg.key", "is not 0600"},
		{"wg.key 0644 after missing entries", func(t *testing.T, f *fake.PrivFS) {
			for _, n := range []string{"current", "staged", "run", "logs"} {
				if err := f.Remove(r + n); err != nil {
					t.Fatal(err)
				}
			}
			chmod(r+"wg.key", 0o644)(t, f)
		}, r + "wg.key", "is not 0600"},
		{"state.json not root", chown(r+"state.json", 501), r + "state.json", "not root"},
		{"device.json setuid", chmod(r+"device.json", 0o600|fs.ModeSetuid), r + "device.json", "is not 0600"},
		{"state.json a directory", func(t *testing.T, f *fake.PrivFS) {
			_ = f.Remove(r + "state.json")
			_ = f.MkdirAll(r+"state.json", 0o700)
		}, r + "state.json", "not a regular file"},
		{"antirollback.json a link", func(t *testing.T, f *fake.PrivFS) {
			_ = f.Remove(r + "antirollback.json")
			_ = f.Symlink("/etc/passwd", r+"antirollback.json")
		}, r + "antirollback.json", "not a regular file"},
		{"logs wider", chmod(r+"logs", 0o750), r + "logs", "wider"},
		{"run writable", chmod(r+"run", 0o775), r + "run", "wider"},
		{"run sticky", chmod(r+"run", 0o755|fs.ModeSticky), r + "run", "wider"},
		{"versions not root", chown(r+"versions", 501), r + "versions", "not root"},
		{"staged a file", func(t *testing.T, f *fake.PrivFS) {
			_ = f.Remove(r + "staged")
			_ = f.WriteFileAtomic(r+"staged", nil, 0o644)
		}, r + "staged", "not a directory"},
		{"current outside versions", relink("/etc"), r + "current", "directly in"},
		{"binary group-writable", chmod(r+"versions/1.0.0/remotecc", 0o775), r + "versions/1.0.0/remotecc", "wider than 0755"},
		{"binary not root", chown(r+"versions/1.0.0/remotecc", 501), r + "versions/1.0.0/remotecc", "not root"},
		{"current deeper", relink("versions/1.0.0/sub"), r + "current", "directly in"},
		{"current escapes", relink("versions/../logs"), r + "current", "directly in"},
		{"current is versions", relink("versions"), r + "current", "directly in"},
		{"current dangling", relink("versions/2.0.0"), r + "current", "does not exist"},
		{"current not a link", func(t *testing.T, f *fake.PrivFS) {
			_ = f.Remove(r + "current")
			_ = f.MkdirAll(r+"current", 0o755)
		}, r + "current", "not a symbolic link"},
		{"current link not root", chown(r+"current", 501), r + "current", "not root"},
		{"version writable", chmod(r+"versions/1.0.0", 0o777), r + "versions/1.0.0", "wider"},
		{"version not root", chown(r+"versions/1.0.0", 501), r + "versions/1.0.0", "not root"},
		{"version a link", func(t *testing.T, f *fake.PrivFS) {
			_ = f.MkdirAll("/Users/Shared/v", 0o755)
			_ = f.Symlink("/Users/Shared/v", r+"versions/2.0.0")
			relink("versions/2.0.0")(t, f)
		}, r + "versions/2.0.0", "not a directory"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := goodInstall(t)
			tc.change(t, f)
			writes := len(f.Writes())
			err := checkInstall("darwin", f, darwinRoots)
			var ie *InstallError
			if !errors.Is(err, ErrInstallUnsafe) || !errors.As(err, &ie) {
				t.Fatalf("got %v", err)
			}
			if ie.Path != tc.path || !strings.Contains(ie.Rule, tc.rule) {
				t.Errorf("got %q: %q, want %q: %q", ie.Path, ie.Rule, tc.path, tc.rule)
			}
			if len(f.Writes()) != writes {
				t.Error("the check wrote")
			}
		})
	}
}

// goodInstallAt makes a complete installation at dir in f and returns dir.
func goodInstallAt(t *testing.T, f *fake.PrivFS, dir string) string {
	t.Helper()
	if err := f.MkdirAll(dir+"/versions/1.0.0", 0o755); err != nil {
		t.Fatal(err)
	}
	return dir
}

// removeTree removes p and everything below it.
func removeTree(t *testing.T, f *fake.PrivFS, p string) {
	t.Helper()
	if entries, err := f.ReadDir(p); err == nil {
		for _, e := range entries {
			removeTree(t, f, path.Join(p, e.Name()))
		}
	}
	if err := f.Remove(p); err != nil {
		t.Fatal(err)
	}
}

// failingFS fails Owner for one path.
type failingFS struct {
	port.PrivFS
	path string
	err  error
}

func (f failingFS) Owner(p string) (uint32, uint32, error) {
	if p == f.path {
		return 0, 0, f.err
	}
	return f.PrivFS.Owner(p)
}

func TestCheckInstallCannotDescribe(t *testing.T) {
	bad := errors.New("io error")
	f := goodInstall(t)
	err := checkInstall("darwin", failingFS{PrivFS: f, path: "/Library", err: bad}, darwinRoots)
	if !errors.Is(err, ErrInstallUnsafe) || !errors.Is(err, bad) {
		t.Fatalf("Owner fails: %v", err)
	}
	f.Err = bad
	if err := checkInstall("darwin", f, darwinRoots); !errors.Is(err, ErrInstallUnsafe) || !errors.Is(err, bad) {
		t.Fatalf("Lstat fails: %v", err)
	}
}

func TestCheckInstallRootsAndWindows(t *testing.T) {
	f := fake.NewPrivFS()
	if err := checkInstall("darwin", f, Roots{Program: "p", Data: "/d"}); !errors.Is(err, ErrRoots) {
		t.Errorf("relative roots: %v", err)
	}
	if err := checkInstall("windows", f, Roots{Program: `C:\p`, Data: `C:\d`}); err != nil {
		t.Errorf("windows: %v", err)
	}
	if err := checkInstall("windows", f, Roots{Program: `p`, Data: `C:\d`}); !errors.Is(err, ErrRoots) {
		t.Errorf("windows relative roots: %v", err)
	}
	if len(f.Reads()) != 0 {
		t.Error("windows reads")
	}
	// Separate roots: both chains are checked.
	if err := f.MkdirAll("/opt/data", 0o755); err != nil {
		t.Fatal(err)
	}
	_ = f.Chmod("/opt", 0o777)
	if err := checkInstall("linux", f, Roots{Program: "/usr/local/p", Data: "/opt/data"}); !errors.Is(err, ErrInstallUnsafe) {
		t.Errorf("data root under a writable directory: %v", err)
	}
}
