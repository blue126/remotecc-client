package darwin

// The root test of the check of the install directory (AD-14) on real
// owners and modes. It needs root and is meant for an isolated test Mac:
//
//	go test -c -o darwin.test ./internal/platform/darwin
//	sudo env -i REMOTECC_ROOT_TESTS=1 ./darwin.test -test.run RootInstallCheck -test.v
//
// Only "--- PASS" counts; a SKIP proves nothing. Keep the output.

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/blue126/remotecc-client/internal/core/paths"
)

// nobody is the uid and gid of the account nobody, which owns nothing of
// an installation.
const nobody = -2

// TestRootInstallCheck builds an installation in a directory of its own
// under /Library/Application Support, owned by root, and checks it with
// the real PrivFS: it passes as built and fails for each change that
// another account could exploit. The ancestors are those of the Mac itself.
func TestRootInstallCheck(t *testing.T) {
	needRoot(t)
	dir, _ := rootControlDir(t)
	inst := filepath.Join(dir, "remotecc")
	roots := paths.Roots{Program: inst, Data: inst}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.Mkdir(inst, 0o755))
	for _, d := range []struct {
		name string
		mode os.FileMode
	}{{"versions", 0o755}, {"versions/1.0.0", 0o755}, {"staged", 0o755}, {"logs", 0o700}} {
		p := filepath.Join(inst, d.name)
		must(os.Mkdir(p, d.mode))
		must(os.Chmod(p, d.mode))
	}
	must(os.Symlink("versions/1.0.0", filepath.Join(inst, "current")))
	files, err := paths.StateFiles(roots)
	must(err)
	for _, f := range []paths.File{files.State, files.AntiRollback, files.Device, files.WGKey} {
		must(os.WriteFile(f.Path, []byte("x"), f.Mode))
		must(os.Chmod(f.Path, f.Mode))
	}

	p := NewPrivFS()
	if err := paths.CheckInstall(p, roots); err != nil {
		t.Fatalf("a correct installation: %v", err)
	}
	if err := paths.CheckInstall(p, paths.Roots{Program: filepath.Join(dir, "none"), Data: filepath.Join(dir, "none")}); err != nil {
		t.Fatalf("nothing installed yet: %v", err)
	}

	// Each case breaks one rule and undoes it.
	for _, tc := range []struct {
		name     string
		path     string
		do, undo func() error
	}{
		{"ancestor group-writable", dir,
			func() error { return os.Chmod(dir, 0o775) }, func() error { return os.Chmod(dir, 0o755) }},
		{"ancestor not root", dir,
			func() error { return os.Lchown(dir, nobody, -1) }, func() error { return os.Lchown(dir, 0, -1) }},
		{"wg.key 0644", files.WGKey.Path,
			func() error { return os.Chmod(files.WGKey.Path, 0o644) }, func() error { return os.Chmod(files.WGKey.Path, 0o600) }},
		{"state.json not root", files.State.Path,
			func() error { return os.Lchown(files.State.Path, nobody, nobody) }, func() error { return os.Lchown(files.State.Path, 0, 0) }},
		{"logs wider", filepath.Join(inst, "logs"),
			func() error { return os.Chmod(filepath.Join(inst, "logs"), 0o755) }, func() error { return os.Chmod(filepath.Join(inst, "logs"), 0o700) }},
		{"current outside versions", filepath.Join(inst, "current"),
			func() error { return relink(inst, "/private/tmp") }, func() error { return relink(inst, "versions/1.0.0") }},
		{"current not a link", filepath.Join(inst, "current"),
			func() error {
				_ = os.Remove(filepath.Join(inst, "current"))
				return os.Mkdir(filepath.Join(inst, "current"), 0o755)
			},
			func() error {
				_ = os.Remove(filepath.Join(inst, "current"))
				return os.Symlink("versions/1.0.0", filepath.Join(inst, "current"))
			}},
		{"install directory a link", inst,
			func() error {
				if err := os.Rename(inst, inst+".real"); err != nil {
					return err
				}
				return os.Symlink(inst+".real", inst)
			},
			func() error {
				if err := os.Remove(inst); err != nil {
					return err
				}
				return os.Rename(inst+".real", inst)
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.do(); err != nil {
				t.Fatal(err)
			}
			err := paths.CheckInstall(p, roots)
			if uerr := tc.undo(); uerr != nil {
				t.Fatalf("cannot undo: %v", uerr)
			}
			var ie *paths.InstallError
			if !errors.Is(err, paths.ErrInstallUnsafe) || !errors.As(err, &ie) || ie.Path != tc.path {
				t.Fatalf("got %v, want an unsafe %s", err, tc.path)
			}
			t.Logf("%v", err)
			if err := paths.CheckInstall(p, roots); err != nil {
				t.Fatalf("after the undo: %v", err)
			}
		})
	}
}

// relink points current in inst at target.
func relink(inst, target string) error {
	link := filepath.Join(inst, "current")
	if err := os.Remove(link); err != nil {
		return err
	}
	return os.Symlink(target, link)
}
