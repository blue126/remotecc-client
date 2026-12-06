package darwin

// The root test of UserFS. It needs root and one real account other than
// root, and is meant for an isolated test Mac:
//
//	go test -c -o darwin.test ./internal/platform/darwin
//	sudo env -i REMOTECC_ROOT_TESTS=1 REMOTECC_TEST_EMPLOYEE_UID=<uid> \
//		./darwin.test -test.run RootUserFS -test.v
//
// Only "--- PASS" counts; a SKIP proves nothing. Keep the output.

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/blue126/remotecc-client/internal/port"
)

// needEmployee skips unless the process is root, the switch is set and an
// employee account is given; it fails when that is not an existing account
// other than root.
func needEmployee(t *testing.T) testAccount {
	t.Helper()
	needRoot(t)
	uid := os.Getenv(employeeUIDEnv)
	if uid == "" {
		t.Skip("needs " + employeeUIDEnv + ": an existing account other than root")
	}
	if !(port.Identity{Kind: port.IdentityUID, Value: uid}).WellFormed() || uid == "0" {
		t.Fatalf("%q is not a uid other than 0", uid)
	}
	return lookupAccount(t, uid)
}

// TestRootUserFS runs the real child, a copy of this test binary, as the
// employee: it writes what the employee owns, cannot write what root owns,
// and refuses symbolic links even to what the employee could write.
func TestRootUserFS(t *testing.T) {
	a := needEmployee(t)
	dir, helper := rootControlDir(t) // root, 0755, no link on its way
	u, err := NewUserFS(NewProcRunner(), helper, a.cred.Uid, a.cred.Gid)
	if err != nil {
		t.Fatal(err)
	}
	emp := filepath.Join(dir, "employee")
	if err := os.Mkdir(emp, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(emp, int(a.cred.Uid), int(a.cred.Gid)); err != nil {
		t.Fatal(err)
	}
	owner := func(p string) (uint32, uint32) {
		t.Helper()
		var st syscall.Stat_t
		if err := syscall.Lstat(p, &st); err != nil {
			t.Fatal(err)
		}
		return st.Uid, st.Gid
	}

	// The employee's own directory.
	sub := filepath.Join(emp, "state", "demo")
	if err := u.MkdirAll(sub, 0o700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	file := filepath.Join(sub, "f")
	if err := u.WriteFileAtomic(file, []byte("employee"), 0o600); err != nil {
		t.Fatalf("WriteFileAtomic: %v", err)
	}
	wantFile(t, file, []byte("employee"), 0o600)
	for _, p := range []string{filepath.Join(emp, "state"), sub, file} {
		if uid, gid := owner(p); uid != a.cred.Uid || gid != a.cred.Gid {
			t.Errorf("%s is owned by %d:%d, not the employee", p, uid, gid)
		}
	}
	if got, err := u.ReadFile(file); err != nil || string(got) != "employee" {
		t.Errorf("ReadFile: %q, %v", got, err)
	}
	if entries, err := u.ReadDir(sub); err != nil || len(entries) != 1 {
		t.Errorf("ReadDir: %v, %v", entries, err)
	}
	if err := u.Remove(file); err != nil {
		t.Errorf("Remove: %v", err)
	}

	// Root's directory, without any link: the employee may not write it.
	rootFile := filepath.Join(dir, "root-only")
	if err := os.WriteFile(rootFile, []byte("root"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := u.WriteFileAtomic(filepath.Join(dir, "new"), []byte("evil"), 0o644); !errors.Is(err, fs.ErrPermission) {
		t.Errorf("write into root's directory: %v", err)
	}
	if err := u.WriteFileAtomic(rootFile, []byte("evil"), 0o644); !errors.Is(err, fs.ErrPermission) {
		t.Errorf("replace root's file: %v", err)
	}
	if _, err := u.ReadFile(rootFile); !errors.Is(err, fs.ErrPermission) {
		t.Errorf("read root's file: %v", err)
	}
	if err := u.Remove(rootFile); !errors.Is(err, fs.ErrPermission) {
		t.Errorf("remove root's file: %v", err)
	}
	wantFile(t, rootFile, []byte("root"), 0o600)

	// The state directory replaced by a link to root's directory, and a link
	// to a directory the employee could write: neither is followed.
	protected := filepath.Join(dir, "protected")
	if err := os.Mkdir(protected, 0o755); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(protected, "f")
	if err := os.WriteFile(target, []byte("root"), 0o600); err != nil {
		t.Fatal(err)
	}
	own := filepath.Join(emp, "own")
	if err := u.MkdirAll(own, 0o700); err != nil {
		t.Fatal(err)
	}
	links := map[string]string{filepath.Join(emp, "to-root"): protected, filepath.Join(emp, "to-own"): own}
	for link, to := range links {
		if err := os.Symlink(to, link); err != nil {
			t.Fatal(err)
		}
		if err := os.Lchown(link, int(a.cred.Uid), int(a.cred.Gid)); err != nil {
			t.Fatal(err)
		}
		for _, p := range []string{filepath.Join(link, "f"), link} {
			if err := u.WriteFileAtomic(p, []byte("evil"), 0o644); !errors.Is(err, port.ErrSymlink) {
				t.Errorf("WriteFileAtomic(%s): %v", p, err)
			}
			if _, err := u.ReadFile(p); !errors.Is(err, port.ErrSymlink) {
				t.Errorf("ReadFile(%s): %v", p, err)
			}
			if err := u.MkdirAll(filepath.Join(p, "x"), 0o700); !errors.Is(err, port.ErrSymlink) {
				t.Errorf("MkdirAll(%s/x): %v", p, err)
			}
		}
		if err := u.Remove(link); !errors.Is(err, port.ErrSymlink) {
			t.Errorf("Remove(%s): %v", link, err)
		}
	}
	wantFile(t, target, []byte("root"), 0o600)
	wantOnly(t, protected, "f")
	wantOnly(t, own)
}
