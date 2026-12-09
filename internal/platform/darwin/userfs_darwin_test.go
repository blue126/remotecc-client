package darwin

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"syscall"
	"testing"

	"github.com/blue126/remotecc-client/internal/port"
)

// TestMain lets the test binary act as the child of UserFS, as the remotecc
// binary does, so that the root tests can start it as the employee.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == UserFSRole {
		os.Exit(RunUserFSChild(os.Args[2:], os.Stdin, os.Stdout, os.Stderr))
	}
	os.Exit(m.Run())
}

const userFSExe = "/Library/Application Support/remotecc/current/remotecc"

// inProcess is a port.ProcRunner that checks each command of UserFS and runs
// the child in this process, as the current account.
type inProcess struct {
	t     *testing.T
	calls []port.Cmd
	// result, when set, replaces the run.
	result func() (port.Result, error)
}

func (p *inProcess) Run(ctx context.Context, c port.Cmd) (port.Result, error) {
	p.t.Helper()
	if err := c.Validate(); err != nil {
		return port.Result{}, err
	}
	p.calls = append(p.calls, c)
	if c.Path != userFSExe || len(c.Args) < 3 || c.Args[0] != UserFSRole {
		p.t.Errorf("command %q %q", c.Path, c.Args)
	}
	if c.Cred == nil || *c.Cred != (port.Cred{UID: 501, GID: 20}) {
		p.t.Errorf("credentials %+v", c.Cred)
	}
	if c.InheritEnv || len(c.Env) != 0 || c.Env == nil {
		p.t.Errorf("environment %q, inherited %v", c.Env, c.InheritEnv)
	}
	if _, ok := ctx.Deadline(); !ok {
		p.t.Error("no deadline")
	}
	if p.result != nil {
		return p.result()
	}
	var out, errOut bytes.Buffer
	code := userFSChild(c.Args[1:], bytes.NewReader(c.Stdin), &out, &errOut)
	return port.Result{ExitCode: code, Stdout: out.Bytes(), Stderr: errOut.Bytes()}, nil
}

func newTestUserFS(t *testing.T) (*UserFS, *inProcess) {
	t.Helper()
	run := &inProcess{t: t}
	u, err := NewUserFS(run, userFSExe, 501, 20)
	if err != nil {
		t.Fatal(err)
	}
	return u, run
}

// realTempDir is a temporary directory without symbolic links on its way:
// TMPDIR is below /var, which is a link.
func realTempDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestNewUserFS(t *testing.T) {
	run := &inProcess{t: t}
	for _, tc := range []struct {
		uid, gid uint32
		exe      string
		want     error
	}{
		{0, 20, userFSExe, ErrUserFSAccount},
		{501, 0, userFSExe, ErrUserFSAccount},
		{501, 20, "remotecc", port.ErrRelativePath},
	} {
		if _, err := NewUserFS(run, tc.exe, tc.uid, tc.gid); !errors.Is(err, tc.want) {
			t.Errorf("%d:%d %q: %v", tc.uid, tc.gid, tc.exe, err)
		}
	}
	// The adapter has no way to reach root's file system.
	typ := reflect.TypeFor[UserFS]()
	for i := range typ.NumField() {
		if f := typ.Field(i); f.Type == reflect.TypeFor[port.PrivFS]() {
			t.Errorf("field %s is a PrivFS", f.Name)
		}
	}
}

func TestUserFSRoundTrip(t *testing.T) {
	u, run := newTestUserFS(t)
	dir := realTempDir(t)
	withUmask(t, 0o077)
	sub := filepath.Join(dir, "a", "b")
	if err := u.MkdirAll(sub, 0o750); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{filepath.Join(dir, "a"), sub} {
		if fi, err := os.Lstat(d); err != nil || fi.Mode() != fs.ModeDir|0o750 {
			t.Errorf("%s: %v, %v", d, fi.Mode(), err)
		}
	}
	if err := u.MkdirAll(sub, 0o700); err != nil {
		t.Errorf("again: %v", err)
	}
	file := filepath.Join(sub, "f")
	if err := u.WriteFileAtomic(file, []byte("one"), 0o640); err != nil {
		t.Fatal(err)
	}
	wantFile(t, file, []byte("one"), 0o640)
	if err := u.WriteFileAtomic(file, []byte("two"), 0o600); err != nil {
		t.Fatal(err)
	}
	wantFile(t, file, []byte("two"), 0o600)
	if err := u.WriteFileAtomic(filepath.Join(sub, "empty"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	wantOnly(t, sub, "empty", "f")
	if got, err := u.ReadFile(file); err != nil || string(got) != "two" {
		t.Errorf("ReadFile: %q, %v", got, err)
	}
	fi, err := u.Lstat(file)
	if err != nil || fi.Name() != "f" || fi.Size() != 3 || fi.Mode() != 0o600 || fi.IsDir() || fi.ModTime().IsZero() {
		t.Errorf("Lstat: %+v, %v", fi, err)
	}
	if err := os.Symlink("f", filepath.Join(sub, "link")); err != nil {
		t.Fatal(err)
	}
	entries, err := u.ReadDir(sub)
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	if err != nil || !slices.Equal(names, []string{"empty", "f", "link"}) || entries[2].Type() != fs.ModeSymlink {
		t.Errorf("ReadDir: %q, %v", names, err)
	}
	if err := u.Remove(filepath.Join(sub, "a-missing")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("Remove of a missing file: %v", err)
	}
	for _, n := range []string{"empty", "f"} {
		if err := u.Remove(filepath.Join(sub, n)); err != nil {
			t.Error(err)
		}
	}
	if err := u.Remove(sub); !errors.Is(err, syscall.ENOTEMPTY) {
		t.Errorf("Remove of a full directory: %v", err)
	}
	if err := os.Remove(filepath.Join(sub, "link")); err != nil {
		t.Fatal(err)
	}
	if err := u.Remove(sub); err != nil {
		t.Errorf("Remove of an empty directory: %v", err)
	}
	for _, c := range run.calls {
		if c.Args[1] != opWrite && c.Stdin != nil {
			t.Errorf("%s has stdin", c.Args[1])
		}
	}
}

func TestUserFSErrors(t *testing.T) {
	u, run := newTestUserFS(t)
	dir := realTempDir(t)
	file := filepath.Join(dir, "f")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := u.ReadFile(filepath.Join(dir, "missing")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("missing: %v", err)
	}
	if _, err := u.ReadFile(dir); !errors.Is(err, syscall.EISDIR) {
		t.Errorf("read a directory: %v", err)
	}
	if err := u.WriteFileAtomic(dir, nil, 0o600); !errors.Is(err, syscall.EISDIR) {
		t.Errorf("write over a directory: %v", err)
	}
	if _, err := u.ReadDir(file); !errors.Is(err, syscall.ENOTDIR) {
		t.Errorf("list a file: %v", err)
	}
	if err := u.MkdirAll(filepath.Join(file, "x"), 0o700); !errors.Is(err, syscall.ENOTDIR) {
		t.Errorf("mkdir below a file: %v", err)
	}
	if err := u.WriteFileAtomic(filepath.Join(dir, "no", "f"), nil, 0o600); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("write without the directory: %v", err)
	}
	if _, err := u.ReadFile("/dev/null"); !errors.Is(err, syscall.EINVAL) {
		t.Errorf("read a device: %v", err)
	}
	if os.Geteuid() != 0 {
		locked := filepath.Join(dir, "locked")
		if err := os.Mkdir(locked, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(locked, 0o700) })
		if err := u.WriteFileAtomic(filepath.Join(locked, "f"), []byte("x"), 0o600); !errors.Is(err, fs.ErrPermission) {
			t.Errorf("write into a read-only directory: %v", err)
		}
		wantOnly(t, locked)
	}

	n := len(run.calls)
	for _, rel := range []string{"", "f", "./f", "../f"} {
		if _, err := u.ReadFile(rel); !errors.Is(err, fs.ErrInvalid) {
			t.Errorf("ReadFile(%q): %v", rel, err)
		}
		if err := u.WriteFileAtomic(rel, nil, 0o600); !errors.Is(err, fs.ErrInvalid) {
			t.Errorf("WriteFileAtomic(%q): %v", rel, err)
		}
	}
	if len(run.calls) != n {
		t.Error("a relative path started a child")
	}

	run.result = func() (port.Result, error) { return port.Result{}, port.ErrOutputLimit }
	if _, err := u.ReadFile(file); !errors.Is(err, port.ErrOutputLimit) {
		t.Errorf("runner error: %v", err)
	}
	run.result = func() (port.Result, error) { return port.Result{ExitCode: 2}, nil }
	if _, err := u.ReadFile(file); !errors.Is(err, ErrUserFSChild) {
		t.Errorf("unknown exit code: %v", err)
	}
	run.result = func() (port.Result, error) { return port.Result{Stdout: []byte("{")}, nil }
	if _, err := u.Lstat(file); !errors.Is(err, ErrUserFSChild) {
		t.Errorf("bad output: %v", err)
	}
}

// TestUserFSRefusesSymlinks replaces the state directory with a link to a
// directory the employee must not write through, and links a file to one.
func TestUserFSRefusesSymlinks(t *testing.T) {
	u, _ := newTestUserFS(t)
	dir := realTempDir(t)
	protected := filepath.Join(dir, "protected")
	if err := os.Mkdir(protected, 0o755); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(protected, "f")
	if err := os.WriteFile(target, []byte("root"), 0o600); err != nil {
		t.Fatal(err)
	}
	state := filepath.Join(dir, "state")
	if err := os.Symlink(protected, state); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(dir, "file")); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{filepath.Join(state, "f"), state, filepath.Join(dir, "file")} {
		if _, err := u.ReadFile(p); !errors.Is(err, port.ErrSymlink) {
			t.Errorf("ReadFile(%s): %v", p, err)
		}
		if err := u.WriteFileAtomic(p, []byte("evil"), 0o644); !errors.Is(err, port.ErrSymlink) {
			t.Errorf("WriteFileAtomic(%s): %v", p, err)
		}
		if _, err := u.Lstat(p); !errors.Is(err, port.ErrSymlink) {
			t.Errorf("Lstat(%s): %v", p, err)
		}
		if _, err := u.ReadDir(p); !errors.Is(err, port.ErrSymlink) {
			t.Errorf("ReadDir(%s): %v", p, err)
		}
		if err := u.Remove(p); !errors.Is(err, port.ErrSymlink) {
			t.Errorf("Remove(%s): %v", p, err)
		}
		if err := u.MkdirAll(filepath.Join(p, "x"), 0o700); !errors.Is(err, port.ErrSymlink) {
			t.Errorf("MkdirAll(%s/x): %v", p, err)
		}
	}
	wantFile(t, target, []byte("root"), 0o600)
	wantOnly(t, protected, "f")
	wantOnly(t, dir, "file", "protected", "state")
	// TMPDIR itself is below the link /var.
	if _, err := u.Lstat(t.TempDir()); !errors.Is(err, port.ErrSymlink) {
		t.Errorf("Lstat below /var: %v", err)
	}
}

func TestUserFSRename(t *testing.T) {
	u, run := newTestUserFS(t)
	dir := realTempDir(t)
	state := filepath.Join(dir, "state")
	archive := filepath.Join(dir, ".archive")
	for _, d := range []string{filepath.Join(state, "sub"), archive, filepath.Join(dir, "protected")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(state, "f"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "file"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "protected"), filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(state, filepath.Join(dir, "statelink")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(archive, "taken"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		from, to string
		want     error
	}{
		{state, filepath.Join(archive, "taken"), fs.ErrExist},
		{state, archive, fs.ErrExist},
		{state, filepath.Join(dir, "link"), fs.ErrExist},
		{state, filepath.Join(dir, "link", "x"), port.ErrSymlink},
		{filepath.Join(dir, "statelink"), filepath.Join(archive, "x"), port.ErrSymlink},
		{filepath.Join(dir, "statelink", "sub"), filepath.Join(archive, "x"), port.ErrSymlink},
		{filepath.Join(dir, "file"), filepath.Join(archive, "x"), syscall.ENOTDIR},
		{filepath.Join(dir, "missing"), filepath.Join(archive, "x"), fs.ErrNotExist},
		{state, filepath.Join(dir, "none", "x"), fs.ErrNotExist},
	} {
		if err := u.Rename(tc.from, tc.to); !errors.Is(err, tc.want) {
			t.Errorf("Rename(%s, %s): %v, want %v", tc.from, tc.to, err, tc.want)
		}
	}
	wantOnly(t, filepath.Join(dir, "protected"))
	wantOnly(t, archive, "taken")
	n := len(run.calls)
	if err := u.Rename(state, "rel"); !errors.Is(err, fs.ErrInvalid) {
		t.Errorf("relative destination: %v", err)
	}
	if err := u.Rename("rel", archive); !errors.Is(err, fs.ErrInvalid) {
		t.Errorf("relative source: %v", err)
	}
	if len(run.calls) != n {
		t.Error("a relative path started a child")
	}
	target := filepath.Join(archive, "demo-20261209-100000")
	if err := u.Rename(state, target); err != nil {
		t.Fatal(err)
	}
	wantFile(t, filepath.Join(target, "f"), []byte("x"), 0o600)
	if fi, err := os.Lstat(target); err != nil || fi.Mode() != fs.ModeDir|0o700 {
		t.Errorf("moved directory: %v, %v", fi, err)
	}
	if _, err := os.Lstat(state); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the old place: %v", err)
	}
	last := run.calls[len(run.calls)-1]
	if !slices.Equal(last.Args, []string{UserFSRole, opRename, state, target}) {
		t.Errorf("arguments %q", last.Args)
	}
}

func TestUserFSChildUsage(t *testing.T) {
	for _, args := range [][]string{
		nil,
		{opRead},
		{opRead, "rel"},
		{"chmod", "/x"},
		{opWrite, "/x"},
		{opWrite, "/x", "1777"},
		{opWrite, "/x", "rw"},
		{opRead, "/x", "600"},
		{opRename, "/x"},
		{opRename, "/x", "y"},
		{opRename, "/x", "/y", "/z"},
	} {
		var out, errOut bytes.Buffer
		if code := userFSChild(args, bytes.NewReader(nil), &out, &errOut); code != exitUsage || out.Len() != 0 {
			t.Errorf("%q: exit %d, stdout %q", args, code, out.String())
		}
	}
}

func TestUserFSChildRefusesRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("checks the refusal as root")
	}
	var out, errOut bytes.Buffer
	if code := RunUserFSChild([]string{opLstat, "/"}, bytes.NewReader(nil), &out, &errOut); code != exitRefused {
		t.Errorf("exit %d", code)
	}
}

func TestPrivFSOwnerAndReadlink(t *testing.T) {
	p := NewPrivFS()
	dir := t.TempDir()
	link := filepath.Join(dir, "link")
	if err := os.Symlink("../elsewhere", link); err != nil {
		t.Fatal(err)
	}
	// A dangling link: not followed. Its group is that of the directory.
	var st syscall.Stat_t
	if err := syscall.Lstat(dir, &st); err != nil {
		t.Fatal(err)
	}
	uid, gid, err := p.Owner(link)
	if err != nil || uid != uint32(os.Geteuid()) || gid != st.Gid {
		t.Errorf("Owner: %d:%d, %v", uid, gid, err)
	}
	if uid, _, err := p.Owner("/"); err != nil || uid != 0 {
		t.Errorf("Owner of /: %d, %v", uid, err)
	}
	if target, err := p.Readlink(link); err != nil || target != "../elsewhere" {
		t.Errorf("Readlink: %q, %v", target, err)
	}
	if _, err := p.Readlink(dir); !errors.Is(err, syscall.EINVAL) {
		t.Errorf("Readlink of a directory: %v", err)
	}
	if _, _, err := p.Owner(filepath.Join(dir, "missing")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("Owner of a missing file: %v", err)
	}
	if _, _, err := p.Owner("rel"); !errors.Is(err, fs.ErrInvalid) {
		t.Errorf("Owner of a relative path: %v", err)
	}
	if _, err := p.Readlink("rel"); !errors.Is(err, fs.ErrInvalid) {
		t.Errorf("Readlink of a relative path: %v", err)
	}
}
