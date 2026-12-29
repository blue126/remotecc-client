package fake

import (
	"context"
	"errors"
	"io/fs"
	"runtime"
	"syscall"
	"testing"

	"github.com/blue126/remotecc-client/internal/port"
)

// cat is an absolute path on this system.
var cat = map[bool]string{true: `C:\bin\cat`, false: "/bin/cat"}[runtime.GOOS == "windows"]

func TestProcRunnerRecordsCredAndStdin(t *testing.T) {
	var p ProcRunner
	cred := &port.Cred{UID: 501, GID: 20}
	in := []byte("data")
	if _, err := p.Run(context.Background(), port.Cmd{Path: cat, Cred: cred, Stdin: in}); err != nil {
		t.Fatal(err)
	}
	cred.UID, in[0] = 0, 'x'
	got := p.Calls[0]
	if *got.Cred != (port.Cred{UID: 501, GID: 20}) || string(got.Stdin) != "data" {
		t.Errorf("recorded %+v %q", got.Cred, got.Stdin)
	}
	_, err := p.Run(context.Background(), port.Cmd{Path: cat, Cred: cred, InheritEnv: true})
	if err != port.ErrCredInheritEnv || len(p.Calls) != 1 {
		t.Errorf("credentials with the parent environment: %v", err)
	}
}

func TestUserFSRefusesSymlinks(t *testing.T) {
	f := NewUserFS()
	if err := f.MkdirAll("/home/e/state", 0o700); err != nil {
		t.Fatal(err)
	}
	if err := f.MkdirAll("/root", 0o700); err != nil {
		t.Fatal(err)
	}
	if err := f.WriteFileAtomic("/root/secret", []byte("root"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := f.Symlink("/root", "/home/e/link"); err != nil {
		t.Fatal(err)
	}
	if err := f.Symlink("/root/secret", "/home/e/state/file"); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"/home/e/link/secret", "/home/e/link", "/home/e/state/file"} {
		if _, err := f.ReadFile(p); !errors.Is(err, port.ErrSymlink) {
			t.Errorf("ReadFile(%s): %v", p, err)
		}
		if err := f.WriteFileAtomic(p, []byte("evil"), 0o644); !errors.Is(err, port.ErrSymlink) {
			t.Errorf("WriteFileAtomic(%s): %v", p, err)
		}
		if _, err := f.Lstat(p); !errors.Is(err, port.ErrSymlink) {
			t.Errorf("Lstat(%s): %v", p, err)
		}
		if err := f.Remove(p); !errors.Is(err, port.ErrSymlink) {
			t.Errorf("Remove(%s): %v", p, err)
		}
		if _, err := f.ReadDir(p); !errors.Is(err, port.ErrSymlink) {
			t.Errorf("ReadDir(%s): %v", p, err)
		}
		if err := f.MkdirAll(p+"/x", 0o700); !errors.Is(err, port.ErrSymlink) {
			t.Errorf("MkdirAll(%s/x): %v", p, err)
		}
	}
	if got, err := f.ReadFile("/root/secret"); err != nil || string(got) != "root" {
		t.Errorf("the target changed: %q, %v", got, err)
	}
	ents, err := f.ReadDir("/home/e")
	if err != nil || len(ents) != 2 || ents[0].Name() != "link" || ents[0].Type() != fs.ModeSymlink {
		t.Errorf("ReadDir lists %v, %v", ents, err)
	}
}

func TestUserFSRename(t *testing.T) {
	f := NewUserFS()
	for _, d := range []string{"/h/state/sub", "/h/archive", "/h/other"} {
		if err := f.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.WriteFileAtomic("/h/state/sub/f", []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := f.WriteFileAtomic("/h/file", []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := f.Symlink("/h/archive", "/h/link"); err != nil {
		t.Fatal(err)
	}
	if err := f.Symlink("/h/nowhere", "/h/archive/dangling"); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		from, to string
		want     error
	}{
		{"/h/state", "/h/other", fs.ErrExist},
		{"/h/state", "/h/link", fs.ErrExist},
		{"/h/state", "/h/archive/dangling", fs.ErrExist},
		{"/h/state", "/h/file", fs.ErrExist},
		{"/h/file", "/h/archive/file", syscall.ENOTDIR},
		{"/h/state", "/h/link/x", port.ErrSymlink},
		{"/h/link", "/h/archive/x", port.ErrSymlink},
		{"/h/missing", "/h/archive/x", fs.ErrNotExist},
		{"/h/state", "/h/none/x", fs.ErrNotExist},
		{"/h/state", "/h/state/sub/x", fs.ErrInvalid},
		{"/h/state", "rel", fs.ErrInvalid},
	} {
		if err := f.Rename(tc.from, tc.to); !errors.Is(err, tc.want) {
			t.Errorf("Rename(%s, %s): %v, want %v", tc.from, tc.to, err, tc.want)
		}
	}
	if err := f.Rename("/h/state", "/h/archive/state"); err != nil {
		t.Fatal(err)
	}
	if got, err := f.ReadFile("/h/archive/state/sub/f"); err != nil || string(got) != "x" {
		t.Errorf("moved file: %q, %v", got, err)
	}
	if _, err := f.Lstat("/h/state/sub"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the old place: %v", err)
	}
	f.Errs = map[string]error{"Rename": fs.ErrPermission}
	if err := f.Rename("/h/archive/state", "/h/state"); !errors.Is(err, fs.ErrPermission) {
		t.Errorf("injected: %v", err)
	}
	if _, err := f.Lstat("/h/archive/state"); err != nil {
		t.Errorf("a failed rename moved: %v", err)
	}
	w := f.Writes()
	if len(w) == 0 || w[len(w)-1] != "Rename /h/archive/state -> /h/state" {
		t.Errorf("writes %q", w)
	}
}

func TestPrivFSOwnersAndLinks(t *testing.T) {
	f := NewPrivFS()
	if err := f.MkdirAll("/a/real", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := f.Symlink("real", "/a/rel"); err != nil {
		t.Fatal(err)
	}
	if err := f.Symlink("/a/rel", "/abs"); err != nil {
		t.Fatal(err)
	}
	// Followed like the system: through both links.
	if err := f.WriteFileAtomic("/abs/f", []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := f.ReadFile("/a/real/f"); err != nil || string(got) != "x" {
		t.Fatalf("through links: %q, %v", got, err)
	}
	// A final link is described, not followed.
	if fi, err := f.Lstat("/abs"); err != nil || fi.Mode()&fs.ModeSymlink == 0 {
		t.Errorf("Lstat: %v, %v", fi, err)
	}
	if target, err := f.Readlink("/abs"); err != nil || target != "/a/rel" {
		t.Errorf("Readlink: %q, %v", target, err)
	}
	if _, err := f.Readlink("/a/real"); !errors.Is(err, fs.ErrInvalid) {
		t.Errorf("Readlink of a directory: %v", err)
	}
	if uid, gid, err := f.Owner("/a/real/f"); err != nil || uid != 0 || gid != 0 {
		t.Errorf("default owner %d:%d, %v", uid, gid, err)
	}
	if err := f.Chown("/abs", 501, 20); err != nil {
		t.Fatal(err)
	}
	if uid, _, _ := f.Owner("/abs"); uid != 501 {
		t.Errorf("owner of the link %d", uid)
	}
	if uid, _, _ := f.Owner("/a/rel"); uid != 0 {
		t.Errorf("Chown followed the link: %d", uid)
	}
	if err := f.Chmod("/a/real", 0o700|fs.ModeSticky); err != nil {
		t.Fatal(err)
	}
	if fi, _ := f.Lstat("/a/real"); fi.Mode() != fs.ModeDir|fs.ModeSticky|0o700 {
		t.Errorf("mode %v", fi.Mode())
	}
	if _, _, err := f.Owner("/missing"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("Owner of a missing path: %v", err)
	}
	if err := f.Symlink("x", "/abs"); !errors.Is(err, fs.ErrExist) {
		t.Errorf("Symlink over a link: %v", err)
	}
	if err := f.Symlink("/loop2", "/loop1"); err != nil {
		t.Fatal(err)
	}
	if err := f.Symlink("/loop1", "/loop2"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.ReadFile("/loop1"); err == nil {
		t.Error("a loop resolves")
	}
	if err := f.Remove("/abs"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Lstat("/a/rel"); err != nil {
		t.Error("Remove followed the link")
	}
	ops := map[string]bool{}
	for _, r := range f.Reads() {
		ops[r.Op] = true
	}
	if !ops["Owner"] || !ops["Readlink"] {
		t.Errorf("reads %v", f.Reads())
	}
	if n := len(f.Writes()); n != 3 {
		t.Errorf("%d writes recorded: the setup is not to be recorded", n)
	}
}

func TestPrivFSReadRegular(t *testing.T) {
	f := NewPrivFS()
	for _, err := range []error{
		f.MkdirAll("/d", 0o755),
		f.WriteFileAtomic("/d/file", []byte("1234"), 0o644),
		f.Symlink("file", "/d/link"),
		f.Symlink("d", "/dirlink"),
		f.Mknod("/d/pipe", fs.ModeNamedPipe|0o644),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		path  string
		limit int64
		data  string
		err   error
	}{
		{"/d/file", 4, "1234", nil}, {"/dirlink/file", 4, "1234", nil},
		{"/d/file", 3, "", port.ErrFileTooLarge},
		{"/d/link", 4, "", port.ErrSymlink},
		{"/d", 4, "", port.ErrNotRegular}, {"/d/pipe", 4, "", port.ErrNotRegular},
		{"/d/missing", 4, "", fs.ErrNotExist}, {"d/file", 4, "", fs.ErrInvalid},
	} {
		if data, err := f.ReadRegular(tc.path, tc.limit); string(data) != tc.data || !errors.Is(err, tc.err) {
			t.Errorf("%s, %d bytes: %q, %v", tc.path, tc.limit, data, err)
		}
	}
	if r := f.Reads()[0]; r.Op != "ReadRegular" || r.Path != "/d/file" {
		t.Errorf("recorded %+v", r)
	}
	f.FailRead("/d/file", fs.ErrPermission)
	if _, err := f.ReadRegular("/d/file", 4); !errors.Is(err, fs.ErrPermission) {
		t.Errorf("injected: %v", err)
	}
}
