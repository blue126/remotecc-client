package fake

import (
	"context"
	"errors"
	"io/fs"
	"testing"

	"github.com/blue126/remotecc-client/internal/port"
)

func TestProcRunnerRecordsCredAndStdin(t *testing.T) {
	var p ProcRunner
	cred := &port.Cred{UID: 501, GID: 20}
	in := []byte("data")
	if _, err := p.Run(context.Background(), port.Cmd{Path: "/bin/cat", Cred: cred, Stdin: in}); err != nil {
		t.Fatal(err)
	}
	cred.UID, in[0] = 0, 'x'
	got := p.Calls[0]
	if *got.Cred != (port.Cred{UID: 501, GID: 20}) || string(got.Stdin) != "data" {
		t.Errorf("recorded %+v %q", got.Cred, got.Stdin)
	}
	_, err := p.Run(context.Background(), port.Cmd{Path: "/bin/cat", Cred: cred, InheritEnv: true})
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
