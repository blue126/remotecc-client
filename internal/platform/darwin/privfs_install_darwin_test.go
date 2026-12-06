package darwin

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestPrivFSSymlinkAtomic(t *testing.T) {
	_, dirs := countSyncs(t)
	p := NewPrivFS()
	dir := t.TempDir()
	link := filepath.Join(dir, "current")
	if err := os.MkdirAll(filepath.Join(dir, "versions", "1"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := p.SymlinkAtomic("versions/1", link); err != nil {
		t.Fatal(err)
	}
	if got, err := os.Readlink(link); err != nil || got != "versions/1" {
		t.Fatalf("%q, %v", got, err)
	}
	// Over the old link, with the path in an unclean form.
	if err := p.SymlinkAtomic("versions/2", dir+"//x/../current"); err != nil {
		t.Fatal(err)
	}
	if got, err := os.Readlink(link); err != nil || got != "versions/2" {
		t.Fatalf("%q, %v", got, err)
	}
	if *dirs != 2 {
		t.Errorf("%d directory flushes, want 2", *dirs)
	}
	// Over a file it replaces the file.
	file := filepath.Join(dir, "file")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := p.SymlinkAtomic("versions/1", file); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Lstat(file); err != nil || fi.Mode()&fs.ModeSymlink == 0 {
		t.Fatalf("%v, %v", fi, err)
	}
	// Over a directory it fails and leaves nothing behind.
	if err := p.SymlinkAtomic("versions/1", filepath.Join(dir, "versions")); err == nil {
		t.Fatal("replaced a directory")
	}
	wantOnly(t, dir, "current", "file", "versions")
	if err := p.SymlinkAtomic("x", filepath.Join(dir, "missing", "current")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("missing directory: %v", err)
	}
	if err := p.SymlinkAtomic("x", "/"); !errors.Is(err, syscall.EISDIR) {
		t.Errorf("/: %v", err)
	}
}

func TestPrivFSCreateExclusive(t *testing.T) {
	withUmask(t, 0o077)
	files, dirs := countSyncs(t)
	p := NewPrivFS()
	dir := t.TempDir()
	path := filepath.Join(dir, "wg.key")
	if err := p.CreateExclusive(path, []byte("key\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	// fchmod sets the mode the umask would narrow.
	wantFile(t, path, []byte("key\n"), 0o640)
	if *files != 1 || *dirs != 1 {
		t.Errorf("flushes: %d files, %d directories", *files, *dirs)
	}
	if err := p.CreateExclusive(path, []byte("other\n"), 0o600); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("existing file: %v", err)
	}
	wantFile(t, path, []byte("key\n"), 0o640)

	// A link is not followed, even a dangling one.
	target, link := filepath.Join(dir, "target"), filepath.Join(dir, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := p.CreateExclusive(link, []byte("x"), 0o600); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("link: %v", err)
	}
	if _, err := os.Lstat(target); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the link was followed: %v", err)
	}

	// A failed flush removes the file.
	syncFile = func(*os.File) error { return &fs.PathError{Op: "sync", Path: "x", Err: syscall.EIO} }
	if err := p.CreateExclusive(filepath.Join(dir, "new"), []byte("x"), 0o600); !errors.Is(err, syscall.EIO) {
		t.Fatalf("flush failure: %v", err)
	}
	wantOnly(t, dir, "link", "wg.key")
}
