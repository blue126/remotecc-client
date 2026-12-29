package darwin

import (
	"bytes"
	"errors"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/blue126/remotecc-client/internal/core/paths"
	"github.com/blue126/remotecc-client/internal/port"
)

// withUmask sets the umask of the process for the rest of the test. Tests
// that use it must not be parallel.
func withUmask(t *testing.T, mask int) {
	t.Helper()
	old := syscall.Umask(mask)
	t.Cleanup(func() { syscall.Umask(old) })
}

// names lists the entries of dir.
func names(t *testing.T, dir string) []string {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range ents {
		out = append(out, e.Name())
	}
	return out
}

// wantFile checks the content and the permissions of path.
func wantFile(t *testing.T, path string, data []byte, perm fs.FileMode) {
	t.Helper()
	got, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("content of %s = %q, %v; want %q", path, got, err, data)
	}
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if !fi.Mode().IsRegular() || fi.Mode().Perm() != perm {
		t.Fatalf("mode of %s = %v, want %v", path, fi.Mode(), perm)
	}
}

// wantOnly checks that dir holds exactly the names given: no temporary file.
func wantOnly(t *testing.T, dir string, want ...string) {
	t.Helper()
	got := names(t, dir)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("%s holds %q, want %q", dir, got, want)
	}
}

// countSyncs counts the calls of syncFile and syncDir for the rest of the
// test and returns the counters.
func countSyncs(t *testing.T) (files, dirs *int) {
	t.Helper()
	sf, sd := syncFile, syncDir
	t.Cleanup(func() { syncFile, syncDir = sf, sd })
	files, dirs = new(int), new(int)
	syncFile = func(f *os.File) error { *files++; return sf(f) }
	syncDir = func(f *os.File) error { *dirs++; return sd(f) }
	return files, dirs
}

func TestPrivFSWriteFileAtomic(t *testing.T) {
	withUmask(t, 0o077)
	files, dirs := countSyncs(t)
	p := NewPrivFS()
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")

	if err := p.WriteFileAtomic(path, []byte("one"), 0o644); err != nil {
		t.Fatal(err)
	}
	wantFile(t, path, []byte("one"), 0o644)
	wantOnly(t, dir, "state.json")
	if *files != 1 || *dirs != 1 {
		t.Errorf("synced %d files and %d directories", *files, *dirs)
	}

	// Replacing takes the new mode, whatever the old one was.
	if err := p.WriteFileAtomic(path, []byte("two, longer"), 0o600); err != nil {
		t.Fatal(err)
	}
	wantFile(t, path, []byte("two, longer"), 0o600)
	if err := p.WriteFileAtomic(path, nil, 0o640|fs.ModeSetuid); err != nil {
		t.Fatal(err)
	}
	wantFile(t, path, nil, 0o640)
	wantOnly(t, dir, "state.json")

	// The path is taken in its clean form.
	if err := p.WriteFileAtomic(dir+"//x/../state.json", []byte("three"), 0o600); err != nil {
		t.Fatal(err)
	}
	wantFile(t, path, []byte("three"), 0o600)
	wantOnly(t, dir, "state.json")
}

// What a crash leaves behind has a name that the daemon removes at its start.
func TestPrivFSTemporaryNames(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"state.json", "remotecc", ".hidden"} {
		f, err := createTemp(dir, name, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		_ = f.Close()
	}
	for _, name := range names(t, dir) {
		if !paths.IsTemp(name) {
			t.Errorf("%s does not count as temporary", name)
		}
	}
}

func TestPrivFSWriteFileAtomicReplacesSymlink(t *testing.T) {
	p := NewPrivFS()
	dir := t.TempDir()
	target, path := filepath.Join(dir, "target"), filepath.Join(dir, "link")
	if err := os.WriteFile(target, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
	if err := p.WriteFileAtomic(path, []byte("new"), 0o600); err != nil {
		t.Fatal(err)
	}
	// The rename replaced the link itself.
	wantFile(t, path, []byte("new"), 0o600)
	wantFile(t, target, []byte("old"), 0o600)
}

func TestPrivFSWriteFileAtomicSyncFails(t *testing.T) {
	_, dirs := countSyncs(t)
	syncFile = func(*os.File) error { return &fs.PathError{Op: "sync", Path: "x", Err: syscall.EIO} }
	p := NewPrivFS()
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	if err := os.WriteFile(path, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := p.WriteFileAtomic(path, []byte("new"), 0o644)
	if !errors.Is(err, syscall.EIO) {
		t.Fatalf("err = %v, want EIO", err)
	}
	wantFile(t, path, []byte("old"), 0o600)
	wantOnly(t, dir, "state.json")
	if *dirs != 0 {
		t.Errorf("the directory was synced after a failure")
	}

	// A file that was missing stays missing.
	if err := p.WriteFileAtomic(filepath.Join(dir, "new.json"), []byte("new"), 0o600); !errors.Is(err, syscall.EIO) {
		t.Fatalf("err = %v, want EIO", err)
	}
	wantOnly(t, dir, "state.json")
}

func TestPrivFSWriteFileAtomicOverDirectory(t *testing.T) {
	p := NewPrivFS()
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	if err := os.MkdirAll(filepath.Join(path, "inside"), 0o700); err != nil {
		t.Fatal(err)
	}
	err := p.WriteFileAtomic(path, []byte("new"), 0o600)
	var errno syscall.Errno
	if err == nil || !errors.As(err, &errno) {
		t.Fatalf("err = %v, want an errno", err)
	}
	t.Logf("over a directory: %v", err)
	wantOnly(t, dir, "state.json")
	wantOnly(t, path, "inside")
}

func TestPrivFSWriteFileAtomicMissingDirectory(t *testing.T) {
	p := NewPrivFS()
	dir := t.TempDir()
	err := p.WriteFileAtomic(filepath.Join(dir, "missing", "state.json"), []byte("new"), 0o600)
	if !errors.Is(err, fs.ErrNotExist) || !errors.Is(err, syscall.ENOENT) {
		t.Fatalf("err = %v, want ENOENT", err)
	}
	wantOnly(t, dir)
	if err := p.WriteFileAtomic("/", nil, 0o600); !errors.Is(err, syscall.EISDIR) {
		t.Fatalf("WriteFileAtomic(/) = %v", err)
	}
}

func TestPrivFSWriteFileAtomicDirSyncFails(t *testing.T) {
	countSyncs(t)
	syncDir = func(*os.File) error { return &fs.PathError{Op: "sync", Path: "x", Err: syscall.EIO} }
	p := NewPrivFS()
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	if err := os.WriteFile(path, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := p.WriteFileAtomic(path, []byte("new"), 0o644); !errors.Is(err, syscall.EIO) {
		t.Fatalf("err = %v, want EIO", err)
	}
	wantFile(t, path, []byte("new"), 0o644)
	wantOnly(t, dir, "state.json")
}

func TestPrivFSMkdirAll(t *testing.T) {
	withUmask(t, 0o077)
	p := NewPrivFS()
	base := t.TempDir()
	old := filepath.Join(base, "old")
	if err := os.Mkdir(old, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(old, 0o750); err != nil {
		t.Fatal(err)
	}
	deep := filepath.Join(old, "a", "b") + "/"
	if err := p.MkdirAll(deep, 0o755|fs.ModeSticky); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]fs.FileMode{
		old:                          0o750,
		filepath.Join(old, "a"):      0o755,
		filepath.Join(old, "a", "b"): 0o755,
	} {
		fi, err := os.Lstat(path)
		if err != nil || !fi.IsDir() || fi.Mode()&(fs.ModePerm|fs.ModeSticky|fs.ModeSetgid|fs.ModeSetuid) != want {
			t.Errorf("%s: %v, %v; want %v", path, fi.Mode(), err, want)
		}
	}
	// Existing directories are left as they are.
	if err := p.MkdirAll(old, 0o700); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Lstat(old); err != nil || fi.Mode().Perm() != 0o750 {
		t.Errorf("existing directory: %v, %v", fi.Mode(), err)
	}
}

func TestPrivFSMkdirAllCleansPath(t *testing.T) {
	p := NewPrivFS()
	base := t.TempDir()
	if err := p.MkdirAll(base+"/x/../y", 0o700); err != nil {
		t.Fatal(err)
	}
	wantOnly(t, base, "y")
}

func TestPrivFSMkdirAllThroughFile(t *testing.T) {
	p := NewPrivFS()
	base := t.TempDir()
	file := filepath.Join(base, "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{file, filepath.Join(file, "a"), filepath.Join(file, "a", "b")} {
		if err := p.MkdirAll(path, 0o755); !errors.Is(err, syscall.ENOTDIR) {
			t.Errorf("MkdirAll(%s) = %v, want ENOTDIR", path, err)
		}
	}
	wantOnly(t, base, "file")
}

func TestPrivFSReads(t *testing.T) {
	p := NewPrivFS()
	dir := t.TempDir()
	file := filepath.Join(dir, "f")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "l")
	if err := os.Symlink(file, link); err != nil {
		t.Fatal(err)
	}
	if got, err := p.ReadFile(file); err != nil || string(got) != "x" {
		t.Fatalf("ReadFile = %q, %v", got, err)
	}
	if fi, err := p.Lstat(link); err != nil || fi.Mode()&fs.ModeSymlink == 0 {
		t.Fatalf("Lstat followed the link: %v, %v", fi, err)
	}
	if ents, err := p.ReadDir(dir); err != nil || len(ents) != 2 || ents[0].Name() != "f" || ents[1].Name() != "l" {
		t.Fatalf("ReadDir = %v, %v", ents, err)
	}

	missing := filepath.Join(dir, "missing")
	_, err1 := p.ReadFile(missing)
	_, err2 := p.ReadDir(missing)
	_, err3 := p.Lstat(missing)
	err4 := p.Remove(missing)
	for i, err := range []error{err1, err2, err3, err4} {
		var errno syscall.Errno
		if !errors.Is(err, fs.ErrNotExist) || !errors.As(err, &errno) || errno != syscall.ENOENT {
			t.Errorf("missing %d: %v", i, err)
		}
	}

	if err := p.Remove(dir); !errors.Is(err, syscall.ENOTEMPTY) {
		t.Errorf("Remove of a full directory = %v", err)
	}
	if err := p.Remove(link); err != nil {
		t.Fatal(err)
	}
	if err := p.Remove(file); err != nil {
		t.Fatal(err)
	}
	if err := p.Remove(dir); err != nil {
		t.Fatal(err)
	}
}

func TestPrivFSRefusesRelativePaths(t *testing.T) {
	work := t.TempDir()
	t.Chdir(work)
	if err := os.WriteFile("exists", []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir("dir", 0o700); err != nil {
		t.Fatal(err)
	}
	p := NewPrivFS()
	for _, rel := range []string{"exists", "dir", "new", "new/sub", "./exists", "../x", "", " /x"} {
		_, err1 := p.ReadFile(rel)
		err2 := p.WriteFileAtomic(rel, []byte("y"), 0o600)
		err3 := p.MkdirAll(rel, 0o700)
		_, err4 := p.ReadDir(rel)
		err5 := p.Remove(rel)
		_, err6 := p.Lstat(rel)
		err7 := p.SymlinkAtomic("t", rel)
		err8 := p.CreateExclusive(rel, []byte("y"), 0o600)
		_, err9 := p.ReadRegular(rel, 1)
		for i, err := range []error{err1, err2, err3, err4, err5, err6, err7, err8, err9} {
			if !errors.Is(err, fs.ErrInvalid) {
				t.Errorf("%q, method %d: %v", rel, i+1, err)
			}
			var errno syscall.Errno
			if errors.As(err, &errno) {
				t.Errorf("%q, method %d touched the file system: %v", rel, i+1, err)
			}
		}
	}
	wantOnly(t, work, "dir", "exists")
	wantFile(t, filepath.Join(work, "exists"), []byte("x"), 0o600)
	wantOnly(t, filepath.Join(work, "dir"))
	if names := names(t, filepath.Dir(work)); slices.ContainsFunc(names, func(n string) bool { return strings.HasPrefix(n, "x") }) {
		t.Errorf("something was made above the working directory: %q", names)
	}
}

// ReadRegular reads a regular file up to the limit, and nothing else: no link
// is followed, a pipe does not block, and no more than the limit is read.
func TestPrivFSReadRegular(t *testing.T) {
	p := NewPrivFS()
	dir := t.TempDir()
	at := func(name string) string { return filepath.Join(dir, name) }
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.WriteFile(at("file"), []byte("12345678"), 0o600))
	must(os.WriteFile(at("empty"), nil, 0o600))
	must(os.Symlink("file", at("link")))
	must(os.Symlink("missing", at("dangling")))
	must(os.Mkdir(at("dir"), 0o700))
	must(os.WriteFile(at("dir/file"), []byte("x"), 0o600))
	must(os.Symlink("dir", at("linkdir")))
	must(syscall.Mkfifo(at("pipe"), 0o600))
	// A socket path is short; that of the test may be too long.
	sockDir, err := os.MkdirTemp("/tmp", "rr")
	must(err)
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sock := filepath.Join(sockDir, "s")
	l, err := net.Listen("unix", sock)
	must(err)
	defer l.Close()

	for _, tc := range []struct {
		path  string
		limit int64
		data  string
		err   error
	}{
		{at("file"), 8, "12345678", nil},
		{at("file"), 1 << 40, "12345678", nil},
		{at("file"), 7, "", port.ErrFileTooLarge},
		{at("file"), 0, "", port.ErrFileTooLarge},
		{at("empty"), 0, "", nil},
		{at("linkdir/file"), 8, "x", nil}, // only a final link is refused
		{at("link"), 8, "", port.ErrSymlink},
		{at("dangling"), 8, "", port.ErrSymlink},
		{at("linkdir"), 8, "", port.ErrSymlink},
		{at("dir"), 1 << 20, "", port.ErrNotRegular},
		{at("pipe"), 8, "", port.ErrNotRegular},
		{sock, 8, "", port.ErrNotRegular},
		{"/dev/zero", 8, "", port.ErrNotRegular},
		{at("missing"), 8, "", fs.ErrNotExist},
		{"file", 8, "", fs.ErrInvalid},
	} {
		type result struct {
			data []byte
			err  error
		}
		done := make(chan result, 1)
		go func() {
			data, err := p.ReadRegular(tc.path, tc.limit)
			done <- result{data, err}
		}()
		select {
		case r := <-done:
			if string(r.data) != tc.data || !errors.Is(r.err, tc.err) {
				t.Errorf("%s, %d bytes: %q, %v; want %q, %v", tc.path, tc.limit, r.data, r.err, tc.data, tc.err)
			}
			if r.err != nil && !strings.Contains(r.err.Error(), tc.path) {
				t.Errorf("the error does not name %s: %v", tc.path, r.err)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("%s blocks", tc.path)
		}
	}
}

// A file that grows after its size was looked at is not read past the limit.
func TestReadAtMost(t *testing.T) {
	for _, tc := range []struct {
		size, left int
		err        error
	}{{7, 0, nil}, {8, 0, nil}, {9, 0, port.ErrFileTooLarge}, {100, 91, port.ErrFileTooLarge}} {
		r := strings.NewReader(strings.Repeat("x", tc.size))
		data, err := readAtMost(r, 8)
		if err != tc.err || r.Len() != tc.left || err == nil && len(data) != tc.size || err != nil && data != nil {
			t.Errorf("%d bytes: %d read, %v, %d left; want %v, %d left", tc.size, len(data), err, r.Len(), tc.err, tc.left)
		}
	}
}
