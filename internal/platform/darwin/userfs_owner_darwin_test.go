package darwin

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/blue126/remotecc-client/internal/port"
)

func TestUserFSOwner(t *testing.T) {
	u, run := newTestUserFS(t)
	dir := realTempDir(t)
	file := filepath.Join(dir, "f")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	// On macOS a new file takes the group of its directory.
	var st struct{ gid uint32 }
	if fi, err := os.Stat(dir); err == nil {
		st.gid = statGID(fi)
	}
	uid, gid, err := u.Owner(file)
	if err != nil || uid != uint32(os.Getuid()) || gid != st.gid {
		t.Errorf("file: %d:%d, %v", uid, gid, err)
	}
	if uid, _, err := u.Owner(dir); err != nil || uid != uint32(os.Getuid()) {
		t.Errorf("directory: %d, %v", uid, err)
	}
	if c := run.calls[len(run.calls)-1]; c.Args[1] != opOwner || c.Args[2] != dir || c.Stdin != nil {
		t.Errorf("command %q", c.Args)
	}
	if _, _, err := u.Owner(filepath.Join(dir, "missing")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("missing: %v", err)
	}
	// A link is refused, at the end and on the way.
	link := filepath.Join(dir, "link")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{link, filepath.Join(link, "f")} {
		if _, _, err := u.Owner(p); !errors.Is(err, port.ErrSymlink) {
			t.Errorf("%s: %v", p, err)
		}
	}
	if _, _, err := u.Owner("rel"); !errors.Is(err, fs.ErrInvalid) {
		t.Errorf("relative: %v", err)
	}
	run.result = func() (port.Result, error) { return port.Result{Stdout: []byte("[")}, nil }
	if _, _, err := u.Owner(file); !errors.Is(err, ErrUserFSChild) {
		t.Errorf("bad output: %v", err)
	}
}

func TestUserFSChildOwnerUsage(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := userFSChild([]string{opOwner, "/x", "600"}, bytes.NewReader(nil), &out, &errOut); code != exitUsage {
		t.Errorf("extra argument: exit %d", code)
	}
}

// statGID is the group ID of a file described by os.Stat.
func statGID(fi fs.FileInfo) uint32 {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return st.Gid
	}
	return 1<<32 - 1
}
