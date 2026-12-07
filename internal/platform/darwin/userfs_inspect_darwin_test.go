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

func TestUserFSInspect(t *testing.T) {
	u, run := newTestUserFS(t)
	dir := realTempDir(t)
	file := filepath.Join(dir, "f")
	if err := os.WriteFile(file, []byte("abc"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(file, 0o644); err != nil {
		t.Fatal(err)
	}
	st, err := u.Inspect(file)
	if err != nil || st.Mode != 0o644 || st.UID != uint32(os.Getuid()) || st.Links != 1 || st.Size != 3 || st.ModTime.IsZero() {
		t.Errorf("file %+v, %v", st, err)
	}
	if c := run.calls[len(run.calls)-1]; c.Args[1] != opInspect || c.Args[2] != file || c.Stdin != nil {
		t.Errorf("command %q", c.Args)
	}
	// A second hard link.
	if err := os.Link(file, filepath.Join(dir, "g")); err != nil {
		t.Fatal(err)
	}
	if st, err := u.Inspect(file); err != nil || st.Links != 2 {
		t.Errorf("hard link: %+v, %v", st, err)
	}
	// A FIFO is described, not opened.
	fifo := filepath.Join(dir, "p")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	if st, err := u.Inspect(fifo); err != nil || st.Mode.Type() != fs.ModeNamedPipe {
		t.Errorf("fifo: %+v, %v", st, err)
	}
	if st, err := u.Inspect(dir); err != nil || !st.Mode.IsDir() {
		t.Errorf("directory: %+v, %v", st, err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(file, link); err != nil {
		t.Fatal(err)
	}
	if _, err := u.Inspect(link); !errors.Is(err, port.ErrSymlink) {
		t.Errorf("link: %v", err)
	}
	if _, err := u.Inspect(filepath.Join(dir, "missing")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("missing: %v", err)
	}
	if _, err := u.Inspect("rel"); !errors.Is(err, fs.ErrInvalid) {
		t.Errorf("relative: %v", err)
	}
	run.result = func() (port.Result, error) { return port.Result{Stdout: []byte("[")}, nil }
	if _, err := u.Inspect(file); !errors.Is(err, ErrUserFSChild) {
		t.Errorf("bad output: %v", err)
	}
}

func TestUserFSChildInspectUsage(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := userFSChild([]string{opInspect, "/x", "600"}, bytes.NewReader(nil), &out, &errOut); code != exitUsage {
		t.Errorf("extra argument: exit %d", code)
	}
}
