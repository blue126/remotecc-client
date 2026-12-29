package darwin

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/blue126/remotecc-client/internal/port"
)

const (
	// tmpRandom is how many random bytes, in hex, end the name of a
	// temporary file of WriteFileAtomic.
	tmpRandom = 8
	// tmpTries is how many names WriteFileAtomic tries for it.
	tmpTries = 16
)

// The disk synchronisations of PrivFS. Tests replace them.
var (
	// syncFile flushes a temporary file before it is renamed.
	syncFile = (*os.File).Sync
	// syncDir flushes the directory after the rename.
	syncDir = (*os.File).Sync
)

var _ port.PrivFS = (*PrivFS)(nil)

// PrivFS is the port.PrivFS of macOS: plain file system calls with the
// privileges of this process.
//
// Every method refuses a path that is not absolute with an error that
// wraps fs.ErrInvalid, before it touches the file system. Other errors are
// those of package os: an *fs.PathError or *os.LinkError that keeps the
// syscall.Errno, so a missing file matches fs.ErrNotExist.
//
// Its calls are not bounded in time. WriteFileAtomic waits for the disk
// twice, with F_FULLFSYNC on the file and on its directory, and neither
// the system calls nor the disk can be given a time limit; a stalled disk
// stalls the caller.
type PrivFS struct{}

// NewPrivFS returns a PrivFS.
func NewPrivFS() *PrivFS { return &PrivFS{} }

// abs returns nil when path is absolute, or the error for op.
func abs(op, path string) error {
	if strings.HasPrefix(path, "/") {
		return nil
	}
	return &fs.PathError{Op: op, Path: path, Err: fs.ErrInvalid}
}

// ReadFile implements port.PrivFS with os.ReadFile.
func (*PrivFS) ReadFile(path string) ([]byte, error) {
	if err := abs("read", path); err != nil {
		return nil, err
	}
	return os.ReadFile(path)
}

// ReadRegular implements port.PrivFS. O_NONBLOCK keeps a pipe without a
// writer from blocking the open, and O_NOCTTY a terminal from becoming that of
// this process.
func (*PrivFS) ReadRegular(path string, limit int64) ([]byte, error) {
	if err := abs("read", path); err != nil {
		return nil, err
	}
	fail := func(err error) ([]byte, error) { return nil, &fs.PathError{Op: "read", Path: path, Err: err} }
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_NOCTTY, 0)
	switch {
	case errors.Is(err, syscall.ELOOP):
		return fail(port.ErrSymlink)
	case errors.Is(err, syscall.EOPNOTSUPP): // a socket
		return fail(port.ErrNotRegular)
	case err != nil:
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	switch {
	case err != nil:
		return nil, err
	case !info.Mode().IsRegular():
		return fail(port.ErrNotRegular)
	case info.Size() > limit:
		return fail(port.ErrFileTooLarge)
	}
	data, err := readAtMost(f, limit) // it may have grown since
	if err == port.ErrFileTooLarge {
		return fail(err)
	}
	return data, err
}

// readAtMost reads r to its end, but no more than limit bytes and one: with
// that one it is port.ErrFileTooLarge.
func readAtMost(r io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	switch {
	case err != nil:
		return nil, err
	case int64(len(data)) > limit:
		return nil, port.ErrFileTooLarge
	}
	return data, nil
}

// ReadDir implements port.PrivFS with os.ReadDir.
func (*PrivFS) ReadDir(path string) ([]fs.DirEntry, error) {
	if err := abs("readdir", path); err != nil {
		return nil, err
	}
	return os.ReadDir(path)
}

// Remove implements port.PrivFS with os.Remove.
func (*PrivFS) Remove(path string) error {
	if err := abs("remove", path); err != nil {
		return err
	}
	return os.Remove(path)
}

// Lstat implements port.PrivFS with os.Lstat, which does not follow a final
// symbolic link.
func (*PrivFS) Lstat(path string) (fs.FileInfo, error) {
	if err := abs("lstat", path); err != nil {
		return nil, err
	}
	return os.Lstat(path)
}

// Owner implements port.PrivFS with lstat, which does not follow a final
// symbolic link.
func (*PrivFS) Owner(path string) (uid, gid uint32, err error) {
	if err := abs("owner", path); err != nil {
		return 0, 0, err
	}
	var st unix.Stat_t
	if err := unix.Lstat(path, &st); err != nil {
		return 0, 0, &fs.PathError{Op: "owner", Path: path, Err: err}
	}
	return st.Uid, st.Gid, nil
}

// Readlink implements port.PrivFS with os.Readlink.
func (*PrivFS) Readlink(path string) (string, error) {
	if err := abs("readlink", path); err != nil {
		return "", err
	}
	return os.Readlink(path)
}

// WriteFileAtomic implements port.PrivFS. Like the fake, it takes path in
// its clean form (filepath.Clean). It makes ".<name>.tmp-<random
// hex>" in the directory of path exclusively, without following a symbolic
// link, sets its mode to perm&0o777 with fchmod so that the umask does not
// narrow it, writes data, flushes it to the disk and renames it over path.
// Then it flushes the directory, so that the rename is on the disk too.
//
// Until the rename, a failure removes the temporary file and leaves path as
// it was. When opening or flushing the directory fails, path already has
// the new content and that error is returned: the rename may not survive a
// crash. A temporary file left by a crash is not cleaned up.
func (*PrivFS) WriteFileAtomic(path string, data []byte, perm fs.FileMode) error {
	if err := abs("write", path); err != nil {
		return err
	}
	clean := filepath.Clean(path)
	if clean == "/" {
		return &fs.PathError{Op: "write", Path: path, Err: syscall.EISDIR}
	}
	dir, name := filepath.Dir(clean), filepath.Base(clean)
	f, err := createTemp(dir, name, perm&0o777)
	if err != nil {
		return err
	}
	tmp := f.Name()
	if err := fillTemp(f, data, perm&0o777); err != nil {
		return discard(err, tmp)
	}
	if err := os.Rename(tmp, clean); err != nil {
		return discard(err, tmp)
	}
	return syncDirOf(dir)
}

// syncDirOf opens dir and flushes it, so that a rename or a new entry in it
// is on the disk.
func syncDirOf(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	err = syncDir(d)
	if cerr := d.Close(); err == nil {
		err = cerr
	}
	return err
}

// SymlinkAtomic implements port.PrivFS. Like the fake, it takes path in its
// clean form (filepath.Clean). It makes the link as ".<name>.tmp-<random
// hex>" in the directory of path, renames it over path and flushes the
// directory. rename(2) replaces a file or a link at path, never what a link
// there points to, and fails for a directory. When flushing the directory
// fails, path is the new link already and that error is returned.
func (*PrivFS) SymlinkAtomic(target, path string) error {
	if err := abs("symlink", path); err != nil {
		return err
	}
	clean := filepath.Clean(path)
	if clean == "/" {
		return &fs.PathError{Op: "symlink", Path: path, Err: syscall.EISDIR}
	}
	dir, name := filepath.Dir(clean), filepath.Base(clean)
	var tmp string
	var err error
	for range tmpTries {
		b := make([]byte, tmpRandom)
		_, _ = rand.Read(b) // never fails
		tmp = filepath.Join(dir, "."+name+".tmp-"+hex.EncodeToString(b))
		if err = os.Symlink(target, tmp); !errors.Is(err, fs.ErrExist) {
			break
		}
	}
	if err != nil {
		return err
	}
	if err := os.Rename(tmp, clean); err != nil {
		return discard(err, tmp)
	}
	return syncDirOf(dir)
}

// CreateExclusive implements port.PrivFS. Like the fake, it takes path in
// its clean form (filepath.Clean). It opens path with
// O_CREAT|O_EXCL|O_NOFOLLOW, so that anything at path, a symbolic link
// included, fails with EEXIST; sets its mode to perm&0o777 with fchmod, so
// that the umask does not narrow it; writes data, flushes it with
// F_FULLFSYNC and flushes the directory. A failure before the directory is
// flushed removes the file.
func (*PrivFS) CreateExclusive(path string, data []byte, perm fs.FileMode) error {
	if err := abs("create", path); err != nil {
		return err
	}
	clean := filepath.Clean(path)
	f, err := os.OpenFile(clean, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, perm&0o777)
	if err != nil {
		return err
	}
	if err := fillTemp(f, data, perm&0o777); err != nil {
		return discard(err, clean)
	}
	return syncDirOf(filepath.Dir(clean))
}

// createTemp makes a new temporary file for name in dir.
func createTemp(dir, name string, perm fs.FileMode) (*os.File, error) {
	var err error
	for range tmpTries {
		b := make([]byte, tmpRandom)
		_, _ = rand.Read(b) // never fails
		tmp := filepath.Join(dir, "."+name+".tmp-"+hex.EncodeToString(b))
		// os.OpenFile adds O_CLOEXEC. The mode can only be narrowed by
		// the umask, never widened.
		var f *os.File
		f, err = os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, perm)
		if err == nil {
			return f, nil
		}
		if !errors.Is(err, fs.ErrExist) {
			return nil, err
		}
	}
	return nil, err
}

// fillTemp sets the mode of f, writes data, flushes and closes it. f is
// closed on return.
func fillTemp(f *os.File, data []byte, perm fs.FileMode) error {
	err := f.Chmod(perm)
	if err == nil {
		_, err = f.Write(data)
	}
	if err == nil {
		err = syncFile(f)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// discard removes the temporary file after err. The error keeps err first,
// so that its errno is the one found; a failed removal is joined to it.
func discard(err error, tmp string) error {
	if rerr := os.Remove(tmp); rerr != nil {
		return errors.Join(err, rerr)
	}
	return err
}

// MkdirAll implements port.PrivFS like os.MkdirAll, but sets the mode of
// every directory it makes to perm&0o777, whatever the umask. Directories
// that exist already keep their mode. A part of path that exists and is not
// a directory fails with ENOTDIR. Like the fake, it takes path in its clean
// form (filepath.Clean).
func (*PrivFS) MkdirAll(path string, perm fs.FileMode) error {
	if err := abs("mkdir", path); err != nil {
		return err
	}
	// Like the fake, and so that ".." does not leave a directory behind.
	return mkdirAll(filepath.Clean(path), uint32(perm&0o777))
}

func mkdirAll(path string, mode uint32) error {
	// Like os.MkdirAll, Stat follows a symbolic link to a directory.
	if fi, err := os.Stat(path); err == nil {
		if fi.IsDir() {
			return nil
		}
		return &fs.PathError{Op: "mkdir", Path: path, Err: syscall.ENOTDIR}
	}
	// The parent: path without its final separators and element.
	i := len(path) - 1
	for i >= 0 && path[i] == '/' {
		i--
	}
	for i >= 0 && path[i] != '/' {
		i--
	}
	if parent := path[:max(i, 0)]; parent != "" && strings.Trim(parent, "/") != "" {
		if err := mkdirAll(parent, mode); err != nil {
			return err
		}
	}
	if err := unix.Mkdir(path, mode); err != nil {
		// Made by someone else meanwhile: it is not ours to change.
		if fi, lerr := os.Lstat(path); lerr == nil && fi.IsDir() {
			return nil
		}
		return &fs.PathError{Op: "mkdir", Path: path, Err: err}
	}
	if err := unix.Fchmodat(unix.AT_FDCWD, path, mode, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return &fs.PathError{Op: "chmod", Path: path, Err: err}
	}
	return nil
}
