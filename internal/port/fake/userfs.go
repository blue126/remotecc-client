package fake

import (
	"io/fs"
	"sync"

	"github.com/blue126/remotecc-client/internal/port"
)

var _ port.UserFS = (*UserFS)(nil)

// UserFS is an in-memory port.UserFS. The real implementation runs every
// operation in a child process dropped to the registered employee; this fake
// has no accounts and no permissions. Like the real one, it never follows a
// symbolic link: a path with a link in any component fails with an error
// that matches port.ErrSymlink. Symlink makes one for a test. The zero
// value is ready to use.
type UserFS struct {
	once sync.Once
	fs   *memFS
	// Err, when set, is returned by every method.
	Err error
}

// NewUserFS returns an empty file tree containing only "/". The zero value
// is equivalent.
func NewUserFS() *UserFS { return &UserFS{} }

func (f *UserFS) mem() *memFS {
	f.once.Do(func() {
		f.fs = newMemFS()
		f.fs.noFollow = true
	})
	return f.fs
}

// Symlink makes a symbolic link at path to target. The parent of path must
// exist and path must not; links on the way to it are followed. It is not a
// method of the port.
func (f *UserFS) Symlink(target, path string) error { return f.mem().symlink(target, path) }

// Chown sets the owner of path, which must not pass through a link. Every
// node is owned by root (0, 0) until then. It is not a method of the port.
func (f *UserFS) Chown(path string, uid, gid uint32) error { return f.mem().chown(path, uid, gid) }

// CreateAs makes uid and gid the owner of every file and directory that the
// port methods create from now on, as the real UserFS acting as that
// employee does. Until then they are owned by root (0, 0). It is not a
// method of the port.
func (f *UserFS) CreateAs(uid, gid uint32) { f.mem().createAs(uid, gid) }

// Hardlink gives the file at existing the second name path, so that
// Inspect reports two links for both. The parent of path must exist and
// path must not. It is not a method of the port.
func (f *UserFS) Hardlink(existing, path string) error { return f.mem().hardlink(existing, path) }

// Mknod makes the special file path of mode, such as
// fs.ModeNamedPipe|0o644, owned by root. The parent must exist and path
// must not. It is not a method of the port.
func (f *UserFS) Mknod(path string, mode fs.FileMode) error { return f.mem().mknod(path, mode) }

// Inspect implements port.UserFS. Links counts the names of the file:
// one, unless Hardlink gave it more.
func (f *UserFS) Inspect(path string) (port.FileStat, error) {
	if f.Err != nil {
		return port.FileStat{}, f.Err
	}
	return f.mem().inspect(path)
}

// Owner implements port.UserFS.
func (f *UserFS) Owner(path string) (uid, gid uint32, err error) {
	if f.Err != nil {
		return 0, 0, f.Err
	}
	return f.mem().owner(path)
}

// ReadFile implements port.UserFS.
func (f *UserFS) ReadFile(path string) ([]byte, error) {
	if f.Err != nil {
		return nil, f.Err
	}
	return f.mem().readFile(path)
}

// WriteFileAtomic implements port.UserFS.
func (f *UserFS) WriteFileAtomic(path string, data []byte, perm fs.FileMode) error {
	if f.Err != nil {
		return f.Err
	}
	return f.mem().writeFileAtomic(path, data, perm)
}

// MkdirAll implements port.UserFS.
func (f *UserFS) MkdirAll(path string, perm fs.FileMode) error {
	if f.Err != nil {
		return f.Err
	}
	return f.mem().mkdirAll(path, perm)
}

// ReadDir implements port.UserFS.
func (f *UserFS) ReadDir(path string) ([]fs.DirEntry, error) {
	if f.Err != nil {
		return nil, f.Err
	}
	return f.mem().readDir(path)
}

// Remove implements port.UserFS.
func (f *UserFS) Remove(path string) error {
	if f.Err != nil {
		return f.Err
	}
	return f.mem().remove(path)
}

// Lstat implements port.UserFS.
func (f *UserFS) Lstat(path string) (fs.FileInfo, error) {
	if f.Err != nil {
		return nil, f.Err
	}
	return f.mem().lstat(path)
}
