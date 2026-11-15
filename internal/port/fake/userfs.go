package fake

import (
	"io/fs"
	"sync"

	"github.com/blue126/remotecc-client/internal/port"
)

var _ port.UserFS = (*UserFS)(nil)

// UserFS is an in-memory port.UserFS. The real implementation runs every
// operation in a child process dropped to the registered employee and never
// follows symbolic links; this fake has no symbolic links at all, so every
// path is resolved literally. The zero value is ready to use.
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
	f.once.Do(func() { f.fs = newMemFS() })
	return f.fs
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
