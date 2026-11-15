package fake

import (
	"io/fs"
	"sync"

	"github.com/blue126/remotecc-client/internal/port"
)

var _ port.PrivFS = (*PrivFS)(nil)

// PrivFS is an in-memory port.PrivFS. The zero value is ready to use.
type PrivFS struct {
	once sync.Once
	fs   *memFS
	// Err, when set, is returned by every method.
	Err error
}

// NewPrivFS returns an empty file tree containing only "/". The zero value
// is equivalent.
func NewPrivFS() *PrivFS { return &PrivFS{} }

func (f *PrivFS) mem() *memFS {
	f.once.Do(func() { f.fs = newMemFS() })
	return f.fs
}

// ReadFile implements port.PrivFS.
func (f *PrivFS) ReadFile(path string) ([]byte, error) {
	if f.Err != nil {
		return nil, f.Err
	}
	return f.mem().readFile(path)
}

// WriteFileAtomic implements port.PrivFS.
func (f *PrivFS) WriteFileAtomic(path string, data []byte, perm fs.FileMode) error {
	if f.Err != nil {
		return f.Err
	}
	return f.mem().writeFileAtomic(path, data, perm)
}

// MkdirAll implements port.PrivFS.
func (f *PrivFS) MkdirAll(path string, perm fs.FileMode) error {
	if f.Err != nil {
		return f.Err
	}
	return f.mem().mkdirAll(path, perm)
}

// ReadDir implements port.PrivFS.
func (f *PrivFS) ReadDir(path string) ([]fs.DirEntry, error) {
	if f.Err != nil {
		return nil, f.Err
	}
	return f.mem().readDir(path)
}

// Remove implements port.PrivFS.
func (f *PrivFS) Remove(path string) error {
	if f.Err != nil {
		return f.Err
	}
	return f.mem().remove(path)
}

// Lstat implements port.PrivFS.
func (f *PrivFS) Lstat(path string) (fs.FileInfo, error) {
	if f.Err != nil {
		return nil, f.Err
	}
	return f.mem().lstat(path)
}
