package fake

import (
	"bytes"
	"io/fs"
	"slices"
	"sync"

	"github.com/blue126/remotecc-client/internal/port"
)

var _ port.PrivFS = (*PrivFS)(nil)

// PrivFS is an in-memory port.PrivFS that records its calls. The zero value
// is ready to use.
//
// Every file it makes is owned by root (0, 0). Symbolic links are followed
// like the system does, except a final one for Lstat, Owner, Readlink and
// Remove. Symlink, Mknod, Chown and Chmod shape the tree for a test; they are not
// methods of the port and are not recorded.
type PrivFS struct {
	once sync.Once
	fs   *memFS
	// Err, when set, is returned by every method.
	Err error

	mu         sync.Mutex
	reads      []PrivFSCall
	writes     []PrivFSCall
	readErrs   map[string]error
	writeFails map[string]writeFailure
}

// PrivFSCall is one call of a PrivFS, whether it succeeded or not.
type PrivFSCall struct {
	// Op is the name of the method.
	Op string
	// Path is the path as it was given.
	Path string
	// Data is what WriteFileAtomic or CreateExclusive was given, or the
	// target of SymlinkAtomic.
	Data []byte
	// Perm is what WriteFileAtomic, CreateExclusive or MkdirAll was given.
	Perm fs.FileMode
}

type writeFailure struct {
	err      error
	replaced bool
}

// NewPrivFS returns an empty file tree containing only "/". The zero value
// is equivalent.
func NewPrivFS() *PrivFS { return &PrivFS{} }

func (f *PrivFS) mem() *memFS {
	f.once.Do(func() { f.fs = newMemFS() })
	return f.fs
}

// Reads returns the calls of ReadFile, ReadRegular, ReadDir, Lstat, Owner and
// Readlink so far.
func (f *PrivFS) Reads() []PrivFSCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.reads)
}

// Writes returns the calls of WriteFileAtomic, MkdirAll, Remove,
// SymlinkAtomic and CreateExclusive so far. Data is what WriteFileAtomic or
// CreateExclusive was given; for SymlinkAtomic it is the target.
func (f *PrivFS) Writes() []PrivFSCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := slices.Clone(f.writes)
	for i := range out {
		out[i].Data = bytes.Clone(out[i].Data)
	}
	return out
}

// FailRead makes ReadFile and ReadRegular of path return err. A nil err ends that.
func (f *PrivFS) FailRead(path string, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.readErrs == nil {
		f.readErrs = map[string]error{}
	}
	f.readErrs[cleanKey(path)] = err
}

// FailWrite makes WriteFileAtomic, CreateExclusive and SymlinkAtomic to path
// return err: without any effect, or when replaced is set after it has
// replaced the file. A nil err ends that.
func (f *PrivFS) FailWrite(path string, err error, replaced bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.writeFails == nil {
		f.writeFails = map[string]writeFailure{}
	}
	f.writeFails[cleanKey(path)] = writeFailure{err: err, replaced: replaced}
}

// cleanKey is the form of p that errors are registered under.
func cleanKey(p string) string {
	if c, err := clean("", p); err == nil {
		return c
	}
	return p
}

func (f *PrivFS) read(op, path string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reads = append(f.reads, PrivFSCall{Op: op, Path: path})
	return f.Err
}

func (f *PrivFS) write(c PrivFSCall) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	c.Data = bytes.Clone(c.Data)
	f.writes = append(f.writes, c)
	return f.Err
}

// ReadFile implements port.PrivFS.
func (f *PrivFS) ReadFile(path string) ([]byte, error) {
	if err := f.readContent("ReadFile", path); err != nil {
		return nil, err
	}
	return f.mem().readFile(path)
}

// ReadRegular implements port.PrivFS.
func (f *PrivFS) ReadRegular(path string, limit int64) ([]byte, error) {
	if err := f.readContent("ReadRegular", path); err != nil {
		return nil, err
	}
	return f.mem().readRegular(path, limit)
}

// readContent is read with the errors of FailRead.
func (f *PrivFS) readContent(op, path string) error {
	if err := f.read(op, path); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.readErrs[cleanKey(path)]
}

// WriteFileAtomic implements port.PrivFS.
func (f *PrivFS) WriteFileAtomic(path string, data []byte, perm fs.FileMode) error {
	if err := f.write(PrivFSCall{Op: "WriteFileAtomic", Path: path, Data: data, Perm: perm}); err != nil {
		return err
	}
	f.mu.Lock()
	fail := f.writeFails[cleanKey(path)]
	f.mu.Unlock()
	if fail.err != nil && !fail.replaced {
		return fail.err
	}
	if err := f.mem().writeFileAtomic(path, data, perm); err != nil {
		return err
	}
	return fail.err
}

// failure returns the failure registered for path.
func (f *PrivFS) failure(path string) writeFailure {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.writeFails[cleanKey(path)]
}

// SymlinkAtomic implements port.PrivFS.
func (f *PrivFS) SymlinkAtomic(target, path string) error {
	if err := f.write(PrivFSCall{Op: "SymlinkAtomic", Path: path, Data: []byte(target)}); err != nil {
		return err
	}
	fail := f.failure(path)
	if fail.err != nil && !fail.replaced {
		return fail.err
	}
	if err := f.mem().symlinkAtomic(target, path); err != nil {
		return err
	}
	return fail.err
}

// CreateExclusive implements port.PrivFS.
func (f *PrivFS) CreateExclusive(path string, data []byte, perm fs.FileMode) error {
	if err := f.write(PrivFSCall{Op: "CreateExclusive", Path: path, Data: data, Perm: perm}); err != nil {
		return err
	}
	fail := f.failure(path)
	if fail.err != nil && !fail.replaced {
		return fail.err
	}
	if err := f.mem().createExclusive(path, data, perm); err != nil {
		return err
	}
	return fail.err
}

// MkdirAll implements port.PrivFS.
func (f *PrivFS) MkdirAll(path string, perm fs.FileMode) error {
	if err := f.write(PrivFSCall{Op: "MkdirAll", Path: path, Perm: perm}); err != nil {
		return err
	}
	return f.mem().mkdirAll(path, perm)
}

// ReadDir implements port.PrivFS.
func (f *PrivFS) ReadDir(path string) ([]fs.DirEntry, error) {
	if err := f.read("ReadDir", path); err != nil {
		return nil, err
	}
	return f.mem().readDir(path)
}

// Remove implements port.PrivFS.
func (f *PrivFS) Remove(path string) error {
	if err := f.write(PrivFSCall{Op: "Remove", Path: path}); err != nil {
		return err
	}
	return f.mem().remove(path)
}

// Lstat implements port.PrivFS.
func (f *PrivFS) Lstat(path string) (fs.FileInfo, error) {
	if err := f.read("Lstat", path); err != nil {
		return nil, err
	}
	return f.mem().lstat(path)
}

// Owner implements port.PrivFS.
func (f *PrivFS) Owner(path string) (uid, gid uint32, err error) {
	if err := f.read("Owner", path); err != nil {
		return 0, 0, err
	}
	return f.mem().owner(path)
}

// Readlink implements port.PrivFS.
func (f *PrivFS) Readlink(path string) (string, error) {
	if err := f.read("Readlink", path); err != nil {
		return "", err
	}
	return f.mem().readlink(path)
}

// Symlink makes a symbolic link at path to target, owned by root. The
// parent of path must exist and path must not.
func (f *PrivFS) Symlink(target, path string) error { return f.mem().symlink(target, path) }

// Mknod makes the special file path of mode, such as fs.ModeSocket|0o755,
// owned by root. The parent must exist and path must not.
func (f *PrivFS) Mknod(path string, mode fs.FileMode) error { return f.mem().mknod(path, mode) }

// Chown sets the owner of path, without following a final link.
func (f *PrivFS) Chown(path string, uid, gid uint32) error { return f.mem().chown(path, uid, gid) }

// Chmod sets the permission bits, and the setuid, setgid and sticky bits, of
// path to those of mode, without following a final link.
func (f *PrivFS) Chmod(path string, mode fs.FileMode) error { return f.mem().chmod(path, mode) }
