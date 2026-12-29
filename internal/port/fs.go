package port

import (
	"errors"
	"io/fs"
	"time"
)

// ErrSymlink is returned by UserFS when a component of a path, the last one
// included, is a symbolic link, and by PrivFS.ReadRegular when the last one
// is. The link is not followed.
var ErrSymlink = errors.New("path holds a symbolic link")

// Errors of PrivFS.ReadRegular.
var (
	// ErrNotRegular reports a directory, a pipe, a device or a socket.
	ErrNotRegular = errors.New("not a regular file")
	// ErrFileTooLarge reports a file of more bytes than allowed.
	ErrFileTooLarge = errors.New("the file is larger than allowed")
)

// PrivFS is file-system access performed with the daemon's or installer's
// own (root/SYSTEM) privileges. It is used for the root-owned install
// directory only, never for employee-controlled paths. The one exception is
// ReadRegular, with which install reads its own program and the two files
// beside it, wherever they are.
type PrivFS interface {
	// ReadFile returns the contents of path.
	ReadFile(path string) ([]byte, error)
	// ReadRegular returns the contents of the regular file at path, which
	// another account may change at any time. It opens path once, without
	// following a final symbolic link (ErrSymlink) and without waiting for
	// the other end of a pipe, and decides by what it has opened: anything
	// but a regular file is ErrNotRegular. It reads limit bytes and one more
	// at most; a file that has that one is ErrFileTooLarge.
	ReadRegular(path string, limit int64) ([]byte, error)
	// WriteFileAtomic replaces the file at path: it writes data to a
	// temporary file in the same directory, created with its final
	// permissions perm, renames it over path, and returns after the rename
	// has reached the disk. No temporary file is left behind on failure.
	//
	// After an error path holds either all of the old content (or is still
	// missing) or all of data, never a part of it. The caller has to read
	// it again to know which.
	WriteFileAtomic(path string, data []byte, perm fs.FileMode) error
	// MkdirAll creates path and any missing parents with perm.
	MkdirAll(path string, perm fs.FileMode) error
	// ReadDir lists the entries of the directory at path.
	ReadDir(path string) ([]fs.DirEntry, error)
	// Remove removes the file or empty directory at path.
	Remove(path string) error
	// Lstat describes path without following a final symbolic link.
	Lstat(path string) (fs.FileInfo, error)
	// Owner returns the numeric user and group IDs that own path, without
	// following a final symbolic link.
	Owner(path string) (uid, gid uint32, err error)
	// Readlink returns the target of the symbolic link at path, as it is
	// stored: it may be relative to the directory of path.
	Readlink(path string) (string, error)
	// SymlinkAtomic makes path a symbolic link to target: it makes the link
	// under a temporary name in the same directory and renames it over
	// path, which may be a link already, so that path is at every moment
	// either the old entry or the new link. No temporary link is left behind
	// on failure.
	SymlinkAtomic(target, path string) error
	// CreateExclusive creates the file at path with O_CREAT|O_EXCL and the
	// permissions perm, without following a symbolic link, writes data and
	// flushes it. When path exists, whatever it is, it fails with an error
	// that matches fs.ErrExist and changes nothing. A failure after the file
	// was made removes it.
	CreateExclusive(path string, data []byte, perm fs.FileMode) error
}

// UserFS is file-system access to employee-owned paths (the employee state
// directory, the archive directory, ~/.ssh/config).
//
// Every operation is performed by a child process that has dropped
// privileges to the registered employee, never by root directly. Paths are
// never resolved through symbolic links: an operation whose path contains a
// symbolic link in any component, the last one included, fails with an error
// that matches ErrSymlink instead of following it. Other failures, such as a
// lack of permission of the employee, are returned as they are.
type UserFS interface {
	// ReadFile returns the contents of path.
	ReadFile(path string) ([]byte, error)
	// WriteFileAtomic writes data to a temporary file created with perm and
	// renames it over path.
	WriteFileAtomic(path string, data []byte, perm fs.FileMode) error
	// MkdirAll creates path and any missing parents with perm.
	MkdirAll(path string, perm fs.FileMode) error
	// ReadDir lists the entries of the directory at path.
	ReadDir(path string) ([]fs.DirEntry, error)
	// Remove removes the file or empty directory at path.
	Remove(path string) error
	// Lstat describes path, which must not be a symbolic link either.
	Lstat(path string) (fs.FileInfo, error)
	// Owner returns the numeric user and group IDs that own path, which
	// must not be a symbolic link either. The child describes path as the
	// employee and reports them back.
	Owner(path string) (uid, gid uint32, err error)
	// Inspect describes path, which must not be a symbolic link either,
	// with what Lstat leaves out: its owner and its number of hard links.
	// The child describes path as the employee and reports it back.
	Inspect(path string) (FileStat, error)
	// Rename moves the directory at from to to, which must not exist:
	// when anything, a link included, is at to, it fails with an error that
	// matches fs.ErrExist and changes nothing. Neither path is resolved
	// through a symbolic link, and from itself must not be one. A source
	// that is not a directory fails with ENOTDIR. Once the directory has
	// moved it returns nil: flushing the move to disk is best effort.
	Rename(from, to string) error
}

// FileStat is what UserFS.Inspect reports of a file.
type FileStat struct {
	// Mode holds the type and the permission bits, as fs.FileMode.
	Mode fs.FileMode
	// UID and GID are the numeric user and group IDs that own the file.
	UID, GID uint32
	// Links is the number of hard links to the file.
	Links uint64
	Size  int64
	// ModTime is the time of the last change of the content.
	ModTime time.Time
}
