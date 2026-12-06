package port

import "io/fs"

// PrivFS is file-system access performed with the daemon's or installer's
// own (root/SYSTEM) privileges. It is used for the root-owned install
// directory only, never for employee-controlled paths.
type PrivFS interface {
	// ReadFile returns the contents of path.
	ReadFile(path string) ([]byte, error)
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
}

// UserFS is file-system access to employee-owned paths (the employee state
// directory, the archive directory, ~/.ssh/config).
//
// Every operation is performed by a child process that has dropped
// privileges to the registered employee, never by root directly. Paths are
// never resolved through symbolic links: an operation whose path contains a
// symbolic link in any component fails instead of following it.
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
	// Lstat describes path without following a symbolic link.
	Lstat(path string) (fs.FileInfo, error)
}
