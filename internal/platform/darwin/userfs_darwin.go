package darwin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/blue126/remotecc-client/internal/port"
)

// userFSTimeout is how long one operation of UserFS may take.
const userFSTimeout = 30 * time.Second

// ErrUserFSAccount is returned by NewUserFS for an account that is root or
// in the group of root: the child would not drop any privilege.
var ErrUserFSAccount = errors.New("darwin: UserFS needs an account other than root")

// ErrUserFSChild reports a child of UserFS that failed in a way that has no
// error of its own, such as an exit code UserFS does not know.
var ErrUserFSChild = errors.New("darwin: the UserFS child failed")

var _ port.UserFS = (*UserFS)(nil)

// UserFS is the port.UserFS of macOS. Every operation runs the remotecc
// binary as a child, with UserFSRole as its first argument (see
// RunUserFSChild), through a port.ProcRunner: with the user and group ID of
// the employee, no supplementary groups and an empty environment. Data to
// write goes to its stdin; what it reads comes back on its stdout. This
// process itself never opens, stats or otherwise touches the path.
//
// Every method refuses a path that is not absolute with an error that wraps
// fs.ErrInvalid, before it starts anything. Other errors are *fs.PathError:
// a symbolic link in the path matches port.ErrSymlink, the failures of the
// child that have an errno match it (so a missing file matches
// fs.ErrNotExist and a refusal fs.ErrPermission), and an error of the
// runner is kept as it is. ReadFile fails for a file larger than the
// output the runner keeps (1 MiB). An operation is given 30 s.
type UserFS struct {
	run     port.ProcRunner
	exe     string
	cred    port.Cred
	timeout time.Duration
}

// NewUserFS returns a UserFS that runs exe, the absolute path of the
// remotecc binary, as the account uid and gid. It returns ErrUserFSAccount
// when uid or gid is 0, and an error wrapping port.ErrRelativePath when exe
// is not absolute. Making it starts nothing.
func NewUserFS(run port.ProcRunner, exe string, uid, gid uint32) (*UserFS, error) {
	if err := (port.Cmd{Path: exe}).Validate(); err != nil {
		return nil, err
	}
	if uid == 0 || gid == 0 {
		return nil, ErrUserFSAccount
	}
	return &UserFS{run: run, exe: exe, cred: port.Cred{UID: uid, GID: gid}, timeout: userFSTimeout}, nil
}

// do runs the child for op on path and returns its stdout.
func (u *UserFS) do(op, path string, stdin []byte, extra ...string) ([]byte, error) {
	if !strings.HasPrefix(path, "/") {
		return nil, &fs.PathError{Op: op, Path: path, Err: fs.ErrInvalid}
	}
	ctx, cancel := context.WithTimeout(context.Background(), u.timeout)
	defer cancel()
	cred := u.cred
	res, err := u.run.Run(ctx, port.Cmd{
		Path:  u.exe,
		Args:  append([]string{UserFSRole, op, path}, extra...),
		Env:   []string{},
		Cred:  &cred,
		Stdin: stdin,
	})
	if err != nil {
		return nil, &fs.PathError{Op: op, Path: path, Err: err}
	}
	if res.ExitCode != exitOK {
		return nil, &fs.PathError{Op: op, Path: path, Err: exitError(res.ExitCode)}
	}
	return res.Stdout, nil
}

// exitError is the error for an exit code of the child other than exitOK.
func exitError(code int) error {
	switch code {
	case exitSymlink:
		return port.ErrSymlink
	case exitNotExist:
		return syscall.ENOENT
	case exitPermission:
		return syscall.EACCES
	case exitExist:
		return syscall.EEXIST
	case exitNotDir:
		return syscall.ENOTDIR
	case exitIsDir:
		return syscall.EISDIR
	case exitNotEmpty:
		return syscall.ENOTEMPTY
	case exitInvalid:
		return syscall.EINVAL
	}
	return fmt.Errorf("%w: exit code %d", ErrUserFSChild, code)
}

// perm is the argument of the child for the permission bits of perm.
func perm(p fs.FileMode) string { return strconv.FormatUint(uint64(p&0o777), 8) }

// ReadFile implements port.UserFS.
func (u *UserFS) ReadFile(path string) ([]byte, error) {
	return u.do(opRead, path, nil)
}

// WriteFileAtomic implements port.UserFS. The child writes a temporary file
// in the directory of path with the mode perm&0o777, flushes it with
// F_FULLFSYNC, renames it over path and flushes the directory.
func (u *UserFS) WriteFileAtomic(path string, data []byte, p fs.FileMode) error {
	if data == nil {
		data = []byte{}
	}
	_, err := u.do(opWrite, path, data, perm(p))
	return err
}

// MkdirAll implements port.UserFS. Directories it makes get the mode
// perm&0o777, whatever the umask; those that exist keep theirs.
func (u *UserFS) MkdirAll(path string, p fs.FileMode) error {
	_, err := u.do(opMkdirAll, path, nil, perm(p))
	return err
}

// ReadDir implements port.UserFS. The entries are sorted by name; one that
// is a symbolic link is listed as such.
func (u *UserFS) ReadDir(path string) ([]fs.DirEntry, error) {
	out, err := u.do(opReadDir, path, nil)
	if err != nil {
		return nil, err
	}
	var entries []childEntry
	if err := json.Unmarshal(out, &entries); err != nil {
		return nil, &fs.PathError{Op: opReadDir, Path: path, Err: fmt.Errorf("%w: unreadable output", ErrUserFSChild)}
	}
	list := make([]fs.DirEntry, 0, len(entries))
	for _, e := range entries {
		list = append(list, fs.FileInfoToDirEntry(childInfo{e}))
	}
	return list, nil
}

// Remove implements port.UserFS.
func (u *UserFS) Remove(path string) error {
	_, err := u.do(opRemove, path, nil)
	return err
}

// Rename implements port.UserFS. The child opens the parents of both paths
// without following a link, refuses a source that is a link or not a
// directory, and renames it with renameatx_np(RENAME_EXCL), so that a
// destination that exists, whatever it is, fails with EEXIST. It then
// flushes the destination directory as best it can: once the rename is
// done, a failed flush is not an error.
func (u *UserFS) Rename(from, to string) error {
	if !strings.HasPrefix(to, "/") {
		return &fs.PathError{Op: opRename, Path: to, Err: fs.ErrInvalid}
	}
	_, err := u.do(opRename, from, nil, to)
	return err
}

// Lstat implements port.UserFS. Sys of the result is nil.
func (u *UserFS) Lstat(path string) (fs.FileInfo, error) {
	out, err := u.do(opLstat, path, nil)
	if err != nil {
		return nil, err
	}
	var e childEntry
	if err := json.Unmarshal(out, &e); err != nil {
		return nil, &fs.PathError{Op: opLstat, Path: path, Err: fmt.Errorf("%w: unreadable output", ErrUserFSChild)}
	}
	return childInfo{e}, nil
}

// Owner implements port.UserFS: the child describes path as the employee,
// without following a symbolic link in any component, and reports its user
// and group ID.
func (u *UserFS) Owner(path string) (uid, gid uint32, err error) {
	out, err := u.do(opOwner, path, nil)
	if err != nil {
		return 0, 0, err
	}
	var o ownerReport
	if err := json.Unmarshal(out, &o); err != nil {
		return 0, 0, &fs.PathError{Op: opOwner, Path: path, Err: fmt.Errorf("%w: unreadable output", ErrUserFSChild)}
	}
	return o.UID, o.GID, nil
}

// Inspect implements port.UserFS: the child describes path as the
// employee, without following a symbolic link in any component, and reports
// its type, mode, owner, number of hard links, size and modification time.
func (u *UserFS) Inspect(path string) (port.FileStat, error) {
	out, err := u.do(opInspect, path, nil)
	if err != nil {
		return port.FileStat{}, err
	}
	var r inspectReport
	if err := json.Unmarshal(out, &r); err != nil {
		return port.FileStat{}, &fs.PathError{Op: opInspect, Path: path, Err: fmt.Errorf("%w: unreadable output", ErrUserFSChild)}
	}
	return port.FileStat{Mode: fs.FileMode(r.Mode), UID: r.UID, GID: r.GID, Links: r.Links, Size: r.Size, ModTime: time.Unix(0, r.ModTime)}, nil
}

// childInfo is the fs.FileInfo of what the child reported.
type childInfo struct{ e childEntry }

func (i childInfo) Name() string       { return i.e.Name }
func (i childInfo) Size() int64        { return i.e.Size }
func (i childInfo) Mode() fs.FileMode  { return fs.FileMode(i.e.Mode) }
func (i childInfo) ModTime() time.Time { return time.Unix(0, i.e.ModTime) }
func (i childInfo) IsDir() bool        { return i.Mode().IsDir() }
func (i childInfo) Sys() any           { return nil }
