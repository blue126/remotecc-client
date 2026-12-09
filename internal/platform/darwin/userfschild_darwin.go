package darwin

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// UserFSRole is the first argument that makes the remotecc binary the child
// of UserFS. It is an internal role: it is not a command of the CLI.
const UserFSRole = "__userfs"

// The operations of the child, its second argument. The third is the path;
// write and mkdirall take the permission bits in octal as a fourth, rename
// the absolute destination.
const (
	opRead     = "read"
	opWrite    = "write"
	opMkdirAll = "mkdirall"
	opReadDir  = "readdir"
	opRemove   = "remove"
	opLstat    = "lstat"
	opOwner    = "owner"
	opInspect  = "inspect"
	opRename   = "rename"
)

// The exit codes of the child. UserFS maps them back to errors. They stay
// clear of 1 and 2, which the Go runtime uses for a panic and a fatal error.
const (
	exitOK          = 0
	exitUsage       = 64 // the arguments are wrong
	exitRefused     = 65 // the child runs as root
	exitSymlink     = 70 // a component is a symbolic link
	exitNotExist    = 71 // ENOENT
	exitPermission  = 72 // EACCES or EPERM
	exitExist       = 73 // EEXIST
	exitNotDir      = 74 // ENOTDIR
	exitIsDir       = 75 // EISDIR
	exitNotEmpty    = 76 // ENOTEMPTY
	exitInvalid     = 77 // EINVAL, or not a regular file
	exitFailed      = 78 // any other failure
	exitUnsupported = 79 // no child on this operating system
)

// errSymlink is what the child reports for a symbolic link in a path.
var errSymlink = errors.New("symbolic link in path")

// ownerReport is how the child reports the owner of a file for owner.
type ownerReport struct {
	UID uint32 `json:"uid"`
	GID uint32 `json:"gid"`
}

// inspectReport is how the child reports a file for inspect.
type inspectReport struct {
	Mode    uint32 `json:"mode"` // an fs.FileMode
	UID     uint32 `json:"uid"`
	GID     uint32 `json:"gid"`
	Links   uint64 `json:"nlink"`
	Size    int64  `json:"size"`
	ModTime int64  `json:"mtime"` // Unix nanoseconds
}

// childEntry is how the child describes a file on its stdout: one JSON
// object for lstat, an array of them for readdir.
type childEntry struct {
	Name    string `json:"name"`
	Size    int64  `json:"size"`
	Mode    uint32 `json:"mode"`  // an fs.FileMode
	ModTime int64  `json:"mtime"` // Unix nanoseconds
}

// RunUserFSChild is the child of UserFS: it performs one operation, given by
// args (the arguments after UserFSRole), and returns the exit code. It
// refuses to run as root, so that a child whose privileges were not dropped
// does nothing.
//
// Starting at "/", it opens every directory of the path with O_NOFOLLOW, so
// that a symbolic link in any component, the last one included, fails with
// exitSymlink instead of being followed. Paths such as /tmp and /var, which
// are links on macOS, are therefore refused as well.
func RunUserFSChild(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if unix.Geteuid() == 0 || unix.Getegid() == 0 {
		fmt.Fprintln(stderr, "userfs: refusing to run as root")
		return exitRefused
	}
	return userFSChild(args, stdin, stdout, stderr)
}

// userFSChild is RunUserFSChild without the check of the account.
func userFSChild(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) < 2 || !strings.HasPrefix(args[1], "/") {
		fmt.Fprintln(stderr, "userfs: usage: <op> <absolute path> [perm]")
		return exitUsage
	}
	op, p := args[0], path.Clean(args[1])
	var perm uint32
	var to string
	switch op {
	case opRename:
		if len(args) != 3 || !strings.HasPrefix(args[2], "/") {
			fmt.Fprintln(stderr, "userfs: missing absolute destination")
			return exitUsage
		}
		to = path.Clean(args[2])
	case opWrite, opMkdirAll:
		if len(args) != 3 {
			fmt.Fprintln(stderr, "userfs: missing permission")
			return exitUsage
		}
		n, err := strconv.ParseUint(args[2], 8, 32)
		if err != nil || n > 0o777 {
			fmt.Fprintln(stderr, "userfs: invalid permission")
			return exitUsage
		}
		perm = uint32(n)
	case opRead, opReadDir, opRemove, opLstat, opOwner, opInspect:
		if len(args) != 2 {
			fmt.Fprintln(stderr, "userfs: too many arguments")
			return exitUsage
		}
	default:
		fmt.Fprintln(stderr, "userfs: unknown operation")
		return exitUsage
	}
	var err error
	switch op {
	case opRead:
		err = childRead(p, stdout)
	case opWrite:
		err = childWrite(p, perm, stdin)
	case opMkdirAll:
		err = childMkdirAll(p, perm)
	case opReadDir:
		err = childReadDir(p, stdout)
	case opRemove:
		err = childRemove(p)
	case opLstat:
		err = childLstat(p, stdout)
	case opOwner:
		err = childOwner(p, stdout)
	case opInspect:
		err = childInspect(p, stdout)
	case opRename:
		err = childRename(p, to)
	}
	if err != nil {
		fmt.Fprintf(stderr, "userfs: %s: %v\n", op, err)
	}
	return exitCode(err)
}

// exitCode is the exit code for err.
func exitCode(err error) int {
	switch {
	case err == nil:
		return exitOK
	case errors.Is(err, errSymlink):
		return exitSymlink
	case errors.Is(err, unix.ENOENT):
		return exitNotExist
	case errors.Is(err, unix.EACCES), errors.Is(err, unix.EPERM):
		return exitPermission
	case errors.Is(err, unix.EEXIST):
		return exitExist
	case errors.Is(err, unix.ENOTDIR):
		return exitNotDir
	case errors.Is(err, unix.EISDIR):
		return exitIsDir
	case errors.Is(err, unix.ENOTEMPTY):
		return exitNotEmpty
	case errors.Is(err, unix.EINVAL):
		return exitInvalid
	}
	return exitFailed
}

const dirFlags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC

// openRoot opens "/".
func openRoot() (int, error) {
	return unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
}

// openDirAt opens the directory name in dirfd without following a link.
func openDirAt(dirfd int, name string) (int, error) {
	for {
		fd, err := unix.Openat(dirfd, name, dirFlags, 0)
		switch {
		case err == nil:
			return fd, nil
		case errors.Is(err, unix.EINTR):
			continue
		case errors.Is(err, unix.ELOOP):
			return -1, errSymlink
		case errors.Is(err, unix.ENOTDIR):
			// O_DIRECTORY may win over O_NOFOLLOW: tell a link apart.
			var st unix.Stat_t
			if unix.Fstatat(dirfd, name, &st, unix.AT_SYMLINK_NOFOLLOW) == nil && st.Mode&unix.S_IFMT == unix.S_IFLNK {
				return -1, errSymlink
			}
		}
		return -1, err
	}
}

// components returns the names of the clean absolute path p.
func components(p string) []string {
	if p == "/" {
		return nil
	}
	return strings.Split(strings.TrimPrefix(p, "/"), "/")
}

// openParent opens the directory that holds p and returns it with the last
// name of p; for "/" that is "/" itself and ".".
func openParent(p string) (dirfd int, name string, err error) {
	parts := components(p)
	if len(parts) == 0 {
		fd, err := openRoot()
		return fd, ".", err
	}
	fd, err := openRoot()
	if err != nil {
		return -1, "", err
	}
	for _, part := range parts[:len(parts)-1] {
		next, err := openDirAt(fd, part)
		_ = unix.Close(fd)
		if err != nil {
			return -1, "", err
		}
		fd = next
	}
	return fd, parts[len(parts)-1], nil
}

// lstatAt describes name in dirfd; a link is errSymlink.
func lstatAt(dirfd int, name string) (unix.Stat_t, error) {
	var st unix.Stat_t
	if err := unix.Fstatat(dirfd, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return st, err
	}
	if st.Mode&unix.S_IFMT == unix.S_IFLNK {
		return st, errSymlink
	}
	return st, nil
}

func childRead(p string, stdout io.Writer) error {
	dirfd, name, err := openParent(p)
	if err != nil {
		return err
	}
	defer unix.Close(dirfd)
	fd, err := unix.Openat(dirfd, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if errors.Is(err, unix.ELOOP) {
		return errSymlink
	}
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return err
	}
	switch st.Mode & unix.S_IFMT {
	case unix.S_IFREG:
	case unix.S_IFDIR:
		return unix.EISDIR
	default:
		return unix.EINVAL
	}
	_, err = io.Copy(stdout, f)
	return err
}

func childLstat(p string, stdout io.Writer) error {
	dirfd, name, err := openParent(p)
	if err != nil {
		return err
	}
	defer unix.Close(dirfd)
	st, err := lstatAt(dirfd, name)
	if err != nil {
		return err
	}
	return json.NewEncoder(stdout).Encode(entryOf(path.Base(p), &st))
}

func childOwner(p string, stdout io.Writer) error {
	dirfd, name, err := openParent(p)
	if err != nil {
		return err
	}
	defer unix.Close(dirfd)
	st, err := lstatAt(dirfd, name)
	if err != nil {
		return err
	}
	return json.NewEncoder(stdout).Encode(ownerReport{UID: st.Uid, GID: st.Gid})
}

func childInspect(p string, stdout io.Writer) error {
	dirfd, name, err := openParent(p)
	if err != nil {
		return err
	}
	defer unix.Close(dirfd)
	st, err := lstatAt(dirfd, name)
	if err != nil {
		return err
	}
	return json.NewEncoder(stdout).Encode(inspectReport{
		Mode:    uint32(fileMode(uint32(st.Mode))),
		UID:     st.Uid,
		GID:     st.Gid,
		Links:   uint64(st.Nlink),
		Size:    st.Size,
		ModTime: time.Unix(st.Mtim.Unix()).UnixNano(),
	})
}

func childReadDir(p string, stdout io.Writer) error {
	dirfd, name, err := openParent(p)
	if err != nil {
		return err
	}
	fd, err := openDirAt(dirfd, name)
	_ = unix.Close(dirfd)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	names, err := f.Readdirnames(-1)
	if err != nil {
		return err
	}
	sort.Strings(names)
	entries := []childEntry{}
	for _, n := range names {
		var st unix.Stat_t
		if err := unix.Fstatat(fd, n, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			if errors.Is(err, unix.ENOENT) {
				continue // removed meanwhile
			}
			return err
		}
		entries = append(entries, entryOf(n, &st))
	}
	return json.NewEncoder(stdout).Encode(entries)
}

func childRemove(p string) error {
	dirfd, name, err := openParent(p)
	if err != nil {
		return err
	}
	defer unix.Close(dirfd)
	st, err := lstatAt(dirfd, name)
	if err != nil {
		return err
	}
	flags := 0
	if st.Mode&unix.S_IFMT == unix.S_IFDIR {
		flags = unix.AT_REMOVEDIR
	}
	// unlinkat never follows a link, should name have become one.
	return unix.Unlinkat(dirfd, name, flags)
}

// childRename moves the directory p to to, which must not exist.
func childRename(p, to string) error {
	fromfd, from, err := openParent(p)
	if err != nil {
		return err
	}
	defer unix.Close(fromfd)
	if from == "." {
		return unix.EINVAL
	}
	st, err := lstatAt(fromfd, from)
	if err != nil {
		return err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return unix.ENOTDIR
	}
	tofd, name, err := openParent(to)
	if err != nil {
		return err
	}
	defer unix.Close(tofd)
	if name == "." {
		return unix.EEXIST
	}
	// renameatx_np moves the entry from itself, never what a link there
	// points to; RENAME_EXCL refuses any entry at name.
	if err := unix.RenameatxNp(fromfd, from, tofd, name, unix.RENAME_EXCL); err != nil {
		return err
	}
	// Best effort: the directory has moved, so a failed flush must not
	// make the move look failed.
	_, _ = unix.FcntlInt(uintptr(tofd), unix.F_FULLFSYNC, 0)
	return nil
}

func childMkdirAll(p string, perm uint32) error {
	fd, err := openRoot()
	if err != nil {
		return err
	}
	for _, part := range components(p) {
		next, err := openDirAt(fd, part)
		if errors.Is(err, unix.ENOENT) {
			next, err = mkdirAt(fd, part, perm)
		}
		_ = unix.Close(fd)
		if err != nil {
			return err
		}
		fd = next
	}
	return unix.Close(fd)
}

// mkdirAt makes the directory name in dirfd with the mode perm, whatever
// the umask, and opens it. One made by someone else meanwhile is opened
// and keeps its mode.
func mkdirAt(dirfd int, name string, perm uint32) (int, error) {
	if err := unix.Mkdirat(dirfd, name, perm); err != nil {
		if errors.Is(err, unix.EEXIST) {
			return openDirAt(dirfd, name)
		}
		return -1, err
	}
	fd, err := openDirAt(dirfd, name)
	if err != nil {
		return -1, err
	}
	if err := unix.Fchmod(fd, perm); err != nil {
		_ = unix.Close(fd)
		return -1, err
	}
	return fd, nil
}

func childWrite(p string, perm uint32, stdin io.Reader) error {
	data, err := io.ReadAll(stdin)
	if err != nil {
		return err
	}
	dirfd, name, err := openParent(p)
	if err != nil {
		return err
	}
	defer unix.Close(dirfd)
	if name == "." {
		return unix.EISDIR
	}
	switch st, err := lstatAt(dirfd, name); {
	case err == nil && st.Mode&unix.S_IFMT == unix.S_IFDIR:
		return unix.EISDIR
	case err != nil && !errors.Is(err, unix.ENOENT):
		return err
	}
	tmp, fd, err := createTempAt(dirfd, name, perm)
	if err != nil {
		return err
	}
	if err := fillTempFD(fd, data, perm); err != nil {
		return discardAt(err, dirfd, tmp)
	}
	// renameat replaces name itself, never what a link there points to.
	if err := unix.Renameat(dirfd, tmp, dirfd, name); err != nil {
		return discardAt(err, dirfd, tmp)
	}
	_, err = unix.FcntlInt(uintptr(dirfd), unix.F_FULLFSYNC, 0)
	return err
}

// createTempAt makes a new temporary file for name in dirfd.
func createTempAt(dirfd int, name string, perm uint32) (string, int, error) {
	var err error
	for range tmpTries {
		b := make([]byte, tmpRandom)
		_, _ = rand.Read(b) // never fails
		tmp := "." + name + ".tmp-" + hex.EncodeToString(b)
		var fd int
		fd, err = unix.Openat(dirfd, tmp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, perm)
		if err == nil {
			return tmp, fd, nil
		}
		if !errors.Is(err, unix.EEXIST) {
			return "", -1, err
		}
	}
	return "", -1, err
}

// fillTempFD sets the mode of fd, writes data, flushes it with F_FULLFSYNC
// and closes fd.
func fillTempFD(fd int, data []byte, perm uint32) error {
	f := os.NewFile(uintptr(fd), "tmp")
	err := unix.Fchmod(fd, perm)
	if err == nil {
		_, err = f.Write(data)
	}
	if err == nil {
		_, err = unix.FcntlInt(uintptr(fd), unix.F_FULLFSYNC, 0)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// discardAt removes the temporary file tmp in dirfd after err.
func discardAt(err error, dirfd int, tmp string) error {
	if rerr := unix.Unlinkat(dirfd, tmp, 0); rerr != nil {
		return errors.Join(err, rerr)
	}
	return err
}

// entryOf describes the file name of st.
func entryOf(name string, st *unix.Stat_t) childEntry {
	return childEntry{
		Name:    name,
		Size:    st.Size,
		Mode:    uint32(fileMode(uint32(st.Mode))),
		ModTime: time.Unix(st.Mtim.Unix()).UnixNano(),
	}
}

// fileMode converts the st_mode of stat to an fs.FileMode, like package os.
func fileMode(m uint32) fs.FileMode {
	mode := fs.FileMode(m & 0o777)
	switch m & unix.S_IFMT {
	case unix.S_IFBLK:
		mode |= fs.ModeDevice
	case unix.S_IFCHR:
		mode |= fs.ModeDevice | fs.ModeCharDevice
	case unix.S_IFDIR:
		mode |= fs.ModeDir
	case unix.S_IFIFO:
		mode |= fs.ModeNamedPipe
	case unix.S_IFLNK:
		mode |= fs.ModeSymlink
	case unix.S_IFSOCK:
		mode |= fs.ModeSocket
	}
	if m&unix.S_ISGID != 0 {
		mode |= fs.ModeSetgid
	}
	if m&unix.S_ISUID != 0 {
		mode |= fs.ModeSetuid
	}
	if m&unix.S_ISVTX != 0 {
		mode |= fs.ModeSticky
	}
	return mode
}
