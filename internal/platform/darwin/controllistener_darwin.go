package darwin

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/sys/unix"

	"github.com/blue126/remotecc-client/internal/port"
)

// The tools that ControlListener runs, by absolute path.
const (
	lsPath           = "/bin/ls"
	chmodPath        = "/bin/chmod"
	idPath           = "/usr/bin/id"
	dsmemberutilPath = "/usr/bin/dsmemberutil"
)

const (
	// maxSunPath is the longest path that a Unix socket address holds:
	// sun_path has 104 bytes, one of them for the terminating NUL.
	maxSunPath = 103
	// stagingPrefix and stagingRandom make the name of a staging
	// directory: the prefix and that many random bytes in hex.
	stagingPrefix = ".stage-"
	stagingRandom = 8
	// stagingTries is how many names Listen tries for a staging directory.
	stagingTries = 16
)

// UUIDs of the directory service.
const (
	// rootUUID is the UUID of the account root.
	rootUUID = "FFFFEEEE-DDDD-CCCC-BBBB-AAAA00000000"
	// syntheticUUIDPrefix starts the UUIDs that are derived from a uid:
	// the one that the directory service makes up for a uid without an
	// account, and also the UUIDs of root and of some system accounts.
	// Listen refuses an employee whose UUID is one of them on purpose: an
	// employee is a regular account with a UUID of its own, and an ACL
	// entry for a derived UUID could name the wrong account.
	syntheticUUIDPrefix = "FFFFEEEE-DDDD-CCCC-BBBB-AAAA"
)

// Errors of ControlListener. Their texts are fixed; errors.Is matches them,
// and errors.As reaches a syscall.Errno or a context error when the system
// or the deadline was the cause. A tool that exits with a non-zero status,
// or whose output cannot be parsed, gives the error of its step alone,
// without an errno. Nothing of what a tool printed is kept. When undoing a
// failed Listen fails too, the error also matches the ErrLeft errors of
// what may be left.
//
// When ctx ends, the error of Cleanup or Listen matches the context error
// (errors.Is with context.Canceled or context.DeadlineExceeded), whichever
// step error it carries: ErrCancelled between steps, or the error of the
// step that was running, such as ErrLookupName or ErrReadACL during a tool
// run. Callers test for the context error, not for ErrCancelled.
var (
	// ErrEndpoint reports an endpoint that is not an absolute, clean path,
	// or that is too long for a socket address, or whose staging path is.
	ErrEndpoint = errors.New("darwin: invalid control endpoint")
	// ErrEmployee reports an employee that is not a well-formed uid, or
	// that is root.
	ErrEmployee = errors.New("darwin: invalid employee identity")
	// ErrUnsafeDir reports a directory on the way to the endpoint that is
	// not a directory, is a symbolic link, is not owned by root, or that
	// another account can write to by its mode or its ACL.
	ErrUnsafeDir = errors.New("darwin: a directory on the way to the control endpoint is not safe")
	// ErrMissingDir reports that a directory above the parent of the
	// endpoint does not exist.
	ErrMissingDir = errors.New("darwin: a directory above the control endpoint is missing")
	// ErrUnreachable reports a directory on the way to the endpoint that
	// the employee may not be able to enter.
	ErrUnreachable = errors.New("darwin: the employee cannot reach the control endpoint")
	// ErrForeign reports something at the endpoint other than a socket
	// owned by root. Cleanup keeps it.
	ErrForeign = errors.New("darwin: something other than a socket of root is at the control endpoint")
	// ErrStat reports that the metadata of a file could not be read.
	ErrStat = errors.New("darwin: cannot read file metadata")
	// ErrReadACL reports that an access control list could not be read.
	ErrReadACL = errors.New("darwin: cannot read the access control list")
	// ErrMakeDir reports that a directory could not be made.
	ErrMakeDir = errors.New("darwin: cannot make a directory for the control endpoint")
	// ErrStaging reports a staging directory that is not as it was made:
	// owned by root, mode 0700, without ACL entries.
	ErrStaging = errors.New("darwin: the staging directory is not as made")
	// ErrListen reports that the socket could not be made.
	ErrListen = errors.New("darwin: cannot listen on the control socket")
	// ErrSetMode reports that an owner or a mode could not be set.
	ErrSetMode = errors.New("darwin: cannot set the owner or mode")
	// ErrLookupName reports that id did not give the name of the employee,
	// which is what a uid without an account gives.
	ErrLookupName = errors.New("darwin: cannot look up the name of the employee")
	// ErrLookupUUID reports that dsmemberutil did not give a UUID.
	ErrLookupUUID = errors.New("darwin: cannot look up the UUID of the employee")
	// ErrIdentity reports that the uid and the name of the employee lead
	// to different UUIDs, or that the UUID of the uid is one derived from
	// the uid itself (see syntheticUUIDPrefix).
	ErrIdentity = errors.New("darwin: the identity of the employee does not match")
	// ErrSetACL reports that chmod could not set the ACL of the socket.
	ErrSetACL = errors.New("darwin: cannot set the access control list")
	// ErrReadback reports that the socket does not have exactly the owner,
	// group, mode and ACL that Listen set.
	ErrReadback = errors.New("darwin: the control socket does not have the permissions set")
	// ErrEndpointExists reports that something is at the endpoint already.
	// It is left as it is.
	ErrEndpointExists = errors.New("darwin: the control endpoint already exists")
	// ErrMove reports that the socket could not be moved to the endpoint,
	// including when the file system cannot move it exclusively.
	ErrMove = errors.New("darwin: cannot move the socket to the control endpoint")
	// ErrMoved reports that the endpoint is not the socket that was moved
	// there. It is left as it is.
	ErrMoved = errors.New("darwin: the control endpoint is not the socket that was made")
	// ErrRemove reports that a file or directory could not be removed.
	ErrRemove = errors.New("darwin: cannot remove a file of the control endpoint")
	// ErrCancelled reports that ctx ended before the endpoint was ready.
	ErrCancelled = errors.New("darwin: cancelled before the control endpoint was ready")
	// ErrLeftSocket reports that the published socket may be left at the
	// endpoint.
	ErrLeftSocket = errors.New("darwin: the published control socket may be left at the endpoint")
	// ErrLeftStaging reports that the staging directory, maybe with the
	// socket in it, may be left in the parent of the endpoint.
	ErrLeftStaging = errors.New("darwin: the staging directory may be left")
	// ErrLeftDir reports that the parent directory that Listen made may be
	// left.
	ErrLeftDir = errors.New("darwin: the directory made for the control endpoint may be left")
)

// statInfo is what lstat tells about a file.
type statInfo struct {
	mode     uint32 // type and permission bits, as st_mode
	uid, gid uint32
	dev, ino uint64
}

func (s statInfo) typ() uint32  { return s.mode & unix.S_IFMT }
func (s statInfo) perm() uint32 { return s.mode & 0o7777 }

// sameFile reports whether a and b are the same file.
func sameFile(a, b statInfo) bool { return a.dev == b.dev && a.ino == b.ino }

// fsOps are the operations of ControlListener on the file system. sysOps
// does them; tests replace it.
type fsOps interface {
	// lstat does not follow a symbolic link.
	lstat(path string) (statInfo, error)
	// readACL lists the ACL entries of path, not following a link.
	readACL(ctx context.Context, path string) ([]aclEntry, error)
	mkdir(path string, mode uint32) error
	// chmod and chown do not follow a symbolic link.
	chmod(path string, mode uint32) error
	chown(path string, uid, gid int) error
	// listen binds a Unix socket at path and listens on it. The listener
	// does not remove path when it is closed.
	listen(path string) (net.Listener, error)
	// renameExcl moves from to to, and fails when to exists.
	renameExcl(from, to string) error
	unlink(path string) error
	rmdir(path string) error
}

// sysOps does the operations with system calls, and reads ACLs with ls.
type sysOps struct{ run port.ProcRunner }

func (o sysOps) lstat(path string) (statInfo, error) {
	var st unix.Stat_t
	if err := unix.Lstat(path, &st); err != nil {
		return statInfo{}, err
	}
	return statInfo{mode: uint32(st.Mode), uid: st.Uid, gid: st.Gid, dev: uint64(st.Dev), ino: st.Ino}, nil
}

func (o sysOps) readACL(ctx context.Context, path string) ([]aclEntry, error) {
	return readACL(ctx, o.run, path)
}

func (sysOps) mkdir(path string, mode uint32) error { return unix.Mkdir(path, mode) }

func (sysOps) chmod(path string, mode uint32) error {
	return unix.Fchmodat(unix.AT_FDCWD, path, mode, unix.AT_SYMLINK_NOFOLLOW)
}

func (sysOps) chown(path string, uid, gid int) error { return unix.Lchown(path, uid, gid) }

func (sysOps) listen(path string) (net.Listener, error) {
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	// Close would otherwise remove whatever is at the path of the bind,
	// which is not where the socket ends up.
	ln.SetUnlinkOnClose(false)
	return ln, nil
}

func (sysOps) renameExcl(from, to string) error {
	return unix.RenamexNp(from, to, unix.RENAME_EXCL)
}

func (sysOps) unlink(path string) error { return unix.Unlink(path) }
func (sysOps) rmdir(path string) error  { return unix.Rmdir(path) }

// ControlListener opens the control endpoint on macOS: a Unix socket owned
// by root:wheel with mode 0600 and one ACL entry that lets the employee
// write to it, which is what connect needs. It is a port.ControlListener.
//
// Listen makes the socket in a staging directory of mode 0700 that only
// root can enter, sets the owner, mode and ACL there, reads them back, and
// only then moves the socket to the endpoint, without replacing anything:
// no peer can connect before the permissions are in force.
//
// Every directory from / to the parent of the endpoint has to be owned by
// root, and neither its mode nor its ACL may let another account change
// it; Listen also requires each of them to be searchable by others. ACLs
// are read with ls, each call within 5 s.
//
// ctx bounds the tool calls, and no socket is published after it ended.
// The system calls on the file system are synchronous and cannot be
// bounded in time.
type ControlListener struct {
	run port.ProcRunner
	ops fsOps
	// random returns a fresh random part of a staging name.
	random func() string
}

var _ port.ControlListener = (*ControlListener)(nil)

// NewControlListener returns a ControlListener that runs the system tools
// with run.
func NewControlListener(run port.ProcRunner) *ControlListener {
	return &ControlListener{run: run, ops: sysOps{run: run}, random: randomHex}
}

func randomHex() string {
	b := make([]byte, stagingRandom)
	_, _ = rand.Read(b) // never fails
	return hex.EncodeToString(b)
}

// stagingPath returns the path of the staging directory with random part r
// and the path of the socket in it.
func stagingPath(endpoint, r string) (dir, sock string) {
	dir = filepath.Join(filepath.Dir(endpoint), stagingPrefix+r)
	return dir, filepath.Join(dir, filepath.Base(endpoint))
}

// validEndpoint reports whether endpoint is an absolute, clean path other
// than /, and whether it and the path of the socket in a staging directory
// fit in a socket address.
func validEndpoint(endpoint string) bool {
	if !filepath.IsAbs(endpoint) || endpoint != filepath.Clean(endpoint) || endpoint == "/" ||
		strings.IndexByte(endpoint, 0) >= 0 || len(endpoint) > maxSunPath {
		return false
	}
	_, sock := stagingPath(endpoint, strings.Repeat("0", 2*stagingRandom))
	return len(sock) <= maxSunPath
}

// dirChain lists dir and the directories above it, from / down.
func dirChain(dir string) []string {
	var out []string
	for p := dir; ; p = filepath.Dir(p) {
		out = append(out, p)
		if p == "/" {
			break
		}
	}
	slices.Reverse(out)
	return out
}

func isNotExist(err error) bool { return errors.Is(err, unix.ENOENT) }

// checkDirs checks the directories of chain, from the first, and stops at
// the first that does not exist. It returns how many exist, and whether
// all of them can be entered by any account.
func (l *ControlListener) checkDirs(ctx context.Context, chain []string) (n int, reachable bool, err error) {
	reachable = true
	for i, d := range chain {
		if err := ctx.Err(); err != nil {
			return i, false, fail(ErrCancelled, err)
		}
		st, err := l.ops.lstat(d)
		if isNotExist(err) {
			return i, reachable, nil
		}
		if err != nil {
			return i, false, fail(ErrStat, err)
		}
		r, err := l.checkDir(ctx, d, st)
		if err != nil {
			return i, false, err
		}
		reachable = reachable && r
	}
	return len(chain), reachable, nil
}

// checkDir checks the existing directory path, whose metadata is st: it
// must be a directory (not a symbolic link) owned by root, of any group,
// that neither the group nor others can write to, and without an ACL entry
// that lets an account other than root change it. It returns whether any
// account can enter it: when others may search it and no ACL entry denies
// search to anyone.
func (l *ControlListener) checkDir(ctx context.Context, path string, st statInfo) (reachable bool, err error) {
	if st.typ() != unix.S_IFDIR || st.uid != 0 || st.mode&0o022 != 0 {
		return false, ErrUnsafeDir
	}
	acl, err := l.ops.readACL(ctx, path)
	if err != nil {
		return false, err
	}
	reachable = st.mode&unix.S_IXOTH != 0
	for _, e := range acl {
		if e.grantsChange() {
			return false, ErrUnsafeDir
		}
		if e.deniesSearch() {
			reachable = false
		}
	}
	return reachable, nil
}

// Cleanup implements port.ControlListener. It checks the directories from /
// to the parent of endpoint, up to the first that does not exist, and
// removes nothing when one fails the check. It succeeds when nothing is at
// endpoint, and removes a socket owned by root.
func (l *ControlListener) Cleanup(ctx context.Context, endpoint string) error {
	return withContext(ctx, l.cleanup(ctx, endpoint))
}

func (l *ControlListener) cleanup(ctx context.Context, endpoint string) error {
	if !validEndpoint(endpoint) {
		return ErrEndpoint
	}
	if err := ctx.Err(); err != nil {
		return fail(ErrCancelled, err)
	}
	chain := dirChain(filepath.Dir(endpoint))
	n, _, err := l.checkDirs(ctx, chain)
	if err != nil {
		return err
	}
	if n < len(chain) {
		return nil // a directory is missing: so is the endpoint
	}
	st, err := l.ops.lstat(endpoint)
	switch {
	case isNotExist(err):
		return nil
	case err != nil:
		return fail(ErrStat, err)
	case st.typ() != unix.S_IFSOCK || st.uid != 0:
		return ErrForeign
	}
	if err := l.ops.unlink(endpoint); err != nil && !isNotExist(err) {
		return fail(ErrRemove, err)
	}
	return nil
}

// Listen implements port.ControlListener.
//
// Only the parent of endpoint is made when it is missing, with mode 0755
// set explicitly; a directory above it that is missing is an error. The
// socket is made in a new staging directory in the parent, given owner
// root:wheel, mode 0600 and an ACL entry that allows the employee write
// alone, read back, and moved to endpoint with RENAME_EXCL. On failure,
// Listen undoes what it made, last first; when that fails too, the error
// says what may be left.
func (l *ControlListener) Listen(ctx context.Context, endpoint string, employee port.Identity) (net.Listener, error) {
	if !validEndpoint(endpoint) {
		return nil, ErrEndpoint
	}
	if employee.Kind != port.IdentityUID || !employee.WellFormed() || employee.Value == "0" {
		return nil, ErrEmployee
	}
	if err := ctx.Err(); err != nil {
		return nil, fail(ErrCancelled, err)
	}
	p := &publication{l: l, endpoint: endpoint, dir: filepath.Dir(endpoint)}
	if err := p.publish(ctx, employee.Value); err != nil {
		return nil, withContext(ctx, p.undo(err))
	}
	return &unixListener{ln: p.ln, ops: l.ops, endpoint: endpoint, sock: p.sock}, nil
}

// withContext returns err, made to match the context error too when ctx
// has ended and err does not match it yet. The text stays that of err.
func withContext(ctx context.Context, err error) error {
	if err == nil {
		return nil
	}
	if cerr := ctx.Err(); cerr != nil && !errors.Is(err, cerr) {
		return fail(err, cerr)
	}
	return err
}

// publication is one Listen and what it made so far.
type publication struct {
	l        *ControlListener
	endpoint string
	dir      string // the parent of endpoint

	madeDir   bool   // dir was made
	staging   string // the staging directory, once made
	stagedOff bool   // the staging directory was removed
	bindPath  string // the socket in the staging directory
	bound     bool   // a bind at bindPath was tried
	ln        net.Listener
	sock      statInfo // the socket, once made
	moved     bool     // the socket was moved to endpoint
}

func (p *publication) publish(ctx context.Context, uid string) error {
	l, o := p.l, p.l.ops
	chain := dirChain(p.dir)
	n, reachable, err := l.checkDirs(ctx, chain)
	switch {
	case err != nil:
		return err
	case n < len(chain)-1:
		return ErrMissingDir
	case !reachable:
		return ErrUnreachable
	}
	if n == len(chain)-1 {
		if err := o.mkdir(p.dir, 0o755); err != nil {
			return fail(ErrMakeDir, err)
		}
		p.madeDir = true
		// The umask may have taken bits away.
		if err := o.chmod(p.dir, 0o755); err != nil {
			return fail(ErrSetMode, err)
		}
		st, err := o.lstat(p.dir)
		if err != nil {
			return fail(ErrStat, err)
		}
		r, err := l.checkDir(ctx, p.dir, st)
		switch {
		case err != nil:
			return err
		case !r:
			return ErrUnreachable
		}
	}

	if err := p.makeStaging(ctx); err != nil {
		return err
	}

	p.bound = true
	if p.ln, err = o.listen(p.bindPath); err != nil {
		return fail(ErrListen, err)
	}
	st, err := o.lstat(p.bindPath)
	if err != nil {
		return fail(ErrStat, err)
	}
	if st.typ() != unix.S_IFSOCK {
		return ErrReadback
	}
	p.sock = st
	if err := o.chown(p.bindPath, 0, 0); err != nil {
		return fail(ErrSetMode, err)
	}
	if err := o.chmod(p.bindPath, 0o600); err != nil {
		return fail(ErrSetMode, err)
	}

	name, uuid, err := lookupEmployee(ctx, l.run, uid)
	if err != nil {
		return err
	}
	if _, err := runTool(ctx, l.run, ErrSetACL, chmodPath, "+a", "user:"+name+" allow write", p.bindPath); err != nil {
		return err
	}
	if err := p.readback(ctx, uuid); err != nil {
		return err
	}

	if err := ctx.Err(); err != nil {
		return fail(ErrCancelled, err)
	}
	if err := o.renameExcl(p.bindPath, p.endpoint); err != nil {
		if errors.Is(err, unix.EEXIST) {
			return fail(ErrEndpointExists, err)
		}
		return fail(ErrMove, err)
	}
	p.moved = true
	st, err = o.lstat(p.endpoint)
	switch {
	case err != nil:
		return fail(ErrStat, err)
	case !sameFile(st, p.sock):
		return ErrMoved
	}
	if err := o.rmdir(p.staging); err != nil {
		return fail(ErrRemove, err)
	}
	p.stagedOff = true
	return nil
}

// makeStaging makes the staging directory under a fresh name, sets its
// mode to 0700, and checks that it is owned by root, of mode 0700 and
// without ACL entries.
func (p *publication) makeStaging(ctx context.Context) error {
	o := p.l.ops
	for range stagingTries {
		dir, sock := stagingPath(p.endpoint, p.l.random())
		err := o.mkdir(dir, 0o700)
		if errors.Is(err, unix.EEXIST) {
			continue
		}
		if err != nil {
			return fail(ErrMakeDir, err)
		}
		p.staging, p.bindPath = dir, sock
		break
	}
	if p.staging == "" {
		return fail(ErrMakeDir, unix.EEXIST)
	}
	// The umask may have taken bits away.
	if err := o.chmod(p.staging, 0o700); err != nil {
		return fail(ErrSetMode, err)
	}
	st, err := o.lstat(p.staging)
	if err != nil {
		return fail(ErrStat, err)
	}
	if st.typ() != unix.S_IFDIR || st.uid != 0 || st.perm() != 0o700 {
		return ErrStaging
	}
	acl, err := o.readACL(ctx, p.staging)
	if err != nil {
		return err
	}
	if len(acl) != 0 {
		return ErrStaging
	}
	return nil
}

// readback checks that the socket is the one made, owned by root:wheel,
// of mode 0600, with exactly one ACL entry, which allows uuid write alone
// and is neither inherited nor inheritable.
func (p *publication) readback(ctx context.Context, uuid string) error {
	o := p.l.ops
	st, err := o.lstat(p.bindPath)
	if err != nil {
		return fail(ErrStat, err)
	}
	if !sameFile(st, p.sock) || st.typ() != unix.S_IFSOCK || st.uid != 0 || st.gid != 0 || st.perm() != 0o600 {
		return ErrReadback
	}
	acl, err := o.readACL(ctx, p.bindPath)
	if err != nil {
		return err
	}
	if len(acl) != 1 {
		return ErrReadback
	}
	e := acl[0]
	if !e.allow || e.inherited || e.uuid != uuid || !slices.Equal(e.perms, []string{"write"}) {
		return ErrReadback
	}
	return nil
}

// undo removes what p made, last first, and returns cause, joined with the
// ErrLeft errors of what could not be removed.
func (p *publication) undo(cause error) error {
	o := p.l.ops
	var left []error
	// Close first: a peer that connected after the move then gets an
	// error at once, instead of waiting on a socket that is going away.
	if p.ln != nil {
		_ = p.ln.Close()
	}
	if p.moved {
		// Only the socket made here is removed from the endpoint.
		st, err := o.lstat(p.endpoint)
		switch {
		case err == nil && sameFile(st, p.sock):
			if err := o.unlink(p.endpoint); err != nil && !isNotExist(err) {
				left = append(left, fail(ErrLeftSocket, err))
			}
		case err != nil && !isNotExist(err):
			left = append(left, fail(ErrLeftSocket, err))
		}
	}
	if p.bound && !p.moved {
		// A failed listen may still have left the file of the bind.
		if err := o.unlink(p.bindPath); err != nil && !isNotExist(err) {
			left = append(left, fail(ErrLeftStaging, err))
		}
	}
	if p.staging != "" && !p.stagedOff {
		if err := o.rmdir(p.staging); err != nil && !isNotExist(err) {
			left = append(left, fail(ErrLeftStaging, err))
		}
	}
	if p.madeDir {
		if err := o.rmdir(p.dir); err != nil && !isNotExist(err) {
			left = append(left, fail(ErrLeftDir, err))
		}
	}
	if len(left) == 0 {
		return cause
	}
	return errors.Join(append([]error{cause}, left...)...)
}

// unixListener is the listener that Listen returns. Close removes the
// endpoint only while it is still the socket that Listen made.
type unixListener struct {
	ln       net.Listener
	ops      fsOps
	endpoint string
	sock     statInfo
	// mu is held by Close for the check, the removal and the close.
	mu     sync.Mutex
	closed bool
}

// Accept returns the *net.UnixConn of the underlying listener as it is.
func (u *unixListener) Accept() (net.Conn, error) { return u.ln.Accept() }

// Addr returns the endpoint: the socket was bound in the staging
// directory, which is gone.
func (u *unixListener) Addr() net.Addr { return &net.UnixAddr{Name: u.endpoint, Net: "unix"} }

// Close removes the endpoint when it is still the socket that Listen made,
// and closes the listener. Between the check and the removal only root
// could replace the endpoint. The first call returns its own result; every
// later one, also one made while the first runs, waits for it, touches no
// file and returns an error matching net.ErrClosed.
func (u *unixListener) Close() error {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.closed {
		return &net.OpError{Op: "close", Net: "unix", Addr: u.Addr(), Err: net.ErrClosed}
	}
	u.closed = true
	var errs []error
	st, err := u.ops.lstat(u.endpoint)
	switch {
	case err == nil && sameFile(st, u.sock):
		if err := u.ops.unlink(u.endpoint); err != nil && !isNotExist(err) {
			errs = append(errs, fail(ErrRemove, err))
		}
	case err != nil && !isNotExist(err):
		errs = append(errs, fail(ErrStat, err))
	}
	if err := u.ln.Close(); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// lookupEmployee returns the short name and the UUID of the account uid.
// id gives the name; dsmemberutil has to give one and the same UUID for
// the uid and for the name, and not a synthetic one.
func lookupEmployee(ctx context.Context, run port.ProcRunner, uid string) (name, uuid string, err error) {
	out, err := runTool(ctx, run, ErrLookupName, idPath, "-nu", uid)
	if err != nil {
		return "", "", err
	}
	name, ok := oneLine(out)
	if !ok || !validAccountName(name) {
		return "", "", fail(ErrLookupName, nil)
	}
	byUID, err := lookupUUID(ctx, run, "-u", uid)
	if err != nil {
		return "", "", err
	}
	if strings.HasPrefix(byUID, syntheticUUIDPrefix) {
		return "", "", ErrIdentity
	}
	byName, err := lookupUUID(ctx, run, "-U", name)
	if err != nil {
		return "", "", err
	}
	if byName != byUID {
		return "", "", ErrIdentity
	}
	return name, byUID, nil
}

// lookupUUID runs dsmemberutil getuuid with flag and value.
func lookupUUID(ctx context.Context, run port.ProcRunner, flag, value string) (string, error) {
	out, err := runTool(ctx, run, ErrLookupUUID, dsmemberutilPath, "getuuid", flag, value)
	if err != nil {
		return "", err
	}
	uuid, ok := oneLine(out)
	if !ok || !uuidRE.MatchString(uuid) {
		return "", fail(ErrLookupUUID, nil)
	}
	return uuid, nil
}

// oneLine returns the line of out when out is exactly one line that ends
// with a newline.
func oneLine(out []byte) (string, bool) {
	s, ok := strings.CutSuffix(string(out), "\n")
	if !ok || strings.Contains(s, "\n") {
		return "", false
	}
	return s, true
}

// validAccountName reports whether name can stand in an ACL entry for
// chmod: not empty, without blanks, control characters, ':' or ','.
func validAccountName(name string) bool {
	if name == "" {
		return false
	}
	for _, r := range name {
		if r <= ' ' || r == 0x7f || r == ':' || r == ',' {
			return false
		}
	}
	return true
}

// uuidRE matches a UUID in the canonical upper-case form.
var uuidRE = regexp.MustCompile(`^[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}$`)

// aclEntry is one entry of an ACL, as ls -lden prints it.
type aclEntry struct {
	uuid      string
	inherited bool
	allow     bool
	// perms are the permissions and flags in the order printed. Words
	// that ls may print and that are not known here are kept: the policy
	// of the directories ignores them, since none of them is one of the
	// permissions it looks for, and the socket must have write alone.
	perms []string
}

func (e aclEntry) has(names ...string) bool {
	return slices.ContainsFunc(e.perms, func(p string) bool { return slices.Contains(names, p) })
}

// changePerms are the permissions with which an account can change a
// directory or its entries. write and append are the names of the same
// bits as add_file and add_subdirectory for files, which is what they mean
// to children that inherit an entry.
var changePerms = []string{
	"add_file", "add_subdirectory", "delete_child", "delete", "writesecurity", "chown",
	"write", "append",
}

// grantsChange reports whether e allows an account other than root to
// change the directory or what is in it, now or through inheritance.
func (e aclEntry) grantsChange() bool {
	return e.allow && e.uuid != rootUUID && e.has(changePerms...)
}

// deniesSearch reports whether e denies search to someone. execute names
// the same bit for files.
func (e aclEntry) deniesSearch() bool {
	return !e.allow && e.has("search", "execute")
}

// aclLineRE matches an ACL entry of ls -lden.
var aclLineRE = regexp.MustCompile(`^ ([0-9]+): ([0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}) (inherited )?(allow|deny) ([a-z_]+(?:,[a-z_]+)*)$`)

// modeRE matches the start of the line of ls -l for a file.
var modeRE = regexp.MustCompile(`^[-dlspcbw][-r][-w][-xsS][-r][-w][-xsS][-r][-w][-xtT][@+]? `)

// readACL lists the ACL entries of path with ls -lden.
func readACL(ctx context.Context, run port.ProcRunner, path string) ([]aclEntry, error) {
	out, err := runTool(ctx, run, ErrReadACL, lsPath, "-lden", path)
	if err != nil {
		return nil, err
	}
	acl, err := parseACL(out)
	if err != nil {
		return nil, fail(ErrReadACL, nil)
	}
	return acl, nil
}

var errACLFormat = errors.New("unexpected output of ls")

// parseACL reads the output of ls -lden for one file: the line of the file
// and one line for each ACL entry, numbered from 0. A permission word is
// any word of lower-case letters and underscores.
func parseACL(out []byte) ([]aclEntry, error) {
	s, ok := strings.CutSuffix(string(out), "\n")
	if !ok {
		return nil, errACLFormat
	}
	lines := strings.Split(s, "\n")
	if !modeRE.MatchString(lines[0]) {
		return nil, errACLFormat
	}
	acl := []aclEntry{}
	for i, l := range lines[1:] {
		m := aclLineRE.FindStringSubmatch(l)
		if m == nil || m[1] != strconv.Itoa(i) {
			return nil, errACLFormat
		}
		perms := strings.Split(m[5], ",")
		acl = append(acl, aclEntry{uuid: m[2], inherited: m[3] != "", allow: m[4] == "allow", perms: perms})
	}
	return acl, nil
}
