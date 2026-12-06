package darwin

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/blue126/remotecc-client/internal/port"
	"github.com/blue126/remotecc-client/internal/port/fake"
)

// The paths of the simulated tree.
const (
	appSupport = "/Library/Application Support"
	installDir = appSupport + "/remotecc"
	runDir     = installDir + "/run"
	endpointP  = runDir + "/remotecc.sock"
	staging1   = runDir + "/" + stagingPrefix + "0000000000000001"
	staging2   = runDir + "/" + stagingPrefix + "0000000000000002"
	sock1      = staging1 + "/remotecc.sock"
	sock2      = staging2 + "/remotecc.sock"
)

// UUIDs of the simulated accounts.
const (
	aliceUUID    = "CF1C6E75-55BB-4360-A02B-3B3CF898AFF3"
	bobUUID      = "0A1B2C3D-4E5F-4061-8273-94A5B6C7D8E9"
	everyoneUUID = "ABCDEFAB-CDEF-ABCD-EFAB-CDEF0000000C"
)

var employee = port.Identity{Kind: port.IdentityUID, Value: "501"}

// simNode is a file of fsSim.
type simNode struct {
	mode     uint32
	uid, gid uint32
	ino      uint64
	acl      []aclEntry
}

// fsSim is a file system in memory that implements fsOps, and answers the
// tools that ControlListener runs.
type fsSim struct {
	t       *testing.T
	mu      sync.Mutex
	nodes   map[string]*simNode
	nextIno uint64
	umask   uint32
	// log lists the operations and tool runs, in order, as "op path".
	log []string
	// failures: "op path" and the occurrence (from 1) that fails, or 0 for
	// every one.
	failures map[string]failure
	counts   map[string]int
	// hooks run after an operation succeeded.
	hooks map[string]func()
	// noExcl makes renameExcl fail with ENOTSUP.
	noExcl bool
	// listenLeaves makes a failing listen leave the file of the bind.
	listenLeaves bool
	lns          []*fakeLn
	// tools answers tool runs by their command line; the default ones
	// answer otherwise.
	tools   map[string]port.Result
	badEnv  []string
	randoms []string
	nRandom int
	// aclDouble makes chmod +a add the entry twice.
	aclDouble bool
}

type failure struct {
	nth int
	err error
}

func newFSSim(t *testing.T) *fsSim {
	s := &fsSim{
		t: t, nodes: map[string]*simNode{}, nextIno: 100, umask: 0o022,
		failures: map[string]failure{}, counts: map[string]int{}, hooks: map[string]func(){},
		tools: map[string]port.Result{},
	}
	s.add("/", unix.S_IFDIR|0o755, 0, 0)
	s.add("/Library", unix.S_IFDIR|0o755, 0, 0)
	s.add(appSupport, unix.S_IFDIR|0o755, 0, 80)
	s.add(installDir, unix.S_IFDIR|0o755, 0, 0)
	s.add(runDir, unix.S_IFDIR|0o755, 0, 80)
	t.Cleanup(func() {
		if len(s.badEnv) > 0 {
			t.Errorf("tools run without the tool environment: %q", s.badEnv)
		}
	})
	return s
}

func (s *fsSim) add(path string, mode, uid, gid uint32) *simNode {
	s.nextIno++
	n := &simNode{mode: mode, uid: uid, gid: gid, ino: s.nextIno}
	s.nodes[path] = n
	return n
}

func (s *fsSim) node(path string) *simNode {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.nodes[path]
}

func (s *fsSim) failAt(op, path string, nth int, err error) {
	s.failures[op+" "+path] = failure{nth: nth, err: err}
}

func (s *fsSim) hook(op, path string, f func()) { s.hooks[op+" "+path] = f }

// begin logs an operation and returns the error injected for it.
func (s *fsSim) begin(op, path string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := op + " " + path
	s.log = append(s.log, key)
	s.counts[key]++
	if f, ok := s.failures[key]; ok && (f.nth == 0 || f.nth == s.counts[key]) {
		return f.err
	}
	return nil
}

func (s *fsSim) done(op, path string) {
	if h := s.hooks[op+" "+path]; h != nil {
		h()
	}
}

func (s *fsSim) parentDir(path string) *simNode {
	p := s.nodes[filepath.Dir(path)]
	if p == nil || p.mode&unix.S_IFMT != unix.S_IFDIR {
		return nil
	}
	return p
}

// inherit returns the entries of parent that a new child inherits.
func inherit(parent *simNode, flag string) []aclEntry {
	var out []aclEntry
	for _, e := range parent.acl {
		if e.has(flag) {
			e.inherited = true
			out = append(out, e)
		}
	}
	return out
}

func (s *fsSim) lstat(path string) (statInfo, error) {
	if err := s.begin("lstat", path); err != nil {
		return statInfo{}, err
	}
	s.mu.Lock()
	n := s.nodes[path]
	s.mu.Unlock()
	if n == nil {
		return statInfo{}, unix.ENOENT
	}
	defer s.done("lstat", path)
	return statInfo{mode: n.mode, uid: n.uid, gid: n.gid, dev: 1, ino: n.ino}, nil
}

func (s *fsSim) readACL(ctx context.Context, path string) ([]aclEntry, error) {
	if err := s.begin("acl", path); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, fail(ErrReadACL, err)
	}
	s.mu.Lock()
	n := s.nodes[path]
	var acl []aclEntry
	if n != nil {
		acl = slices.Clone(n.acl)
	}
	s.mu.Unlock()
	if n == nil {
		return nil, fail(ErrReadACL, nil)
	}
	defer s.done("acl", path)
	return acl, nil
}

func (s *fsSim) mkdir(path string, mode uint32) error {
	if err := s.begin("mkdir", path); err != nil {
		return err
	}
	s.mu.Lock()
	p := s.parentDir(path)
	switch {
	case s.nodes[path] != nil:
		s.mu.Unlock()
		return unix.EEXIST
	case p == nil:
		s.mu.Unlock()
		return unix.ENOENT
	}
	n := s.add(path, unix.S_IFDIR|mode&^s.umask, 0, p.gid)
	n.acl = inherit(p, "directory_inherit")
	s.mu.Unlock()
	s.done("mkdir", path)
	return nil
}

func (s *fsSim) chmod(path string, mode uint32) error {
	if err := s.begin("chmod", path); err != nil {
		return err
	}
	s.mu.Lock()
	n := s.nodes[path]
	if n == nil {
		s.mu.Unlock()
		return unix.ENOENT
	}
	n.mode = n.mode&unix.S_IFMT | mode
	s.mu.Unlock()
	s.done("chmod", path)
	return nil
}

func (s *fsSim) chown(path string, uid, gid int) error {
	if err := s.begin("chown", path); err != nil {
		return err
	}
	s.mu.Lock()
	n := s.nodes[path]
	if n == nil {
		s.mu.Unlock()
		return unix.ENOENT
	}
	n.uid, n.gid = uint32(uid), uint32(gid)
	s.mu.Unlock()
	s.done("chown", path)
	return nil
}

func (s *fsSim) listen(path string) (net.Listener, error) {
	if err := s.begin("listen", path); err != nil {
		if s.listenLeaves {
			s.mu.Lock()
			s.add(path, unix.S_IFSOCK|0o755, 0, 0)
			s.mu.Unlock()
		}
		return nil, err
	}
	s.mu.Lock()
	p := s.parentDir(path)
	switch {
	case s.nodes[path] != nil:
		s.mu.Unlock()
		return nil, unix.EADDRINUSE
	case p == nil:
		s.mu.Unlock()
		return nil, unix.ENOENT
	}
	n := s.add(path, unix.S_IFSOCK|0o777&^s.umask, 0, p.gid)
	n.acl = inherit(p, "file_inherit")
	ln := &fakeLn{conns: make(chan net.Conn, 1)}
	s.lns = append(s.lns, ln)
	s.mu.Unlock()
	s.done("listen", path)
	return ln, nil
}

func (s *fsSim) renameExcl(from, to string) error {
	if err := s.begin("rename", from); err != nil {
		return err
	}
	s.mu.Lock()
	n := s.nodes[from]
	switch {
	case s.noExcl:
		s.mu.Unlock()
		return unix.ENOTSUP
	case n == nil:
		s.mu.Unlock()
		return unix.ENOENT
	case s.nodes[to] != nil:
		s.mu.Unlock()
		return unix.EEXIST
	case s.parentDir(to) == nil:
		s.mu.Unlock()
		return unix.ENOENT
	}
	delete(s.nodes, from)
	s.nodes[to] = n
	s.mu.Unlock()
	s.done("rename", from)
	return nil
}

func (s *fsSim) unlink(path string) error {
	if err := s.begin("unlink", path); err != nil {
		return err
	}
	s.mu.Lock()
	n := s.nodes[path]
	switch {
	case n == nil:
		s.mu.Unlock()
		return unix.ENOENT
	case n.mode&unix.S_IFMT == unix.S_IFDIR:
		s.mu.Unlock()
		return unix.EPERM
	}
	delete(s.nodes, path)
	s.mu.Unlock()
	s.done("unlink", path)
	return nil
}

func (s *fsSim) rmdir(path string) error {
	if err := s.begin("rmdir", path); err != nil {
		return err
	}
	s.mu.Lock()
	n := s.nodes[path]
	switch {
	case n == nil:
		s.mu.Unlock()
		return unix.ENOENT
	case n.mode&unix.S_IFMT != unix.S_IFDIR:
		s.mu.Unlock()
		return unix.ENOTDIR
	}
	for p := range s.nodes {
		if strings.HasPrefix(p, path+"/") {
			s.mu.Unlock()
			return unix.ENOTEMPTY
		}
	}
	delete(s.nodes, path)
	s.mu.Unlock()
	s.done("rmdir", path)
	return nil
}

// accounts are the simulated accounts: uid, name, UUID.
var accounts = []struct{ uid, name, uuid string }{
	{"501", "alice", aliceUUID},
	{"502", "bob", bobUUID},
}

func stdout(out string) port.Result { return port.Result{Stdout: []byte(out)} }

// tool answers a tool run.
func (s *fsSim) tool(ctx context.Context, c port.Cmd) (port.Result, error) {
	if !slices.Equal(c.Env, toolEnv) {
		s.badEnv = append(s.badEnv, c.Path)
	}
	if d, ok := ctx.Deadline(); !ok || time.Until(d) > callTimeout {
		s.t.Errorf("%s runs without a deadline of at most %v", c.Path, callTimeout)
	}
	line := strings.Join(append([]string{filepath.Base(c.Path)}, c.Args...), " ")
	if err := s.begin("run", line); err != nil {
		return port.Result{}, err
	}
	if r, found := s.tools[line]; found {
		return r, nil
	}
	a := c.Args
	switch {
	case c.Path == idPath && len(a) == 2 && a[0] == "-nu":
		for _, acc := range accounts {
			if acc.uid == a[1] {
				return stdout(acc.name + "\n"), nil
			}
		}
		return port.Result{ExitCode: 1}, nil
	case c.Path == dsmemberutilPath && len(a) == 3 && a[0] == "getuuid" && a[1] == "-u":
		for _, acc := range accounts {
			if acc.uid == a[2] {
				return stdout(acc.uuid + "\n"), nil
			}
		}
		return stdout(syntheticUUIDPrefix + "0001869F\n"), nil
	case c.Path == dsmemberutilPath && len(a) == 3 && a[0] == "getuuid" && a[1] == "-U":
		for _, acc := range accounts {
			if acc.name == a[2] {
				return stdout(acc.uuid + "\n"), nil
			}
		}
		return port.Result{ExitCode: 5}, nil
	case c.Path == chmodPath && len(a) == 3 && a[0] == "+a":
		f := strings.Fields(a[1])
		if len(f) != 3 || f[1] != "allow" {
			return port.Result{ExitCode: 1}, nil
		}
		name, _ := strings.CutPrefix(f[0], "user:")
		for _, acc := range accounts {
			if acc.name != name {
				continue
			}
			s.mu.Lock()
			defer s.mu.Unlock()
			n := s.nodes[a[2]]
			if n == nil {
				return port.Result{ExitCode: 1}, nil
			}
			e := aclEntry{uuid: acc.uuid, allow: true, perms: strings.Split(f[2], ",")}
			n.acl = append(n.acl, e)
			if s.aclDouble {
				n.acl = append(n.acl, e)
			}
			return port.Result{}, nil
		}
		return port.Result{ExitCode: 1}, nil
	}
	s.t.Errorf("unexpected tool run %q", line)
	return port.Result{ExitCode: 1}, nil
}

func (s *fsSim) random() string {
	s.nRandom++
	if s.nRandom <= len(s.randoms) {
		return s.randoms[s.nRandom-1]
	}
	return fmt.Sprintf("%016x", s.nRandom)
}

// tree lists the files as "path mode uid:gid ino acl".
func (s *fsSim) tree() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for p, n := range s.nodes {
		out = append(out, fmt.Sprintf("%s %o %d:%d %d %v", p, n.mode, n.uid, n.gid, n.ino, n.acl))
	}
	slices.Sort(out)
	return out
}

// steps lists the logged operations other than lstat.
func (s *fsSim) steps() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for _, l := range s.log {
		if !strings.HasPrefix(l, "lstat ") {
			out = append(out, l)
		}
	}
	return out
}

func (s *fsSim) cl() *ControlListener {
	return &ControlListener{run: &fake.ProcRunner{Handler: s.tool}, ops: s, random: s.random}
}

// wantClosed checks that every listener made was closed.
func (s *fsSim) wantClosed() {
	s.t.Helper()
	for i, ln := range s.lns {
		if ln.closes() == 0 {
			s.t.Errorf("listener %d was not closed", i)
		}
	}
}

// fakeLn is a listener of fsSim.
type fakeLn struct {
	conns chan net.Conn
	mu    sync.Mutex
	n     int
}

func (l *fakeLn) Accept() (net.Conn, error) {
	c, ok := <-l.conns
	if !ok {
		return nil, net.ErrClosed
	}
	return c, nil
}

func (l *fakeLn) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.n++
	if l.n > 1 {
		return net.ErrClosed
	}
	close(l.conns)
	return nil
}

func (l *fakeLn) closes() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.n
}

func (l *fakeLn) Addr() net.Addr { return &net.UnixAddr{Name: "fake", Net: "unix"} }

func wantErrno(t *testing.T, err error, want syscall.Errno) {
	t.Helper()
	var errno syscall.Errno
	if !errors.As(err, &errno) || errno != want {
		t.Errorf("errno of %v = %v, want %v", err, errno, want)
	}
}

func wantNoErrno(t *testing.T, err error) {
	t.Helper()
	var errno syscall.Errno
	if errors.As(err, &errno) {
		t.Errorf("%v carries errno %v", err, errno)
	}
}

// listenOK runs Listen and checks the published socket.
func listenOK(t *testing.T, s *fsSim) net.Listener {
	t.Helper()
	existed := map[string]bool{}
	for p := range s.nodes {
		existed[p] = true
	}
	ln, err := s.cl().Listen(context.Background(), endpointP, employee)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	n := s.node(endpointP)
	if n == nil {
		t.Fatal("no socket at the endpoint")
	}
	want := []aclEntry{{uuid: aliceUUID, allow: true, perms: []string{"write"}}}
	if n.mode != unix.S_IFSOCK|0o600 || n.uid != 0 || n.gid != 0 || fmt.Sprint(n.acl) != fmt.Sprint(want) {
		t.Errorf("socket: mode %o, %d:%d, acl %v", n.mode, n.uid, n.gid, n.acl)
	}
	for p := range s.nodes {
		if strings.Contains(p, stagingPrefix) && !existed[p] {
			t.Errorf("staging left: %s", p)
		}
	}
	return ln
}

func TestControlListenerRejectsEndpoint(t *testing.T) {
	long := "/" + strings.Repeat("a", maxSunPath)    // 104 bytes
	tight := "/" + strings.Repeat("a", 80) + "/s.sk" // fits, but its staging path does not
	for _, ep := range []string{
		"", "run/remotecc.sock", "/a/../remotecc.sock", "/a/./b", "/a//b", "/a/b/", "/",
		long, tight, "/a\x00b",
	} {
		s := newFSSim(t)
		cl := s.cl()
		if err := cl.Cleanup(context.Background(), ep); !errors.Is(err, ErrEndpoint) {
			t.Errorf("Cleanup(%q) = %v", ep, err)
		}
		if _, err := cl.Listen(context.Background(), ep, employee); !errors.Is(err, ErrEndpoint) {
			t.Errorf("Listen(%q) = %v", ep, err)
		}
		if len(s.log) > 0 {
			t.Errorf("%q: operations %q", ep, s.log)
		}
	}
	// The longest endpoint whose staging path still fits.
	ep := "/" + strings.Repeat("a", maxSunPath-1-len(stagingPrefix)-2*stagingRandom-1-2) + "/s"
	if _, sock := stagingPath(ep, strings.Repeat("0", 2*stagingRandom)); len(sock) != maxSunPath || !validEndpoint(ep) {
		t.Errorf("staging path of %d bytes rejected", len(sock))
	}
	if !validEndpoint(endpointP) {
		t.Error("the darwin endpoint is rejected")
	}
}

func TestControlListenerRejectsEmployee(t *testing.T) {
	for _, id := range []port.Identity{
		{Kind: port.IdentitySID, Value: "S-1-5-21-1-2-3-1001"},
		{Kind: port.IdentityUID, Value: "alice"},
		{Kind: port.IdentityUID, Value: "0501"},
		{Kind: port.IdentityUID, Value: ""},
		{Kind: port.IdentityUID, Value: "-1"},
		{Kind: port.IdentityUID, Value: "0"},
	} {
		s := newFSSim(t)
		if _, err := s.cl().Listen(context.Background(), endpointP, id); !errors.Is(err, ErrEmployee) {
			t.Errorf("Listen(%+v) = %v", id, err)
		}
		if len(s.log) > 0 {
			t.Errorf("%+v: operations %q", id, s.log)
		}
	}
}

func TestControlCleanup(t *testing.T) {
	t.Run("run missing", func(t *testing.T) {
		s := newFSSim(t)
		delete(s.nodes, runDir)
		if err := s.cl().Cleanup(context.Background(), endpointP); err != nil {
			t.Fatal(err)
		}
		if slices.ContainsFunc(s.log, func(l string) bool { return strings.HasPrefix(l, "unlink") }) {
			t.Errorf("operations %q", s.log)
		}
	})
	t.Run("endpoint missing", func(t *testing.T) {
		s := newFSSim(t)
		before := s.tree()
		if err := s.cl().Cleanup(context.Background(), endpointP); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(before, s.tree()) {
			t.Error("the tree changed")
		}
		want := []string{"acl /", "acl /Library", "acl " + appSupport, "acl " + installDir, "acl " + runDir}
		if got := s.steps(); !slices.Equal(got, want) {
			t.Errorf("steps %q, want %q", got, want)
		}
	})
	t.Run("socket of root", func(t *testing.T) {
		s := newFSSim(t)
		s.add(endpointP, unix.S_IFSOCK|0o600, 0, 0)
		if err := s.cl().Cleanup(context.Background(), endpointP); err != nil {
			t.Fatal(err)
		}
		if s.node(endpointP) != nil {
			t.Error("the socket is still there")
		}
	})
	for name, n := range map[string]simNode{
		"regular file":         {mode: unix.S_IFREG | 0o600},
		"socket of employee":   {mode: unix.S_IFSOCK | 0o600, uid: 501},
		"directory":            {mode: unix.S_IFDIR | 0o755},
		"symlink":              {mode: unix.S_IFLNK | 0o755},
		"socket of root group": {mode: unix.S_IFSOCK | 0o600, uid: 501, gid: 0},
	} {
		t.Run(name, func(t *testing.T) {
			s := newFSSim(t)
			s.add(endpointP, n.mode, n.uid, n.gid)
			before := s.tree()
			if err := s.cl().Cleanup(context.Background(), endpointP); !errors.Is(err, ErrForeign) {
				t.Fatalf("Cleanup = %v", err)
			}
			if !slices.Equal(before, s.tree()) {
				t.Error("the tree changed")
			}
		})
	}
	t.Run("ls output cannot be parsed", func(t *testing.T) {
		s := newFSSim(t)
		s.add(endpointP, unix.S_IFSOCK|0o600, 0, 0)
		s.failAt("acl", appSupport, 0, fail(ErrReadACL, nil))
		if err := s.cl().Cleanup(context.Background(), endpointP); !errors.Is(err, ErrReadACL) {
			t.Fatalf("Cleanup = %v", err)
		}
		if s.node(endpointP) == nil {
			t.Error("the socket was removed")
		}
	})
	t.Run("lstat fails", func(t *testing.T) {
		s := newFSSim(t)
		s.failAt("lstat", endpointP, 0, unix.EIO)
		err := s.cl().Cleanup(context.Background(), endpointP)
		if !errors.Is(err, ErrStat) {
			t.Fatalf("Cleanup = %v", err)
		}
		wantErrno(t, err, unix.EIO)
	})
	t.Run("unlink fails", func(t *testing.T) {
		s := newFSSim(t)
		s.add(endpointP, unix.S_IFSOCK|0o600, 0, 0)
		s.failAt("unlink", endpointP, 0, unix.EBUSY)
		err := s.cl().Cleanup(context.Background(), endpointP)
		if !errors.Is(err, ErrRemove) {
			t.Fatalf("Cleanup = %v", err)
		}
		wantErrno(t, err, unix.EBUSY)
	})
	t.Run("cancelled", func(t *testing.T) {
		s := newFSSim(t)
		s.add(endpointP, unix.S_IFSOCK|0o600, 0, 0)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		err := s.cl().Cleanup(ctx, endpointP)
		if !errors.Is(err, ErrCancelled) || !errors.Is(err, context.Canceled) {
			t.Fatalf("Cleanup = %v", err)
		}
		if len(s.log) > 0 {
			t.Errorf("operations %q", s.log)
		}
	})
}

// unsafeDirs are changes that make a directory fail the check.
var unsafeDirs = map[string]struct {
	path string
	set  func(n *simNode)
}{
	"symlink":         {installDir, func(n *simNode) { n.mode = unix.S_IFLNK | 0o755 }},
	"not a directory": {installDir, func(n *simNode) { n.mode = unix.S_IFREG | 0o755 }},
	"group writable":  {appSupport, func(n *simNode) { n.mode = unix.S_IFDIR | 0o775 }},
	"other writable":  {"/Library", func(n *simNode) { n.mode = unix.S_IFDIR | 0o757 }},
	"sticky world":    {installDir, func(n *simNode) { n.mode = unix.S_IFDIR | 0o1777 }},
	"not root's":      {installDir, func(n *simNode) { n.uid = 501 }},
	"run not root's":  {runDir, func(n *simNode) { n.uid = 501 }},
	"root dir":        {"/", func(n *simNode) { n.mode = unix.S_IFDIR | 0o775 }},
	"acl add_file": {installDir, func(n *simNode) {
		n.acl = []aclEntry{{uuid: everyoneUUID, allow: true, perms: []string{"add_file"}}}
	}},
	"acl delete": {runDir, func(n *simNode) {
		n.acl = []aclEntry{{uuid: aliceUUID, allow: true, perms: []string{"list", "delete"}}}
	}},
	"acl inherited chown": {appSupport, func(n *simNode) {
		n.acl = []aclEntry{{uuid: bobUUID, inherited: true, allow: true, perms: []string{"chown"}}}
	}},
	"acl inheritable write": {appSupport, func(n *simNode) {
		n.acl = []aclEntry{{uuid: bobUUID, allow: true, perms: []string{"write", "file_inherit"}}}
	}},
}

func TestControlCleanupUnsafeDirs(t *testing.T) {
	for name, c := range unsafeDirs {
		t.Run(name, func(t *testing.T) {
			s := newFSSim(t)
			s.add(endpointP, unix.S_IFSOCK|0o600, 0, 0)
			c.set(s.nodes[c.path])
			before := s.tree()
			if err := s.cl().Cleanup(context.Background(), endpointP); !errors.Is(err, ErrUnsafeDir) {
				t.Fatalf("Cleanup = %v", err)
			}
			if !slices.Equal(before, s.tree()) {
				t.Error("the tree changed")
			}
		})
	}
}

func TestControlCleanupAcceptsHarmlessACL(t *testing.T) {
	s := newFSSim(t)
	s.add(endpointP, unix.S_IFSOCK|0o600, 0, 0)
	s.nodes[appSupport].acl = []aclEntry{
		{uuid: everyoneUUID, allow: false, perms: []string{"delete"}},
		{uuid: rootUUID, allow: true, perms: []string{"add_file", "delete_child", "file_inherit"}},
		{uuid: aliceUUID, allow: true, perms: []string{"list", "search", "readattr", "readsecurity"}},
	}
	s.nodes[installDir].gid = 20 // any group
	if err := s.cl().Cleanup(context.Background(), endpointP); err != nil {
		t.Fatal(err)
	}
	if s.node(endpointP) != nil {
		t.Error("the socket is still there")
	}
}

func TestControlListenOrder(t *testing.T) {
	s := newFSSim(t)
	ln := listenOK(t, s)
	defer ln.Close()
	want := []string{
		"acl /", "acl /Library", "acl " + appSupport, "acl " + installDir, "acl " + runDir,
		"mkdir " + staging1, "chmod " + staging1, "acl " + staging1,
		"listen " + sock1, "chown " + sock1, "chmod " + sock1,
		"run id -nu 501", "run dsmemberutil getuuid -u 501", "run dsmemberutil getuuid -U alice",
		"run chmod +a user:alice allow write " + sock1,
		"acl " + sock1,
		"rename " + sock1,
		"rmdir " + staging1,
	}
	if got := s.steps(); !slices.Equal(got, want) {
		t.Errorf("steps\n  %s\nwant\n  %s", strings.Join(got, "\n  "), strings.Join(want, "\n  "))
	}
}

func TestControlListenMakesRun(t *testing.T) {
	s := newFSSim(t)
	delete(s.nodes, runDir)
	s.umask = 0o077
	ln := listenOK(t, s)
	defer ln.Close()
	n := s.node(runDir)
	if n == nil || n.mode != unix.S_IFDIR|0o755 || n.uid != 0 {
		t.Fatalf("run: %+v", n)
	}
	steps := s.steps()
	i := slices.Index(steps, "mkdir "+runDir)
	if i < 0 || i+2 >= len(steps) || steps[i+1] != "chmod "+runDir || steps[i+2] != "acl "+runDir {
		t.Errorf("steps %q", steps)
	}
}

func TestControlListenDirs(t *testing.T) {
	t.Run("install dir missing", func(t *testing.T) {
		s := newFSSim(t)
		delete(s.nodes, runDir)
		delete(s.nodes, installDir)
		before := s.tree()
		if _, err := s.cl().Listen(context.Background(), endpointP, employee); !errors.Is(err, ErrMissingDir) {
			t.Fatalf("Listen = %v", err)
		}
		if !slices.Equal(before, s.tree()) {
			t.Error("the tree changed")
		}
	})
	for name, set := range map[string]func(s *fsSim){
		"run 0700":           func(s *fsSim) { s.nodes[runDir].mode = unix.S_IFDIR | 0o700 },
		"run 0754":           func(s *fsSim) { s.nodes[runDir].mode = unix.S_IFDIR | 0o754 },
		"ancestor 0750":      func(s *fsSim) { s.nodes[appSupport].mode = unix.S_IFDIR | 0o750 },
		"run deny search":    func(s *fsSim) { s.nodes[runDir].acl = []aclEntry{{uuid: aliceUUID, perms: []string{"search"}}} },
		"ancestor deny exec": func(s *fsSim) { s.nodes["/Library"].acl = []aclEntry{{uuid: bobUUID, perms: []string{"execute"}}} },
	} {
		t.Run(name, func(t *testing.T) {
			s := newFSSim(t)
			set(s)
			before := s.tree()
			if _, err := s.cl().Listen(context.Background(), endpointP, employee); !errors.Is(err, ErrUnreachable) {
				t.Fatalf("Listen = %v", err)
			}
			if !slices.Equal(before, s.tree()) {
				t.Error("the tree changed")
			}
		})
	}
	t.Run("new run inherits deny search", func(t *testing.T) {
		s := newFSSim(t)
		delete(s.nodes, runDir)
		s.hook("mkdir", runDir, func() {
			s.nodes[runDir].acl = []aclEntry{{uuid: bobUUID, inherited: true, perms: []string{"search"}}}
		})
		before := s.tree()
		if _, err := s.cl().Listen(context.Background(), endpointP, employee); !errors.Is(err, ErrUnreachable) {
			t.Fatalf("Listen = %v", err)
		}
		if !slices.Equal(before, s.tree()) {
			t.Error("the tree changed")
		}
	})
	for name, c := range unsafeDirs {
		t.Run("unsafe "+name, func(t *testing.T) {
			s := newFSSim(t)
			c.set(s.nodes[c.path])
			before := s.tree()
			_, err := s.cl().Listen(context.Background(), endpointP, employee)
			if !errors.Is(err, ErrUnsafeDir) {
				t.Fatalf("Listen = %v", err)
			}
			if !slices.Equal(before, s.tree()) {
				t.Error("the tree changed")
			}
		})
	}
}

func TestControlListenStagingRetry(t *testing.T) {
	s := newFSSim(t)
	other := s.add(staging1, unix.S_IFDIR|0o700, 0, 0)
	ln := listenOK(t, s)
	defer ln.Close()
	if s.node(staging1) != other {
		t.Error("the existing staging name was touched")
	}
	steps := s.steps()
	if !slices.Contains(steps, "mkdir "+staging2) || !slices.Contains(steps, "rmdir "+staging2) {
		t.Errorf("steps %q", steps)
	}
	if slices.Contains(steps, "rmdir "+staging1) {
		t.Errorf("removed the existing directory: %q", steps)
	}
}

func TestControlListenStagingExhausted(t *testing.T) {
	s := newFSSim(t)
	s.add(staging1, unix.S_IFDIR|0o700, 0, 0)
	s.randoms = slices.Repeat([]string{"0000000000000001"}, stagingTries+1)
	before := s.tree()
	_, err := s.cl().Listen(context.Background(), endpointP, employee)
	if !errors.Is(err, ErrMakeDir) {
		t.Fatalf("Listen = %v", err)
	}
	wantErrno(t, err, unix.EEXIST)
	if !slices.Equal(before, s.tree()) {
		t.Error("the tree changed")
	}
	if s.nRandom != stagingTries {
		t.Errorf("%d names tried", s.nRandom)
	}
}

// listenFails runs Listen, expects an error matching want, and checks that
// nothing is published, nothing is left and every listener is closed.
func listenFails(t *testing.T, s *fsSim, ctx context.Context, want ...error) error {
	t.Helper()
	before := s.tree()
	ln, err := s.cl().Listen(ctx, endpointP, employee)
	if ln != nil {
		t.Fatalf("Listen returned a listener and %v", err)
	}
	for _, w := range want {
		if !errors.Is(err, w) {
			t.Errorf("Listen = %v, want %v", err, w)
		}
	}
	if got := s.tree(); !slices.Equal(before, got) {
		t.Errorf("tree\n  %s\nwas\n  %s", strings.Join(got, "\n  "), strings.Join(before, "\n  "))
	}
	s.wantClosed()
	return err
}

// wantNothingLeft checks that err does not report anything left.
func wantNothingLeft(t *testing.T, err error) {
	t.Helper()
	for _, l := range []error{ErrLeftSocket, ErrLeftStaging, ErrLeftDir} {
		if errors.Is(err, l) {
			t.Errorf("undo left something: %v", err)
		}
	}
}

func TestControlListenStepFailures(t *testing.T) {
	type step struct {
		op, path string
		nth      int
		errno    syscall.Errno
		want     error
	}
	for _, c := range []step{
		{"mkdir", runDir, 1, unix.EACCES, ErrMakeDir},
		{"chmod", runDir, 1, unix.EPERM, ErrSetMode},
		{"lstat", runDir, 2, unix.EIO, ErrStat},
		{"mkdir", staging1, 1, unix.ENOSPC, ErrMakeDir},
		{"chmod", staging1, 1, unix.EPERM, ErrSetMode},
		{"lstat", staging1, 1, unix.EIO, ErrStat},
		{"listen", sock1, 1, unix.EPERM, ErrListen},
		{"lstat", sock1, 1, unix.EIO, ErrStat},
		{"chown", sock1, 1, unix.EPERM, ErrSetMode},
		{"chmod", sock1, 1, unix.EPERM, ErrSetMode},
		{"lstat", sock1, 2, unix.EIO, ErrStat},
		{"rename", sock1, 1, unix.EXDEV, ErrMove},
		{"lstat", endpointP, 1, unix.EIO, ErrStat},
		{"rmdir", staging1, 1, unix.EBUSY, ErrRemove},
	} {
		t.Run(fmt.Sprintf("%s %s %d", c.op, filepath.Base(c.path), c.nth), func(t *testing.T) {
			s := newFSSim(t)
			delete(s.nodes, runDir)
			s.failAt(c.op, c.path, c.nth, c.errno)
			err := listenFails(t, s, context.Background(), c.want)
			wantErrno(t, err, c.errno)
			wantNothingLeft(t, err)
		})
	}
}

func TestControlListenListenLeavesFile(t *testing.T) {
	s := newFSSim(t)
	s.listenLeaves = true
	s.failAt("listen", sock1, 1, unix.EINVAL)
	listenFails(t, s, context.Background(), ErrListen)
}

func TestControlListenACLFailures(t *testing.T) {
	t.Run("staging", func(t *testing.T) {
		s := newFSSim(t)
		s.failAt("acl", staging1, 1, fail(ErrReadACL, nil))
		listenFails(t, s, context.Background(), ErrReadACL)
	})
	t.Run("readback", func(t *testing.T) {
		s := newFSSim(t)
		s.failAt("acl", sock1, 1, fail(ErrReadACL, nil))
		listenFails(t, s, context.Background(), ErrReadACL)
	})
}

func TestControlListenStagingNotAsMade(t *testing.T) {
	t.Run("inherited entry", func(t *testing.T) {
		s := newFSSim(t)
		s.nodes[runDir].acl = []aclEntry{{uuid: bobUUID, allow: true, perms: []string{"list", "directory_inherit"}}}
		listenFails(t, s, context.Background(), ErrStaging)
	})
	t.Run("mode", func(t *testing.T) {
		s := newFSSim(t)
		s.hook("chmod", staging1, func() { s.nodes[staging1].mode = unix.S_IFDIR | 0o750 })
		listenFails(t, s, context.Background(), ErrStaging)
	})
	t.Run("owner", func(t *testing.T) {
		s := newFSSim(t)
		s.hook("mkdir", staging1, func() { s.nodes[staging1].uid = 501 })
		listenFails(t, s, context.Background(), ErrStaging)
	})
}

func TestControlListenIdentity(t *testing.T) {
	const marker = "SECRET-TOOL-OUTPUT"
	for name, c := range map[string]struct {
		tools map[string]port.Result
		want  error
	}{
		"id fails":      {map[string]port.Result{"id -nu 501": {ExitCode: 1, Stderr: []byte(marker)}}, ErrLookupName},
		"id two lines":  {map[string]port.Result{"id -nu 501": stdout("alice\n" + marker + "\n")}, ErrLookupName},
		"id no newline": {map[string]port.Result{"id -nu 501": stdout("alice")}, ErrLookupName},
		"id blank name": {map[string]port.Result{"id -nu 501": stdout("ali ce\n")}, ErrLookupName},
		"id empty":      {map[string]port.Result{"id -nu 501": stdout("\n")}, ErrLookupName},
		"synthetic uuid": {map[string]port.Result{
			"dsmemberutil getuuid -u 501":   stdout(syntheticUUIDPrefix + "000001F5\n"),
			"dsmemberutil getuuid -U alice": stdout(syntheticUUIDPrefix + "000001F5\n"),
		}, ErrIdentity},
		"uuids differ": {map[string]port.Result{"dsmemberutil getuuid -U alice": stdout(bobUUID + "\n")}, ErrIdentity},
		"uuid lower case": {map[string]port.Result{
			"dsmemberutil getuuid -u 501": stdout(strings.ToLower(aliceUUID) + "\n"),
		}, ErrLookupUUID},
		"uuid garbage": {map[string]port.Result{"dsmemberutil getuuid -u 501": stdout(marker + "\n")}, ErrLookupUUID},
		"uuid by name fails": {map[string]port.Result{
			"dsmemberutil getuuid -U alice": {ExitCode: 5, Stdout: []byte(marker)},
		}, ErrLookupUUID},
		"dsmemberutil fails": {map[string]port.Result{"dsmemberutil getuuid -u 501": {ExitCode: 1}}, ErrLookupUUID},
		"chmod fails": {map[string]port.Result{
			"chmod +a user:alice allow write " + sock1: {ExitCode: 1, Stderr: []byte(marker)},
		}, ErrSetACL},
	} {
		t.Run(name, func(t *testing.T) {
			s := newFSSim(t)
			s.tools = c.tools
			err := listenFails(t, s, context.Background(), c.want)
			wantNoErrno(t, err)
			if strings.Contains(err.Error(), marker) {
				t.Errorf("the error holds tool output: %v", err)
			}
		})
	}
	t.Run("no such account", func(t *testing.T) {
		s := newFSSim(t)
		_, err := s.cl().Listen(context.Background(), endpointP, port.Identity{Kind: port.IdentityUID, Value: "99999"})
		if !errors.Is(err, ErrLookupName) {
			t.Fatalf("Listen = %v", err)
		}
	})
	t.Run("tool cannot start", func(t *testing.T) {
		s := newFSSim(t)
		s.failAt("run", "id -nu 501", 1, unix.ENOENT)
		err := listenFails(t, s, context.Background(), ErrLookupName)
		wantErrno(t, err, unix.ENOENT)
	})
}

func TestControlListenReadback(t *testing.T) {
	t.Run("extra entry", func(t *testing.T) {
		s := newFSSim(t)
		s.aclDouble = true
		listenFails(t, s, context.Background(), ErrReadback)
	})
	t.Run("inherited entry", func(t *testing.T) {
		s := newFSSim(t)
		s.hook("listen", sock1, func() {
			s.nodes[sock1].acl = []aclEntry{{uuid: bobUUID, inherited: true, allow: true, perms: []string{"read"}}}
		})
		listenFails(t, s, context.Background(), ErrReadback)
	})
	t.Run("inherited only", func(t *testing.T) {
		s := newFSSim(t)
		s.tools = map[string]port.Result{"chmod +a user:alice allow write " + sock1: {}}
		s.hook("chmod", sock1, func() {
			s.nodes[sock1].acl = []aclEntry{{uuid: aliceUUID, inherited: true, allow: true, perms: []string{"write"}}}
		})
		listenFails(t, s, context.Background(), ErrReadback)
	})
	t.Run("owner", func(t *testing.T) {
		s := newFSSim(t)
		s.hook("chown", sock1, func() { s.nodes[sock1].uid = 501 })
		listenFails(t, s, context.Background(), ErrReadback)
	})
	t.Run("unknown permission", func(t *testing.T) {
		s := newFSSim(t)
		s.tools = map[string]port.Result{"chmod +a user:alice allow write " + sock1: {}}
		s.hook("chmod", sock1, func() {
			s.nodes[sock1].acl = []aclEntry{{uuid: aliceUUID, allow: true, perms: []string{"write", "frobnicate"}}}
		})
		listenFails(t, s, context.Background(), ErrReadback)
	})
	t.Run("group not wheel", func(t *testing.T) {
		s := newFSSim(t)
		s.hook("chown", sock1, func() { s.nodes[sock1].gid = 80 })
		listenFails(t, s, context.Background(), ErrReadback)
	})
	t.Run("mode", func(t *testing.T) {
		s := newFSSim(t)
		s.hook("chmod", sock1, func() { s.nodes[sock1].mode = unix.S_IFSOCK | 0o660 })
		listenFails(t, s, context.Background(), ErrReadback)
	})
	t.Run("other permissions", func(t *testing.T) {
		s := newFSSim(t)
		s.tools = map[string]port.Result{"chmod +a user:alice allow write " + sock1: {}}
		s.hook("chmod", sock1, func() {
			s.nodes[sock1].acl = []aclEntry{{uuid: aliceUUID, allow: true, perms: []string{"write", "read"}}}
		})
		listenFails(t, s, context.Background(), ErrReadback)
	})
	t.Run("other principal", func(t *testing.T) {
		s := newFSSim(t)
		s.tools = map[string]port.Result{"chmod +a user:alice allow write " + sock1: {}}
		s.hook("chmod", sock1, func() {
			s.nodes[sock1].acl = []aclEntry{{uuid: bobUUID, allow: true, perms: []string{"write"}}}
		})
		listenFails(t, s, context.Background(), ErrReadback)
	})
	t.Run("deny entry", func(t *testing.T) {
		s := newFSSim(t)
		s.tools = map[string]port.Result{"chmod +a user:alice allow write " + sock1: {}}
		s.hook("chmod", sock1, func() {
			s.nodes[sock1].acl = []aclEntry{{uuid: aliceUUID, perms: []string{"write"}}}
		})
		listenFails(t, s, context.Background(), ErrReadback)
	})
	t.Run("replaced socket", func(t *testing.T) {
		s := newFSSim(t)
		s.hook("chmod", sock1, func() {
			n := s.nodes[sock1]
			s.nextIno++
			n.ino = s.nextIno
		})
		listenFails(t, s, context.Background(), ErrReadback)
	})
	t.Run("not a socket", func(t *testing.T) {
		s := newFSSim(t)
		s.hook("listen", sock1, func() { s.nodes[sock1].mode = unix.S_IFREG | 0o755 })
		listenFails(t, s, context.Background(), ErrReadback)
	})
}

func TestControlListenEndpointExists(t *testing.T) {
	for name, n := range map[string]simNode{
		"file":           {mode: unix.S_IFREG | 0o644, uid: 501},
		"socket of root": {mode: unix.S_IFSOCK | 0o600},
	} {
		t.Run(name, func(t *testing.T) {
			s := newFSSim(t)
			s.add(endpointP, n.mode, n.uid, n.gid)
			err := listenFails(t, s, context.Background(), ErrEndpointExists)
			wantErrno(t, err, unix.EEXIST)
		})
	}
}

func TestControlListenNoExclusiveRename(t *testing.T) {
	s := newFSSim(t)
	s.noExcl = true
	err := listenFails(t, s, context.Background(), ErrMove)
	wantErrno(t, err, unix.ENOTSUP)
	if n := strings.Count(strings.Join(s.log, "\n"), "rename "); n != 1 {
		t.Errorf("%d renames", n)
	}
}

func TestControlListenMovedReplaced(t *testing.T) {
	s := newFSSim(t)
	var other *simNode
	s.hook("rename", sock1, func() {
		s.mu.Lock()
		other = s.add(endpointP, unix.S_IFSOCK|0o600, 0, 0)
		s.mu.Unlock()
	})
	ln, err := s.cl().Listen(context.Background(), endpointP, employee)
	if ln != nil || !errors.Is(err, ErrMoved) {
		t.Fatalf("Listen = %v, %v", ln, err)
	}
	if s.node(endpointP) != other {
		t.Error("the replacement was removed")
	}
	if s.node(staging1) != nil {
		t.Error("the staging directory is left")
	}
	s.wantClosed()
}

func TestControlListenCancelled(t *testing.T) {
	t.Run("before", func(t *testing.T) {
		s := newFSSim(t)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		listenFails(t, s, ctx, ErrCancelled, context.Canceled)
		if len(s.log) > 0 {
			t.Errorf("operations %q", s.log)
		}
	})
	t.Run("before a tool", func(t *testing.T) {
		s := newFSSim(t)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		s.hook("chmod", sock1, cancel)
		listenFails(t, s, ctx, ErrLookupName, context.Canceled)
	})
	t.Run("during a system call", func(t *testing.T) {
		s := newFSSim(t)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		s.hook("chown", sock1, cancel)
		s.failAt("chmod", sock1, 1, unix.EPERM)
		listenFails(t, s, ctx, ErrSetMode, context.Canceled)
	})
	t.Run("deadline during ls", func(t *testing.T) {
		s := newFSSim(t)
		ctx, cancel := context.WithTimeout(context.Background(), time.Hour)
		defer cancel()
		s.failAt("acl", staging1, 1, fail(ErrReadACL, context.DeadlineExceeded))
		listenFails(t, s, ctx, ErrReadACL, context.DeadlineExceeded)
	})
	t.Run("cleanup during ls", func(t *testing.T) {
		s := newFSSim(t)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		s.hook("lstat", installDir, cancel)
		err := s.cl().Cleanup(ctx, endpointP)
		if !errors.Is(err, context.Canceled) {
			t.Errorf("Cleanup = %v", err)
		}
	})
	t.Run("before the move", func(t *testing.T) {
		s := newFSSim(t)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		s.hook("acl", sock1, cancel)
		listenFails(t, s, ctx, ErrCancelled, context.Canceled)
		if slices.ContainsFunc(s.log, func(l string) bool { return strings.HasPrefix(l, "rename") }) {
			t.Errorf("moved after the cancel: %q", s.log)
		}
	})
}

func TestControlListenUndoFails(t *testing.T) {
	t.Run("staging and run left", func(t *testing.T) {
		s := newFSSim(t)
		delete(s.nodes, runDir)
		s.failAt("rmdir", staging1, 0, unix.EBUSY)
		_, err := s.cl().Listen(context.Background(), endpointP, employee)
		for _, w := range []error{ErrRemove, ErrLeftStaging, ErrLeftDir} {
			if !errors.Is(err, w) {
				t.Errorf("Listen = %v, want %v", err, w)
			}
		}
		if errors.Is(err, ErrLeftSocket) {
			t.Errorf("Listen = %v", err)
		}
		if s.node(endpointP) != nil {
			t.Error("the socket is still published")
		}
		if s.node(staging1) == nil || s.node(runDir) == nil {
			t.Error("the error does not match the tree")
		}
		s.wantClosed()
	})
	t.Run("socket left", func(t *testing.T) {
		s := newFSSim(t)
		s.failAt("rmdir", staging1, 1, unix.EBUSY)
		s.failAt("unlink", endpointP, 0, unix.EPERM)
		_, err := s.cl().Listen(context.Background(), endpointP, employee)
		if !errors.Is(err, ErrRemove) || !errors.Is(err, ErrLeftSocket) || errors.Is(err, ErrLeftStaging) {
			t.Errorf("Listen = %v", err)
		}
		if s.node(endpointP) == nil {
			t.Error("the error does not match the tree")
		}
		s.wantClosed()
	})
	t.Run("endpoint cannot be checked", func(t *testing.T) {
		s := newFSSim(t)
		s.failAt("lstat", endpointP, 0, unix.EIO)
		_, err := s.cl().Listen(context.Background(), endpointP, employee)
		if !errors.Is(err, ErrStat) || !errors.Is(err, ErrLeftSocket) {
			t.Errorf("Listen = %v", err)
		}
		wantErrno(t, err, unix.EIO)
		if s.node(endpointP) == nil {
			t.Error("removed the endpoint without a check")
		}
		s.wantClosed()
	})
	t.Run("socket in staging left", func(t *testing.T) {
		s := newFSSim(t)
		s.failAt("chown", sock1, 1, unix.EPERM)
		s.failAt("unlink", sock1, 0, unix.EIO)
		_, err := s.cl().Listen(context.Background(), endpointP, employee)
		if !errors.Is(err, ErrSetMode) || !errors.Is(err, ErrLeftStaging) || errors.Is(err, ErrLeftDir) {
			t.Errorf("Listen = %v", err)
		}
		s.wantClosed()
	})
}

func TestControlListenerAccept(t *testing.T) {
	s := newFSSim(t)
	ln := listenOK(t, s)
	defer ln.Close()
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	f := os.NewFile(uintptr(fds[0]), "a")
	defer f.Close()
	defer syscall.Close(fds[1])
	c, err := net.FileConn(f)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	uc := c.(*net.UnixConn)
	s.lns[0].conns <- uc
	got, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	if g, ok := got.(*net.UnixConn); !ok || g != uc {
		t.Errorf("Accept = %T %p, want %p", got, got, uc)
	}
}

func TestControlListenerClose(t *testing.T) {
	s := newFSSim(t)
	ln := listenOK(t, s)
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	if s.node(endpointP) != nil {
		t.Error("the endpoint is still there")
	}
	if s.lns[0].closes() != 1 {
		t.Errorf("closed %d times", s.lns[0].closes())
	}
	n := len(s.log)
	if err := ln.Close(); !errors.Is(err, net.ErrClosed) {
		t.Errorf("second Close = %v", err)
	}
	if len(s.log) != n {
		t.Errorf("second Close did %q", s.log[n:])
	}
	// A socket of the same name, made later, stays.
	s.add(endpointP, unix.S_IFSOCK|0o600, 0, 0)
	_ = ln.Close()
	if s.node(endpointP) == nil {
		t.Error("a later Close removed a new endpoint")
	}
}

func TestControlListenerCloseReplaced(t *testing.T) {
	s := newFSSim(t)
	ln := listenOK(t, s)
	s.mu.Lock()
	other := s.add(endpointP, unix.S_IFREG|0o644, 0, 0)
	s.mu.Unlock()
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	if s.node(endpointP) != other {
		t.Error("the replacement was removed")
	}
	if s.lns[0].closes() != 1 {
		t.Error("the listener is open")
	}
}

func TestControlListenerCloseGone(t *testing.T) {
	s := newFSSim(t)
	ln := listenOK(t, s)
	delete(s.nodes, endpointP)
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	if s.lns[0].closes() != 1 {
		t.Error("the listener is open")
	}
}

func TestControlListenerCloseUnlinkFails(t *testing.T) {
	s := newFSSim(t)
	ln := listenOK(t, s)
	s.failAt("unlink", endpointP, 0, unix.EPERM)
	err := ln.Close()
	if !errors.Is(err, ErrRemove) {
		t.Fatalf("Close = %v", err)
	}
	wantErrno(t, err, unix.EPERM)
	if s.node(endpointP) == nil {
		t.Error("the endpoint is gone")
	}
	if s.lns[0].closes() != 1 {
		t.Error("the listener is open")
	}
}

func TestControlListenerConcurrentClose(t *testing.T) {
	s := newFSSim(t)
	ln := listenOK(t, s)
	inCheck, release := make(chan struct{}), make(chan struct{})
	s.hook("lstat", endpointP, func() {
		close(inCheck)
		<-release
	})
	first, second := make(chan error, 1), make(chan error, 1)
	go func() { first <- ln.Close() }()
	<-inCheck
	go func() { second <- ln.Close() }()
	time.Sleep(20 * time.Millisecond) // let the second call reach Close
	select {
	case err := <-second:
		t.Fatalf("the second Close returned during the first: %v", err)
	default:
	}
	if s.lns[0].closes() != 0 {
		t.Fatal("the listener was closed during the check")
	}
	close(release)
	if err := <-first; err != nil {
		t.Errorf("first Close = %v", err)
	}
	if err := <-second; !errors.Is(err, net.ErrClosed) {
		t.Errorf("second Close = %v", err)
	}
	if s.node(endpointP) != nil {
		t.Error("the endpoint is still there")
	}
	if s.lns[0].closes() != 1 {
		t.Errorf("closed %d times", s.lns[0].closes())
	}
	if n := s.counts["lstat "+endpointP]; n != 2 { // Listen and the first Close
		t.Errorf("%d checks of the endpoint", n)
	}
}

func TestControlListenerAddr(t *testing.T) {
	s := newFSSim(t)
	ln := listenOK(t, s)
	defer ln.Close()
	a, isUnix := ln.Addr().(*net.UnixAddr)
	if !isUnix || a.Name != endpointP || a.Net != "unix" {
		t.Errorf("Addr = %#v", ln.Addr())
	}
}

func TestControlListenUmask(t *testing.T) {
	s := newFSSim(t)
	s.umask = 0o700
	ln := listenOK(t, s)
	defer ln.Close()
}

func TestControlCleanupUnknownPermission(t *testing.T) {
	s := newFSSim(t)
	s.add(endpointP, unix.S_IFSOCK|0o600, 0, 0)
	s.nodes[appSupport].acl = []aclEntry{
		{uuid: everyoneUUID, allow: true, perms: []string{"list", "frobnicate"}},
		{uuid: aliceUUID, perms: []string{"frobnicate"}},
	}
	if err := s.cl().Cleanup(context.Background(), endpointP); err != nil {
		t.Fatal(err)
	}
	if s.node(endpointP) != nil {
		t.Error("the socket is still there")
	}
}

func TestControlListenerCloseStatFails(t *testing.T) {
	s := newFSSim(t)
	ln := listenOK(t, s)
	s.failAt("lstat", endpointP, 0, unix.EIO)
	err := ln.Close()
	if !errors.Is(err, ErrStat) {
		t.Fatalf("Close = %v", err)
	}
	wantErrno(t, err, unix.EIO)
	if s.node(endpointP) == nil {
		t.Error("removed without a check")
	}
	if s.lns[0].closes() != 1 {
		t.Error("the listener is open")
	}
}

func TestParseACL(t *testing.T) {
	good := map[string][]aclEntry{
		"drwxr-xr-x  70 0  0   2240 Oct 26 23:28 /Library\n":                     {},
		"drwxr-xr-x  21 0  80   672 Oct 28 12:37 /Library/Application Support\n": {},
		"drwxr-x---+ 142 501  20  4544 Nov 27 01:12 /Users/x\n 0: ABCDEFAB-CDEF-ABCD-EFAB-CDEF0000000C deny delete\n": {
			{uuid: everyoneUUID, perms: []string{"delete"}},
		},
		"drwxr-xr-x@ 3 501  0  96 Nov 27 01:15 e/c\n 0: ABCDEFAB-CDEF-ABCD-EFAB-CDEF0000000C inherited allow list,file_inherit,directory_inherit\n 1: CF1C6E75-55BB-4360-A02B-3B3CF898AFF3 allow add_file\n": {
			{uuid: everyoneUUID, inherited: true, allow: true, perms: []string{"list", "file_inherit", "directory_inherit"}},
			{uuid: aliceUUID, allow: true, perms: []string{"add_file"}},
		},
		"srw-------+ 1 0  0  0 Nov 27 01:13 /x/remotecc.sock\n 0: CF1C6E75-55BB-4360-A02B-3B3CF898AFF3 allow write\n": {
			{uuid: aliceUUID, allow: true, perms: []string{"write"}},
		},
		"drwxrwxrwt  1 0  0  0 Nov 27 01:13 /private/tmp\n": {},
		"drwxr-xr-x  2 0  0  64 Nov 27 01:13 d\n 0: ABCDEFAB-CDEF-ABCD-EFAB-CDEF0000000C deny frobnicate,search\n": {
			{uuid: everyoneUUID, perms: []string{"frobnicate", "search"}},
		},
	}
	for out, want := range good {
		got, err := parseACL([]byte(out))
		if err != nil || fmt.Sprint(got) != fmt.Sprint(want) {
			t.Errorf("parseACL(%q) = %v, %v; want %v", out, got, err, want)
		}
	}
	const line = "drwxr-xr-x  2 0  0  64 Nov 27 01:13 d\n"
	for _, out := range []string{
		"",
		"\n",
		"drwxr-xr-x  2 0  0  64 Nov 27 01:13 d", // no newline
		"total 0\n",
		"ls: d: No such file or directory\n",
		line + " 1: ABCDEFAB-CDEF-ABCD-EFAB-CDEF0000000C deny delete\n",
		line + " 0: abcdefab-cdef-abcd-efab-cdef0000000c deny delete\n",
		line + " 0: group:everyone deny delete\n",
		line + " 0: ABCDEFAB-CDEF-ABCD-EFAB-CDEF0000000C deny \n",
		line + " 0: ABCDEFAB-CDEF-ABCD-EFAB-CDEF0000000C deny delete,\n",
		line + " 0: ABCDEFAB-CDEF-ABCD-EFAB-CDEF0000000C maybe delete\n",
		line + " 0: ABCDEFAB-CDEF-ABCD-EFAB-CDEF0000000C deny delete\n\n",
		line + line,
	} {
		if got, err := parseACL([]byte(out)); err == nil {
			t.Errorf("parseACL(%q) = %v", out, got)
		}
	}
}

func TestACLPolicy(t *testing.T) {
	for _, c := range []struct {
		e              aclEntry
		change, denies bool
	}{
		{aclEntry{uuid: everyoneUUID, allow: true, perms: []string{"add_file"}}, true, false},
		{aclEntry{uuid: everyoneUUID, allow: true, perms: []string{"add_subdirectory"}}, true, false},
		{aclEntry{uuid: everyoneUUID, allow: true, perms: []string{"list", "delete_child"}}, true, false},
		{aclEntry{uuid: aliceUUID, allow: true, perms: []string{"delete"}}, true, false},
		{aclEntry{uuid: aliceUUID, allow: true, perms: []string{"writesecurity"}}, true, false},
		{aclEntry{uuid: aliceUUID, allow: true, perms: []string{"chown"}}, true, false},
		{aclEntry{uuid: aliceUUID, allow: true, perms: []string{"write", "file_inherit"}}, true, false},
		{aclEntry{uuid: aliceUUID, allow: true, perms: []string{"append", "directory_inherit"}}, true, false},
		{aclEntry{uuid: aliceUUID, allow: true, inherited: true, perms: []string{"add_file"}}, true, false},
		{aclEntry{uuid: rootUUID, allow: true, perms: []string{"add_file", "chown", "file_inherit"}}, false, false},
		{aclEntry{uuid: aliceUUID, allow: true, perms: []string{"list", "search", "readattr", "writeattr", "writeextattr"}}, false, false},
		{aclEntry{uuid: everyoneUUID, perms: []string{"delete"}}, false, false},
		{aclEntry{uuid: everyoneUUID, perms: []string{"list", "search"}}, false, true},
		{aclEntry{uuid: rootUUID, perms: []string{"execute"}}, false, true},
		{aclEntry{uuid: aliceUUID, inherited: true, perms: []string{"search", "only_inherit"}}, false, true},
		{aclEntry{uuid: aliceUUID, allow: true, perms: []string{"frobnicate", "list"}}, false, false},
		{aclEntry{uuid: aliceUUID, perms: []string{"frobnicate"}}, false, false},
	} {
		if got := c.e.grantsChange(); got != c.change {
			t.Errorf("grantsChange(%+v) = %v", c.e, got)
		}
		if got := c.e.deniesSearch(); got != c.denies {
			t.Errorf("deniesSearch(%+v) = %v", c.e, got)
		}
	}
}

func TestReadACLRunsLs(t *testing.T) {
	const marker = "SECRET-TOOL-OUTPUT"
	var got []port.Cmd
	res := stdout("drwxr-xr-x  2 0  0  64 Nov 27 01:13 /a b\n 0: ABCDEFAB-CDEF-ABCD-EFAB-CDEF0000000C deny delete\n")
	var resErr error
	run := &fake.ProcRunner{Handler: func(ctx context.Context, c port.Cmd) (port.Result, error) {
		if d, ok := ctx.Deadline(); !ok || time.Until(d) > callTimeout {
			t.Errorf("no deadline of at most %v", callTimeout)
		}
		got = append(got, c)
		return res, resErr
	}}
	o := sysOps{run: run}
	acl, err := o.readACL(context.Background(), "/a b")
	if err != nil || len(acl) != 1 || acl[0].uuid != everyoneUUID || acl[0].allow {
		t.Fatalf("readACL = %v, %v", acl, err)
	}
	want := port.Cmd{Path: "/bin/ls", Args: []string{"-lden", "/a b"}, Env: toolEnv}
	if len(got) != 1 || got[0].Path != want.Path || !slices.Equal(got[0].Args, want.Args) ||
		!slices.Equal(got[0].Env, want.Env) || got[0].InheritEnv {
		t.Errorf("commands %+v", got)
	}

	res = stdout("drwxr-xr-x  2 0  0  64 Nov 27 01:13 /a\n 0: " + marker + "\n")
	_, err = o.readACL(context.Background(), "/a")
	if !errors.Is(err, ErrReadACL) || strings.Contains(err.Error(), marker) {
		t.Errorf("unparsable: %v", err)
	}
	wantNoErrno(t, err)

	res = port.Result{ExitCode: 1, Stderr: []byte(marker)}
	_, err = o.readACL(context.Background(), "/a")
	if !errors.Is(err, ErrReadACL) || strings.Contains(err.Error(), marker) {
		t.Errorf("exit 1: %v", err)
	}
	wantNoErrno(t, err)

	res, resErr = port.Result{}, fmt.Errorf("start: %w", syscall.ENOENT)
	_, err = o.readACL(context.Background(), "/a")
	if !errors.Is(err, ErrReadACL) {
		t.Errorf("start failure: %v", err)
	}
	wantErrno(t, err, syscall.ENOENT)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = o.readACL(ctx, "/a")
	if !errors.Is(err, ErrReadACL) || !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled: %v", err)
	}
}

func TestDirChain(t *testing.T) {
	want := []string{"/", "/Library", appSupport, installDir, runDir}
	if got := dirChain(runDir); !slices.Equal(got, want) {
		t.Errorf("dirChain = %q", got)
	}
	if got := dirChain("/"); !slices.Equal(got, []string{"/"}) {
		t.Errorf("dirChain(/) = %q", got)
	}
}

func TestNewControlListener(t *testing.T) {
	cl := NewControlListener(&fake.ProcRunner{})
	if _, ok := cl.ops.(sysOps); !ok {
		t.Errorf("ops %T", cl.ops)
	}
	a, b := cl.random(), cl.random()
	if len(a) != 2*stagingRandom || a == b {
		t.Errorf("random names %q, %q", a, b)
	}
}

// TestSysOps runs the real operations on a temporary directory, as the
// account running the tests.
func TestSysOps(t *testing.T) {
	dir := t.TempDir()
	o := sysOps{run: NewProcRunner()}
	ctx := context.Background()
	d := filepath.Join(dir, "d")
	if err := o.mkdir(d, 0o700); err != nil {
		t.Fatal(err)
	}
	wantErrno(t, o.mkdir(d, 0o700), unix.EEXIST)
	if err := o.chmod(d, 0o751); err != nil {
		t.Fatal(err)
	}
	st, err := o.lstat(d)
	if err != nil || st.typ() != unix.S_IFDIR || st.perm() != 0o751 || st.uid != uint32(os.Getuid()) || st.ino == 0 {
		t.Fatalf("lstat = %+v, %v", st, err)
	}
	if err := o.chown(d, os.Getuid(), os.Getgid()); err != nil {
		t.Fatal(err)
	}
	if acl, err := o.readACL(ctx, d); err != nil || len(acl) != 0 {
		t.Fatalf("readACL = %v, %v", acl, err)
	}
	output(t, chmodPath, "+a", "everyone deny delete", d)
	acl, err := o.readACL(ctx, d)
	if err != nil || len(acl) != 1 || acl[0].uuid != everyoneUUID || acl[0].allow || !slices.Equal(acl[0].perms, []string{"delete"}) {
		t.Fatalf("readACL = %v, %v", acl, err)
	}
	if _, err := o.readACL(ctx, filepath.Join(dir, "none")); !errors.Is(err, ErrReadACL) {
		t.Errorf("readACL of nothing = %v", err)
	}

	// A link is neither followed nor changed.
	l := filepath.Join(dir, "l")
	if err := os.Symlink(d, l); err != nil {
		t.Fatal(err)
	}
	if st, err := o.lstat(l); err != nil || st.typ() != unix.S_IFLNK {
		t.Errorf("lstat of a link = %+v, %v", st, err)
	}
	_ = o.chmod(l, 0o700)
	if st, _ := o.lstat(d); st.perm() != 0o751 {
		t.Errorf("chmod followed the link: %o", st.perm())
	}

	a, b := filepath.Join(dir, "a"), filepath.Join(dir, "b")
	for _, p := range []string{a, b} {
		if err := os.WriteFile(p, []byte(p), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	wantErrno(t, o.renameExcl(a, b), unix.EEXIST)
	if got, _ := os.ReadFile(b); string(got) != b {
		t.Error("renameExcl replaced the target")
	}
	if err := o.unlink(b); err != nil {
		t.Fatal(err)
	}
	if err := o.renameExcl(a, b); err != nil {
		t.Fatal(err)
	}
	wantErrno(t, o.unlink(a), unix.ENOENT)
	if err := o.unlink(b); err != nil {
		t.Fatal(err)
	}
	wantErrno(t, o.rmdir(dir), unix.ENOTEMPTY)
	if err := o.unlink(l); err != nil {
		t.Fatal(err)
	}
	output(t, chmodPath, "-N", d)
	if err := o.rmdir(d); err != nil {
		t.Fatal(err)
	}
	wantErrno(t, o.rmdir(d), unix.ENOENT)
}

// TestRealTools checks the output of the real id, dsmemberutil, chmod and
// ls against what Listen expects, for the account running the tests.
func TestRealTools(t *testing.T) {
	for _, p := range []string{idPath, dsmemberutilPath, chmodPath, lsPath} {
		if _, err := os.Stat(p); err != nil {
			t.Skipf("%s: %v", p, err)
		}
	}
	if os.Getuid() == 0 {
		t.Skip("root has a UUID derived from its uid")
	}
	ctx := context.Background()
	run := NewProcRunner()
	uid := fmt.Sprint(os.Getuid())
	name, uuid, err := lookupEmployee(ctx, run, uid)
	if err != nil {
		t.Fatalf("lookupEmployee(%s): %v (cause %v)", uid, err, port.Cause(err))
	}
	if want := strings.TrimSpace(string(output(t, idPath, "-nu", uid))); name != want {
		t.Errorf("name %q, id says %q", name, want)
	}
	if strings.HasPrefix(uuid, syntheticUUIDPrefix) || !uuidRE.MatchString(uuid) {
		t.Errorf("UUID %q", uuid)
	}
	f := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(f, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	output(t, chmodPath, "+a", "user:"+name+" allow write", f)
	acl, err := sysOps{run: run}.readACL(ctx, f)
	want := []aclEntry{{uuid: uuid, allow: true, perms: []string{"write"}}}
	if err != nil || fmt.Sprint(acl) != fmt.Sprint(want) {
		t.Errorf("readACL = %v, %v; want %v", acl, err, want)
	}
}

// TestSysOpsListen binds a real socket where that is allowed; a sandbox
// may refuse the bind.
func TestSysOpsListen(t *testing.T) {
	dir, err := os.MkdirTemp("", "cl")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	p := filepath.Join(dir, "s")
	if len(p) > maxSunPath {
		t.Skip("the temporary directory is too deep for a socket")
	}
	ln, err := sysOps{}.listen(p)
	if errors.Is(err, unix.EPERM) {
		t.Skip("bind is not allowed here")
	}
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := ln.(*net.UnixListener); !ok {
		t.Errorf("listener %T", ln)
	}
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(p); err != nil {
		t.Errorf("Close removed the path of the bind: %v", err)
	}
}
