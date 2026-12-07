package darwin

// Tests of ControlListener and PeerCred on a real socket. They need root
// and two real accounts other than root, and are meant for an isolated test
// Mac:
//
//	go test -c -o darwin.test ./internal/platform/darwin
//	sudo env -i REMOTECC_ROOT_TESTS=1 REMOTECC_TEST_EMPLOYEE_UID=<uid> \
//		REMOTECC_TEST_OTHER_UID=<uid> ./darwin.test -test.run RootControl -test.v
//
// Only "--- PASS" counts; a SKIP proves nothing. Keep the output.

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/blue126/remotecc-client/internal/port"
)

const (
	employeeUIDEnv     = "REMOTECC_TEST_EMPLOYEE_UID"
	otherUIDEnv        = "REMOTECC_TEST_OTHER_UID"
	controlHelperEnv   = "REMOTECC_CONTROL_HELPER"
	controlEndpointEnv = "REMOTECC_CONTROL_ENDPOINT"
)

// maxSetGroups is NGROUPS on macOS: the most groups setgroups accepts.
const maxSetGroups = 16

// testAccount is a real account that a helper process runs as.
type testAccount struct {
	uid    string
	name   string
	uuid   string
	cred   syscall.Credential
	groups string
}

// needRootControl skips unless the process is root, the switch is set and
// both accounts are given; it fails when they are not two distinct
// existing accounts other than root.
func needRootControl(t *testing.T) (employee, other testAccount) {
	t.Helper()
	needRoot(t)
	e, o := os.Getenv(employeeUIDEnv), os.Getenv(otherUIDEnv)
	if e == "" || o == "" {
		t.Skip("needs " + employeeUIDEnv + " and " + otherUIDEnv + ": two existing accounts other than root")
	}
	for _, v := range []string{e, o} {
		if !(port.Identity{Kind: port.IdentityUID, Value: v}).WellFormed() || v == "0" {
			t.Fatalf("%q is not a uid other than 0", v)
		}
	}
	if e == o {
		t.Fatal("the employee and the other account are the same")
	}
	return lookupAccount(t, e), lookupAccount(t, o)
}

func lookupAccount(t *testing.T, uid string) testAccount {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	name, looked, err := lookupEmployee(ctx, NewProcRunner(), uid)
	if err != nil {
		t.Fatalf("account %s: %v", uid, err)
	}
	// The UUID that the ACL must name comes from the directory service
	// itself, not from the code under test.
	uuid := strings.TrimSpace(string(output(t, dsmemberutilPath, "getuuid", "-u", uid)))
	if !uuidRE.MatchString(uuid) {
		t.Fatalf("account %s: dsmemberutil gives %q", uid, uuid)
	}
	if looked != uuid {
		t.Fatalf("account %s: lookupEmployee gives %s, dsmemberutil %s", uid, looked, uuid)
	}
	gid := strings.TrimSpace(string(output(t, idPath, "-g", name)))
	groups := strings.Fields(string(output(t, idPath, "-G", name)))
	a := testAccount{uid: uid, name: name, uuid: uuid, groups: strings.Join(groups, ",")}
	a.cred.Uid = uint32(mustUint(t, uid))
	a.cred.Gid = uint32(mustUint(t, gid))
	// setgroups takes at most NGROUPS (16) groups on macOS; an account in
	// more (an administrator often is) would make the helper's fork fail
	// with EINVAL. The control endpoint's ACL names the user, not a group,
	// so the first 16 are enough.
	for _, g := range groups {
		if len(a.cred.Groups) == maxSetGroups {
			break
		}
		a.cred.Groups = append(a.cred.Groups, uint32(mustUint(t, g)))
	}
	t.Logf("account %s: %s %s gid %s groups %s", uid, name, uuid, gid, a.groups)
	return a
}

func mustUint(t *testing.T, s string) uint64 {
	t.Helper()
	n, err := strconv.ParseUint(s, 10, 32)
	if err != nil {
		t.Fatalf("not a number: %q", s)
	}
	return n
}

// rootControlDir makes a directory of its own under Application Support,
// owned by root with mode 0755, with a copy of the test binary in it that
// every account can run. It is removed at the end of the test.
func rootControlDir(t *testing.T) (dir, helper string) {
	t.Helper()
	dir = filepath.Join("/Library/Application Support", "rcct-"+randomHex()[:8])
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(dir); err != nil {
			t.Errorf("cannot remove %s: %v", dir, err)
		}
	})
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	src, err := os.Open(exe)
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	helper = filepath.Join(dir, "darwin.test")
	dst, err := os.OpenFile(helper, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o755)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(dst, src); err != nil {
		t.Fatal(err)
	}
	if err := dst.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(helper, 0o755); err != nil {
		t.Fatal(err)
	}
	return dir, helper
}

// runHelper runs the helper as a, in mode, and returns the line it reported.
func runHelper(t *testing.T, helper, endpoint, mode string, a testAccount) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, helper, "-test.run=^TestControlHelperProcess$", "-test.count=1")
	cmd.Dir = filepath.Dir(helper)
	cmd.Env = []string{controlHelperEnv + "=" + mode, controlEndpointEnv + "=" + endpoint}
	cred := a.cred
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &cred}
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("helper %s as %s: %v\n%s", mode, a.name, err, out)
	}
	sc := bufio.NewScanner(strings.NewReader(string(out)))
	for sc.Scan() {
		if l, found := strings.CutPrefix(sc.Text(), "helper: "); found {
			t.Logf("helper %s as %s (%s): %s", mode, a.name, a.uid, l)
			return l
		}
	}
	t.Fatalf("helper %s as %s reported nothing:\n%s", mode, a.name, out)
	return ""
}

// TestControlHelperProcess is the child of TestRootControlListen. It reports
// one line: what lstat or connect gave, as the account it runs as.
func TestControlHelperProcess(t *testing.T) {
	mode := os.Getenv(controlHelperEnv)
	if mode == "" {
		t.Skip("runs as a child of TestRootControlListen")
	}
	ep := os.Getenv(controlEndpointEnv)
	id := fmt.Sprintf("uid %d gid %d", os.Getuid(), os.Getgid())
	switch mode {
	case "stat":
		var st unix.Stat_t
		if err := unix.Lstat(ep, &st); err != nil {
			fmt.Printf("helper: %s lstat error %v\n", id, err)
			return
		}
		fmt.Printf("helper: %s lstat %d %d\n", id, st.Dev, st.Ino)
	case "connect":
		c, err := net.Dial("unix", ep)
		if err == nil {
			_ = c.Close()
			fmt.Printf("helper: %s connected\n", id)
			return
		}
		var sys *os.SyscallError
		var errno syscall.Errno
		if errors.As(err, &sys) && errors.As(err, &errno) {
			fmt.Printf("helper: %s %s error %d\n", id, sys.Syscall, errno)
			return
		}
		fmt.Printf("helper: %s other error\n", id)
	default:
		t.Fatalf("mode %q", mode)
	}
}

// wantEntries checks the names in dir.
func wantEntries(t *testing.T, stage, dir string, want ...string) {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) && want == nil {
		return
	}
	if err != nil {
		t.Fatalf("%s: %v", stage, err)
	}
	var got []string
	for _, e := range ents {
		got = append(got, e.Name())
	}
	if !slices.Equal(got, want) {
		t.Errorf("%s: %s holds %q, want %q", stage, dir, got, want)
	}
}

func rootStat(t *testing.T, path string) unix.Stat_t {
	t.Helper()
	var st unix.Stat_t
	if err := unix.Lstat(path, &st); err != nil {
		t.Fatalf("lstat %s: %v", path, err)
	}
	return st
}

func TestRootControlListen(t *testing.T) {
	emp, other := needRootControl(t)
	dir, helper := rootControlDir(t)
	rdir := filepath.Join(dir, "run")
	endpoint := filepath.Join(rdir, "c.sock")
	t.Logf("endpoint %s", endpoint)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	run := NewProcRunner()
	cl := NewControlListener(run)
	empID := port.Identity{Kind: port.IdentityUID, Value: emp.uid}

	if err := cl.Cleanup(ctx, endpoint); err != nil {
		t.Fatalf("Cleanup without run/: %v (cause %v)", err, port.Cause(err))
	}
	ln, err := cl.Listen(ctx, endpoint, empID)
	if err != nil {
		t.Fatalf("Listen: %v (cause %v)", err, port.Cause(err))
	}
	closed := false
	defer func() {
		if !closed {
			_ = ln.Close()
		}
	}()
	// The server side records the type of each connection and the
	// identity that PeerCred finds for it.
	type acceptedConn struct {
		typ string
		id  port.Identity
		err error
	}
	accepted := make(chan acceptedConn, 16)
	go func() {
		pc := NewPeerCred()
		for {
			c, err := ln.Accept()
			if err != nil {
				close(accepted)
				return
			}
			id, err := pc.Identify(c)
			accepted <- acceptedConn{typ: fmt.Sprintf("%T", c), id: id, err: err}
			_ = c.Close()
		}
	}()

	// The metadata.
	rst := rootStat(t, rdir)
	if rst.Mode != unix.S_IFDIR|0o755 || rst.Uid != 0 {
		t.Errorf("run/: mode %o uid %d", rst.Mode, rst.Uid)
	}
	st := rootStat(t, endpoint)
	if st.Mode != unix.S_IFSOCK|0o600 || st.Uid != 0 || st.Gid != 0 {
		t.Errorf("socket: mode %o owner %d:%d", st.Mode, st.Uid, st.Gid)
	}
	t.Logf("ls -lden:\n%s", output(t, lsPath, "-lden", endpoint))
	t.Logf("ls -lde:\n%s", output(t, lsPath, "-lde", endpoint))
	acl, err := readACL(ctx, run, endpoint)
	want := []aclEntry{{uuid: emp.uuid, allow: true, perms: []string{"write"}}}
	if err != nil || fmt.Sprint(acl) != fmt.Sprint(want) {
		t.Errorf("ACL %v, %v; want %v", acl, err, want)
	}
	wantEntries(t, "after Listen", rdir, "c.sock")

	// Both accounts find the same socket.
	same := fmt.Sprintf("lstat %d %d", st.Dev, st.Ino)
	for _, a := range []testAccount{emp, other} {
		if l := runHelper(t, helper, endpoint, "stat", a); !strings.HasSuffix(l, same) {
			t.Fatalf("%s sees %q, root %q", a.name, l, same)
		}
	}

	// Who may connect.
	if l := runHelper(t, helper, endpoint, "connect", emp); !strings.HasSuffix(l, " connected") {
		t.Errorf("employee: %q", l)
	}
	if l := runHelper(t, helper, endpoint, "connect", other); !strings.HasSuffix(l, fmt.Sprintf(" connect error %d", unix.EACCES)) {
		t.Errorf("other account: %q, want connect error %d (EACCES)", l, unix.EACCES)
	}
	c, err := net.Dial("unix", endpoint)
	if err != nil {
		t.Errorf("root: %v", err)
	} else {
		_ = c.Close()
	}
	// The employee connected first, then root.
	for _, uid := range []string{emp.uid, "0"} {
		select {
		case a := <-accepted:
			if a.typ != "*net.UnixConn" {
				t.Errorf("Accept gave %s", a.typ)
			}
			want := port.Identity{Kind: port.IdentityUID, Value: uid}
			if a.err != nil || a.id != want {
				t.Errorf("Identify = %+v, %v (cause %v); want %+v", a.id, a.err, port.Cause(a.err), want)
			} else {
				t.Logf("Identify: %+v", a.id)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("no connection accepted")
		}
	}

	// Failures leave nothing behind.
	if _, err := cl.Listen(ctx, endpoint, empID); !errors.Is(err, ErrEndpointExists) {
		t.Errorf("second Listen: %v", err)
	}
	if got := rootStat(t, endpoint); got.Ino != st.Ino || got.Dev != st.Dev {
		t.Error("the second Listen replaced the endpoint")
	}
	wantEntries(t, "after the second Listen", rdir, "c.sock")
	none := port.Identity{Kind: port.IdentityUID, Value: "3999999999"}
	if _, err := cl.Listen(ctx, filepath.Join(rdir, "d.sock"), none); err == nil {
		t.Error("Listen for an account that does not exist succeeded")
	} else {
		t.Logf("Listen for no account: %v", err)
	}
	wantEntries(t, "after Listen for no account", rdir, "c.sock")

	// Close.
	if err := ln.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	closed = true
	for range accepted {
	}
	wantEntries(t, "after Close", rdir)
	if err := ln.Close(); err == nil {
		t.Error("second Close succeeded")
	}

	// Cleanup removes a socket of root that is left.
	ln2, err := cl.Listen(ctx, endpoint, empID)
	if err != nil {
		t.Fatalf("third Listen: %v", err)
	}
	if err := cl.Cleanup(ctx, endpoint); err != nil {
		t.Fatalf("Cleanup: %v", err)
	}
	wantEntries(t, "after Cleanup", rdir)
	if err := ln2.Close(); err != nil {
		t.Errorf("Close after Cleanup: %v", err)
	}

	// A failure undoes the run/ that it made.
	if err := os.Remove(rdir); err != nil {
		t.Fatal(err)
	}
	if _, err := cl.Listen(ctx, endpoint, none); err == nil {
		t.Fatal("Listen for an account that does not exist succeeded")
	}
	wantEntries(t, "after a failed Listen that made run/", rdir)
	if _, err := os.Lstat(rdir); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("run/ is left: %v", err)
	}

	// Cleanup keeps a file that is not a socket of root.
	if err := os.Mkdir(rdir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(endpoint, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := cl.Cleanup(ctx, endpoint); !errors.Is(err, ErrForeign) {
		t.Errorf("Cleanup of a file: %v", err)
	}
	wantEntries(t, "after Cleanup of a file", rdir, "c.sock")
}
