package darwin

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/blue126/remotecc-client/internal/port"
)

// lockHolderEnv names the lock file that TestLockHolderProcess holds.
const lockHolderEnv = "REMOTECC_TEST_LOCK_HOLDER"

func lockPath(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "daemon.lock")
}

// wantLockFile checks that path is a regular file with mode 0600.
func wantLockFile(t *testing.T, path string) {
	t.Helper()
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if !fi.Mode().IsRegular() || fi.Mode().Perm() != 0o600 {
		t.Fatalf("lock file mode = %v", fi.Mode())
	}
}

// openFDs counts the open descriptors of this process.
func openFDs(t *testing.T) int {
	t.Helper()
	ents, err := os.ReadDir("/dev/fd")
	if err != nil {
		t.Fatal(err)
	}
	return len(ents)
}

// acquireFails runs Acquire on path, which must fail, and checks that it
// closed what it opened.
func acquireFails(t *testing.T, path string) (func(), error) {
	t.Helper()
	before := openFDs(t)
	r, err := NewInstanceLock(path).Acquire()
	if err != nil {
		if after := openFDs(t); after != before {
			t.Errorf("%d open descriptors after a failed Acquire, %d before", after, before)
		}
	}
	return r, err
}

// notHeld checks that err is an error of Acquire other than ErrHeld.
func notHeld(t *testing.T, release func(), err error, want error) {
	t.Helper()
	if release != nil {
		release()
		t.Fatalf("Acquire succeeded")
	}
	if err == nil || errors.Is(err, port.ErrInstanceHeld) || !errors.Is(err, want) {
		t.Fatalf("err = %v, want %v and not ErrInstanceHeld", err, want)
	}
}

func TestInstanceLockAcquireAgain(t *testing.T) {
	path := lockPath(t)
	l := NewInstanceLock(path)
	release, err := l.Acquire()
	if err != nil {
		t.Fatal(err)
	}
	wantLockFile(t, path)
	release()
	release() // again: no effect
	wantLockFile(t, path)

	release, err = l.Acquire()
	if err != nil {
		t.Fatalf("Acquire after release: %v", err)
	}
	release()
	wantLockFile(t, path)
}

func TestInstanceLockHeldInProcess(t *testing.T) {
	path := lockPath(t)
	release, err := NewInstanceLock(path).Acquire()
	if err != nil {
		t.Fatal(err)
	}
	other := NewInstanceLock(path)
	r2, err := other.Acquire()
	if r2 != nil || !errors.Is(err, port.ErrInstanceHeld) || err != ErrHeld {
		t.Fatalf("second Acquire = %v, %v", r2 != nil, err)
	}
	// The error wraps nothing else.
	var errno syscall.Errno
	if errors.As(err, &errno) {
		t.Errorf("ErrHeld carries %v", errno)
	}
	release()
	r2, err = other.Acquire()
	if err != nil {
		t.Fatalf("Acquire after release: %v", err)
	}
	r2()
}

func TestInstanceLockHeldByChild(t *testing.T) {
	path := lockPath(t)
	cmd := exec.Command(os.Args[0], "-test.run=^TestLockHolderProcess$", "-test.count=1", "-test.timeout=5m")
	cmd.Env = append(os.Environ(), lockHolderEnv+"="+path)
	cmd.Stderr = os.Stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	// The child exits when this pipe closes, also when this process dies
	// without running its defers.
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = stdin.Close(); _ = cmd.Process.Kill(); _ = cmd.Wait() }()

	held := make(chan bool, 1)
	go func() {
		sc := bufio.NewScanner(stdout)
		for sc.Scan() {
			if sc.Text() == "held" {
				held <- true
				return
			}
		}
		held <- false
	}()
	select {
	case ok := <-held:
		if !ok {
			t.Fatal("the child did not take the lock")
		}
	case <-time.After(60 * time.Second):
		t.Fatal("the child did not take the lock in time")
	}

	l := NewInstanceLock(path)
	if r, err := l.Acquire(); r != nil || !errors.Is(err, port.ErrInstanceHeld) {
		t.Fatalf("Acquire while the child holds it = %v, %v", r != nil, err)
	}
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = cmd.Wait()

	// The kernel frees the lock when the process is gone.
	deadline := time.Now().Add(5 * time.Second)
	for {
		r, err := l.Acquire()
		if err == nil {
			r()
			break
		}
		if !errors.Is(err, port.ErrInstanceHeld) || time.Now().After(deadline) {
			t.Fatalf("Acquire after the kill: %v", err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	wantLockFile(t, path)
}

// TestLockHolderProcess is the child of TestInstanceLockHeldByChild: it
// takes the lock, says so, and holds it until it is killed or its stdin
// reaches EOF. Run alone, it does
// nothing.
func TestLockHolderProcess(t *testing.T) {
	path := os.Getenv(lockHolderEnv)
	if path == "" {
		return
	}
	if _, err := NewInstanceLock(path).Acquire(); err != nil {
		t.Fatal(err)
	}
	fmt.Println("held")
	_, _ = io.Copy(io.Discard, os.Stdin) // until killed or EOF
	os.Exit(0)
}

func TestInstanceLockNotInherited(t *testing.T) {
	path := lockPath(t)
	l := NewInstanceLock(path)
	release, err := l.Acquire()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("/bin/sleep", "30")
	if err := cmd.Start(); err != nil {
		release()
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	release()
	// The child is alive and must not hold a copy of the descriptor.
	r, err := l.Acquire()
	if err != nil {
		t.Fatalf("Acquire while a child started under the lock lives: %v", err)
	}
	r()
}

func TestInstanceLockRefusesFIFO(t *testing.T) {
	path := lockPath(t)
	if err := unix.Mkfifo(path, 0o600); err != nil {
		t.Fatal(err)
	}
	r, err := acquireFails(t, path)
	notHeld(t, r, err, ErrLockFile)
}

func TestInstanceLockRefusesSymlink(t *testing.T) {
	dir := t.TempDir()
	path, target := filepath.Join(dir, "daemon.lock"), filepath.Join(dir, "target")
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
	r, err := acquireFails(t, path)
	notHeld(t, r, err, ErrLockOpen)
	if !errors.Is(err, syscall.ELOOP) {
		t.Errorf("err = %v, want ELOOP", err)
	}
	if _, err := os.Lstat(target); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the target of the link was made: %v", err)
	}
}

func TestInstanceLockRefusesDirectory(t *testing.T) {
	path := lockPath(t)
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	r, err := acquireFails(t, path)
	notHeld(t, r, err, ErrLockOpen)
	var errno syscall.Errno
	if !errors.As(err, &errno) {
		t.Errorf("err = %v has no errno", err)
	}
}

func TestInstanceLockRefusesMode(t *testing.T) {
	for _, mode := range []fs.FileMode{0o644, 0o640, 0o602, 0o610} {
		path := lockPath(t)
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		r, err := acquireFails(t, path)
		notHeld(t, r, err, ErrLockFile)
		if fi, err := os.Lstat(path); err != nil || fi.Mode().Perm() != mode {
			t.Errorf("%v: the lock file was changed: %v, %v", mode, fi.Mode(), err)
		}
	}
}

func TestInstanceLockRefusesOwner(t *testing.T) {
	saved := lockFstat
	defer func() { lockFstat = saved }()
	lockFstat = func(fd int, st *unix.Stat_t) error {
		err := saved(fd, st)
		st.Uid++
		return err
	}
	r, err := acquireFails(t, lockPath(t))
	notHeld(t, r, err, ErrLockFile)
}

func TestInstanceLockFstatFails(t *testing.T) {
	saved := lockFstat
	defer func() { lockFstat = saved }()
	lockFstat = func(int, *unix.Stat_t) error { return unix.EIO }
	r, err := acquireFails(t, lockPath(t))
	notHeld(t, r, err, ErrLockOpen)
	if !errors.Is(err, syscall.EIO) {
		t.Errorf("err = %v, want EIO", err)
	}
}

func TestInstanceLockFlock(t *testing.T) {
	saved := lockFlock
	defer func() { lockFlock = saved }()

	// EINTR is retried.
	calls := 0
	lockFlock = func(fd, how int) error {
		calls++
		if calls < 3 {
			return unix.EINTR
		}
		return saved(fd, how)
	}
	path := lockPath(t)
	r, err := NewInstanceLock(path).Acquire()
	if err != nil || calls != 3 {
		t.Fatalf("Acquire after EINTR = %v after %d calls", err, calls)
	}
	// The lock is real.
	lockFlock = saved
	if r2, err := acquireFails(t, path); r2 != nil || !errors.Is(err, port.ErrInstanceHeld) {
		t.Fatalf("second Acquire = %v, %v", r2 != nil, err)
	}
	r()

	// Another failure keeps its errno and is not ErrInstanceHeld.
	lockFlock = func(int, int) error { return unix.ENOLCK }
	r, err = acquireFails(t, path)
	notHeld(t, r, err, ErrLock)
	if !errors.Is(err, syscall.ENOLCK) {
		t.Errorf("err = %v, want ENOLCK", err)
	}
	lockFlock = saved
	if r, err := NewInstanceLock(path).Acquire(); err != nil {
		t.Fatalf("Acquire after a failure: %v", err)
	} else {
		r()
	}
}
