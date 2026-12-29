package darwin

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/blue126/remotecc-client/internal/port"
)

const (
	shPath    = "/bin/sh"
	envPath   = "/usr/bin/env"
	touchPath = "/usr/bin/touch"

	// testGrace is the grace period of the runners in these tests, and
	// bound the time limit that they check.
	testGrace = 100 * time.Millisecond
	bound     = testGrace + 3*time.Second

	helperEnv = "REMOTECC_PROCRUNNER_HELPER"
)

// testRunner returns a runner with the test grace period and the given
// output limit.
func testRunner(limit int) *ProcRunner {
	return &ProcRunner{limit: limit, grace: testGrace}
}

// sh runs a shell script with an empty environment.
func sh(script string, args ...string) port.Cmd {
	return port.Cmd{Path: shPath, Args: append([]string{"-c", script, "sh"}, args...)}
}

// wantFailed checks that a run failed with want and a zero Result.
func wantFailed(t *testing.T, res port.Result, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Errorf("err = %v, want %v", err, want)
	}
	if res.ExitCode != 0 || res.Stdout != nil || res.Stderr != nil {
		t.Errorf("Result = %+v, want the zero value", res)
	}
}

// wantNotStarted checks that the file that the command would have made is
// not there.
func wantNotStarted(t *testing.T, file string) {
	t.Helper()
	if _, err := os.Stat(file); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the command ran: stat %s: %v", file, err)
	}
}

// relativeTouch is a relative path that leads to touch from any working
// directory, so that a runner which followed it would make the file.
func relativeTouch(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	up := strings.Repeat("../", strings.Count(wd, "/")+1)
	return up + strings.TrimPrefix(touchPath, "/")
}

func TestProcRunnerDoneContextStartsNothing(t *testing.T) {
	file := filepath.Join(t.TempDir(), "made")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	// A relative path too: the context comes first.
	for _, path := range []string{touchPath, relativeTouch(t)} {
		res, err := NewProcRunner().Run(ctx, port.Cmd{Path: path, Args: []string{file}})
		if err != context.Canceled {
			t.Errorf("%s: err = %v, want context.Canceled", path, err)
		}
		wantFailed(t, res, err, context.Canceled)
	}
	wantNotStarted(t, file)
}

func TestProcRunnerRelativePathStartsNothing(t *testing.T) {
	file := filepath.Join(t.TempDir(), "made")
	res, err := NewProcRunner().Run(context.Background(), port.Cmd{Path: relativeTouch(t), Args: []string{file}})
	wantFailed(t, res, err, port.ErrRelativePath)
	wantNotStarted(t, file)
}

func TestProcRunnerEnvNULStartsNothing(t *testing.T) {
	file := filepath.Join(t.TempDir(), "made")
	res, err := NewProcRunner().Run(context.Background(), port.Cmd{
		Path: touchPath, Args: []string{file}, Env: []string{"A=1", "B=x\x00y"},
	})
	wantFailed(t, res, err, port.ErrEnvNUL)
	if err != port.ErrEnvNUL {
		t.Errorf("err = %v, want port.ErrEnvNUL itself", err)
	}
	var errno syscall.Errno
	if errors.As(err, &errno) {
		t.Errorf("err has errno %v", errno)
	}
	wantNotStarted(t, file)
}

func TestProcRunnerMissingExecutableKeepsErrno(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing")
	res, err := NewProcRunner().Run(context.Background(), port.Cmd{Path: missing})
	wantFailed(t, res, err, syscall.ENOENT)
	if port.Cause(err) != syscall.ENOENT {
		t.Errorf("Cause = %v", port.Cause(err))
	}
}

func TestProcRunnerEmptyEnv(t *testing.T) {
	t.Setenv("REMOTECC_PROCRUNNER_PARENT", "1")
	for _, env := range [][]string{nil, {}} {
		res, err := NewProcRunner().Run(context.Background(), port.Cmd{Path: envPath, Env: env})
		if err != nil || res.ExitCode != 0 || len(res.Stdout) != 0 {
			t.Errorf("env %#v: %+v, %v; want no variables", env, res, err)
		}
	}
	res, err := NewProcRunner().Run(context.Background(), port.Cmd{Path: envPath, Env: []string{"A=1"}})
	if err != nil || string(res.Stdout) != "A=1\n" {
		t.Errorf("explicit env: %q, %v", res.Stdout, err)
	}
}

func TestProcRunnerInheritedEnvIsOverridden(t *testing.T) {
	t.Setenv("REMOTECC_PROCRUNNER_KEEP", "parent")
	t.Setenv("REMOTECC_PROCRUNNER_OVER", "parent")
	res, err := NewProcRunner().Run(context.Background(), port.Cmd{
		Path: envPath, Env: []string{"REMOTECC_PROCRUNNER_OVER=child"}, InheritEnv: true,
	})
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("%+v, %v", res, err)
	}
	lines := strings.Split(string(res.Stdout), "\n")
	if !slices.Contains(lines, "REMOTECC_PROCRUNNER_KEEP=parent") {
		t.Error("the parent environment is not inherited")
	}
	var over []string
	for _, l := range lines {
		if strings.HasPrefix(l, "REMOTECC_PROCRUNNER_OVER=") {
			over = append(over, l)
		}
	}
	if !slices.Equal(over, []string{"REMOTECC_PROCRUNNER_OVER=child"}) {
		t.Errorf("overridden variable: %q", over)
	}
}

// TestProcRunnerStdinAndWorkingDirectory points stdin of the test process
// at a pipe that nobody closes: a child that inherited it would wait.
// Not parallel: it changes fd 0 of the process.
func TestProcRunnerStdinAndWorkingDirectory(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	saved, err := syscall.Dup(0)
	if err != nil {
		t.Fatal(err)
	}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Dup2(int(r.Fd()), 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = syscall.Dup2(saved, 0)
		_ = syscall.Close(saved)
		_ = r.Close()
		_ = w.Close()
	})
	ctx, cancel := context.WithTimeout(context.Background(), bound)
	defer cancel()
	start := time.Now()
	res, err := NewProcRunner().Run(ctx, sh(`/bin/cat; /bin/pwd -P`))
	want, _ := filepath.EvalSymlinks(wd)
	if err != nil || res.ExitCode != 0 || string(res.Stdout) != want+"\n" {
		t.Errorf("%q, %v; want %q", res.Stdout, err, want)
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("cat took %v: stdin is not the null device", d)
	}
}

func TestProcRunnerExitCode(t *testing.T) {
	res, err := NewProcRunner().Run(context.Background(), sh(`printf out; printf err >&2; exit 3`))
	if err != nil || res.ExitCode != 3 || string(res.Stdout) != "out" || string(res.Stderr) != "err" {
		t.Errorf("%+v, %v", res, err)
	}
	res, err = NewProcRunner().Run(context.Background(), sh(`printf ok`))
	if err != nil || res.ExitCode != 0 || string(res.Stdout) != "ok" {
		t.Errorf("%+v, %v", res, err)
	}
}

func TestProcRunnerKilledBySignal(t *testing.T) {
	res, err := NewProcRunner().Run(context.Background(), sh(`printf before; kill -9 $$`))
	if err != nil || res.ExitCode != -1 || string(res.Stdout) != "before" {
		t.Errorf("%+v, %v", res, err)
	}
}

func TestProcRunnerOutputAtLimit(t *testing.T) {
	res, err := testRunner(16).Run(context.Background(), sh(`printf 0123456789abcdef; printf 0123456789ABCDEF >&2`))
	if err != nil || res.ExitCode != 0 || string(res.Stdout) != "0123456789abcdef" || string(res.Stderr) != "0123456789ABCDEF" {
		t.Errorf("%+v, %v", res, err)
	}
	// The default limit, exactly.
	res, err = NewProcRunner().Run(context.Background(), sh(`/usr/bin/head -c 1048576 /dev/zero`))
	if err != nil || len(res.Stdout) != defaultOutputLimit {
		t.Errorf("%d bytes, %v", len(res.Stdout), err)
	}
}

func TestProcRunnerOutputOverLimit(t *testing.T) {
	for name, script := range map[string]string{
		"stdout":         `printf 0123456789abcdefX`,
		"stderr":         `printf 0123456789abcdefX >&2`,
		"exit code":      `printf 0123456789abcdefX; exit 3`,
		"endless stdout": `exec /usr/bin/yes 0123456789abcdefX`,
		"endless stderr": `/usr/bin/yes 0123456789abcdefX >&2`,
	} {
		t.Run(name, func(t *testing.T) {
			start := time.Now()
			res, err := testRunner(16).Run(context.Background(), sh(script))
			wantFailed(t, res, err, port.ErrOutputLimit)
			if err != nil && strings.Contains(err.Error(), "0123") {
				t.Errorf("the error holds the output: %v", err)
			}
			if d := time.Since(start); d > bound {
				t.Errorf("took %v", d)
			}
		})
	}
	// Over the default limit by one byte.
	res, err := NewProcRunner().Run(context.Background(), sh(`/usr/bin/head -c 1048577 /dev/zero >&2`))
	wantFailed(t, res, err, port.ErrOutputLimit)
}

// readPID waits for a process to write its pid to file.
func readPID(t *testing.T, file string) int {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		data, err := os.ReadFile(file)
		if s := strings.TrimSpace(string(data)); err == nil && strings.HasSuffix(string(data), "\n") && s != "" {
			pid, err := strconv.Atoi(s)
			if err != nil || pid <= 1 {
				t.Fatalf("pid file %q", data)
			}
			return pid
		}
		if time.Now().After(deadline) {
			t.Fatalf("no pid in %s", file)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// waitProcessGone polls until pid is no more.
func waitProcessGone(t *testing.T, pid int) {
	t.Helper()
	deadline := time.Now().Add(bound)
	for {
		err := syscall.Kill(pid, 0)
		if errors.Is(err, syscall.ESRCH) {
			return
		}
		if time.Now().After(deadline) {
			_ = syscall.Kill(pid, syscall.SIGKILL)
			t.Fatalf("process %d still there: kill 0 = %v", pid, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestProcRunnerDescendantHoldsOutput(t *testing.T) {
	for name, script := range map[string]string{
		"stdout, exit 0": `/bin/sleep 60 & echo $! > "$1"; exit 0`,
		"stderr, exit 3": `/bin/sleep 60 >/dev/null & echo $! > "$1"; exit 3`,
	} {
		t.Run(name, func(t *testing.T) {
			file := filepath.Join(t.TempDir(), "pid")
			start := time.Now()
			res, err := testRunner(0).Run(context.Background(), sh(script, file))
			d := time.Since(start)
			wantFailed(t, res, err, port.ErrOutputIncomplete)
			if d < testGrace || d > bound {
				t.Errorf("returned after %v", d)
			}
			waitProcessGone(t, readPID(t, file))
		})
	}
}

func TestProcRunnerCancelKillsGroup(t *testing.T) {
	for name, script := range map[string]string{
		"descendant holds the output": `trap "" TERM; /bin/sleep 60 & echo $! > "$1"; wait`,
		"descendant without output":   `trap "" TERM; /bin/sleep 60 >/dev/null 2>&1 & echo $! > "$1"; wait`,
	} {
		t.Run(name, func(t *testing.T) {
			file := filepath.Join(t.TempDir(), "pid")
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			type outcome struct {
				res port.Result
				err error
			}
			done := make(chan outcome, 1)
			go func() {
				res, err := testRunner(0).Run(ctx, sh(script, file))
				done <- outcome{res, err}
			}()
			pid := readPID(t, file)
			start := time.Now()
			cancel()
			select {
			case o := <-done:
				if o.err != context.Canceled {
					t.Errorf("err = %v, want context.Canceled", o.err)
				}
				wantFailed(t, o.res, o.err, context.Canceled)
			case <-time.After(bound):
				t.Fatal("Run did not return in time")
			}
			if d := time.Since(start); d > bound {
				t.Errorf("returned after %v", d)
			}
			waitProcessGone(t, pid)
		})
	}
}

func TestProcRunnerDeadline(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	res, err := testRunner(0).Run(ctx, port.Cmd{Path: "/bin/sleep", Args: []string{"60"}})
	wantFailed(t, res, err, context.DeadlineExceeded)
	if d := time.Since(start); d > bound {
		t.Errorf("returned after %v", d)
	}
}

// TestProcRunnerCancelDuringGrace cancels ctx while Run waits for a
// descendant to close the output after the child exited: the context error
// counts before the output error.
func TestProcRunnerCancelDuringGrace(t *testing.T) {
	file := filepath.Join(t.TempDir(), "pid")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runner := &ProcRunner{grace: 30 * time.Second}
	done := make(chan error, 1)
	go func() {
		res, err := runner.Run(ctx, sh(`/bin/sleep 60 & echo $! > "$1"; exit 0`, file))
		if err == nil {
			t.Errorf("Result = %+v", res)
		}
		done <- err
	}()
	pid := readPID(t, file)
	time.Sleep(300 * time.Millisecond) // the child exits right after the pid
	start := time.Now()
	cancel()
	select {
	case err := <-done:
		if err != context.Canceled {
			t.Errorf("err = %v, want context.Canceled", err)
		}
	case <-time.After(bound):
		t.Fatal("Run did not return in time")
	}
	if d := time.Since(start); d > bound {
		t.Errorf("returned after %v", d)
	}
	waitProcessGone(t, pid)
}

func TestKillGroupTreatsGoneAsDone(t *testing.T) {
	var got error
	for range 3 {
		res, err := NewProcRunner().Run(context.Background(), sh(`echo $$`))
		if err != nil {
			t.Fatal(err)
		}
		pid, err := strconv.Atoi(strings.TrimSpace(string(res.Stdout)))
		if err != nil {
			t.Fatal(err)
		}
		// The child is reaped and its group is empty. On a busy Mac a process
		// of the system can have the number already: then once more.
		if got = killGroup(pid); got != syscall.EPERM {
			break
		}
	}
	if got != os.ErrProcessDone {
		t.Errorf("killGroup = %v, want os.ErrProcessDone", got)
	}
}

// TestProcRunnerCancelWhenGroupIsGone has the group kill find nothing, as
// with ESRCH: Run still kills the child and returns the context error.
func TestProcRunnerCancelWhenGroupIsGone(t *testing.T) {
	runner := &ProcRunner{grace: testGrace, kill: func(int) error { return os.ErrProcessDone }}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	res, err := runner.Run(ctx, port.Cmd{Path: "/bin/sleep", Args: []string{"60"}})
	wantFailed(t, res, err, context.DeadlineExceeded)
	if d := time.Since(start); d > bound {
		t.Errorf("returned after %v", d)
	}
}

// TestProcRunnerNoGroupKillAfterReap counts group kills whose pid is no
// longer an unreaped child (kill(pid, 0) reports ESRCH for a reaped
// process but not for a zombie), and kills after Run returned.
func TestProcRunnerNoGroupKillAfterReap(t *testing.T) {
	var mu sync.Mutex
	var calls, late int
	returned := false
	runner := &ProcRunner{limit: 16, grace: testGrace, kill: func(pgid int) error {
		mu.Lock()
		defer mu.Unlock()
		calls++
		if returned || errors.Is(syscall.Kill(pgid, 0), syscall.ESRCH) {
			late++
		}
		return killGroup(pgid)
	}}
	run := func(ctx context.Context, cmd port.Cmd) {
		_, _ = runner.Run(ctx, cmd)
		mu.Lock()
		returned = true
		mu.Unlock()
		time.Sleep(20 * time.Millisecond) // room for a late os/exec Cancel
		mu.Lock()
		returned = false
		mu.Unlock()
	}
	dir := t.TempDir()
	run(context.Background(), sh(`/bin/sleep 60 & echo $! > "$1"; exit 0`, filepath.Join(dir, "a")))
	waitProcessGone(t, readPID(t, filepath.Join(dir, "a")))
	run(context.Background(), sh(`exec /usr/bin/yes`))
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	run(ctx, port.Cmd{Path: "/bin/sleep", Args: []string{"60"}})
	cancel()
	// ctx ends about when the child exits.
	for i := range 30 {
		ctx, cancel := context.WithTimeout(context.Background(), time.Duration(i)*time.Millisecond)
		run(ctx, sh(`exit 0`))
		cancel()
	}
	mu.Lock()
	defer mu.Unlock()
	if calls == 0 {
		t.Fatal("no group kill at all")
	}
	if late != 0 {
		t.Errorf("%d of %d group kills came after the reap", late, calls)
	}
}

// TestProcRunnerReadErrorIsKept makes reading stdout fail: the result is
// ErrOutputIncomplete with the read error in its chain.
func TestProcRunnerReadErrorIsKept(t *testing.T) {
	first := true
	runner := &ProcRunner{grace: testGrace, pipe: func() (*os.File, *os.File, error) {
		if !first {
			return os.Pipe()
		}
		first = false
		r, err := os.Open(t.TempDir()) // reading a directory fails
		if err != nil {
			return nil, nil, err
		}
		w, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
		if err != nil {
			_ = r.Close()
			return nil, nil, err
		}
		return r, w, nil
	}}
	res, err := runner.Run(context.Background(), sh(`printf out`))
	wantFailed(t, res, err, port.ErrOutputIncomplete)
	var errno syscall.Errno
	if !errors.As(err, &errno) || errno != syscall.EISDIR {
		t.Errorf("err = %v, want EISDIR in its chain", err)
	}
}

// TestProcRunnerSetsidDescendant has a descendant leave the process group
// and hold stdout: it is not killed, but Run returns in time.
func TestProcRunnerSetsidDescendant(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "pid")
	cmd := sh(`"$1" -test.run='^TestProcRunnerHelperProcess$' "$2" & while [ ! -s "$2" ]; do /bin/sleep 0.05; done; exit 0`, exe, file)
	cmd.Env = []string{helperEnv + "=setsid"}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	start := time.Now()
	res, err := testRunner(0).Run(ctx, cmd)
	d := time.Since(start)
	pid := readPID(t, file)
	t.Cleanup(func() { _ = syscall.Kill(pid, syscall.SIGKILL) })
	wantFailed(t, res, err, port.ErrOutputIncomplete)
	if d > bound {
		t.Errorf("returned after %v", d)
	}
	if err := syscall.Kill(pid, 0); err != nil {
		t.Logf("the descendant is gone too: %v", err)
	}
	_ = syscall.Kill(pid, syscall.SIGKILL)
	waitProcessGone(t, pid)
}

// TestProcRunnerHelperProcess is the descendant of
// TestProcRunnerSetsidDescendant: it leaves the process group, writes its
// pid to the file named by its last argument and sleeps.
func TestProcRunnerHelperProcess(t *testing.T) {
	if os.Getenv(helperEnv) != "setsid" {
		t.Skip("runs as the descendant of TestProcRunnerSetsidDescendant")
	}
	if _, err := syscall.Setsid(); err != nil {
		os.Exit(2)
	}
	file := os.Args[len(os.Args)-1]
	if err := os.WriteFile(file, []byte(strconv.Itoa(os.Getpid())+"\n"), 0o600); err != nil {
		os.Exit(2)
	}
	time.Sleep(60 * time.Second)
	os.Exit(0)
}
