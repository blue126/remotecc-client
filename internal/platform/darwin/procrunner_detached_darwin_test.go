package darwin

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/blue126/remotecc-client/internal/port"
)

// detached returns sh(script, args...) as a detached command.
func detached(script string, args ...string) port.Cmd {
	c := sh(script, args...)
	c.Detached = true
	return c
}

// detachedPID waits up to bound for file to hold a pid and returns it.
func detachedPID(t *testing.T, file string) int {
	t.Helper()
	deadline := time.Now().Add(bound)
	for {
		data, err := os.ReadFile(file)
		if err == nil {
			if pid, err := strconv.Atoi(strings.TrimSpace(string(data))); err == nil && pid > 1 {
				return pid
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("no pid in %s: %v", file, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// alive reports whether pid runs, and kills it at the end of the test.
func detachedAlive(t *testing.T, pid int) bool {
	t.Helper()
	t.Cleanup(func() { _ = syscall.Kill(pid, syscall.SIGKILL) })
	return syscall.Kill(pid, 0) == nil
}

// A descendant that keeps the output open neither holds the run up nor is
// killed: the run returns when the child exits, with its exit code.
func TestProcRunnerDetachedLeavesDescendants(t *testing.T) {
	file := filepath.Join(t.TempDir(), "pid")
	start := time.Now()
	res, err := testRunner(16).Run(context.Background(), detached(`/bin/sleep 30 & echo $! > "$1"; echo printed; exit 4`, file))
	if err != nil || res.ExitCode != 4 || res.Stdout != nil || res.Stderr != nil {
		t.Fatalf("%+v, %v", res, err)
	}
	if d := time.Since(start); d > bound {
		t.Errorf("took %v", d)
	}
	// Past the grace period of a captured run, the descendant still runs.
	time.Sleep(2 * testGrace)
	if !detachedAlive(t, detachedPID(t, file)) {
		t.Error("the descendant was killed")
	}
}

// When ctx is done the child alone is killed: what it started survives.
func TestProcRunnerDetachedCancelKillsTheChildAlone(t *testing.T) {
	file := filepath.Join(t.TempDir(), "pid")
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	res, err := NewProcRunner().Run(ctx, detached(`/bin/sleep 30 & echo $! > "$1"; exec /bin/sleep 10`, file))
	wantFailed(t, res, err, context.DeadlineExceeded)
	if d := time.Since(start); d > bound {
		t.Errorf("took %v", d)
	}
	if !detachedAlive(t, detachedPID(t, file)) {
		t.Error("the descendant was killed with the child")
	}
}

// The child reads the null device and gets exactly Env.
func TestProcRunnerDetachedNullInputAndEnvironment(t *testing.T) {
	file := filepath.Join(t.TempDir(), "out")
	t.Setenv("REMOTECC_PARENT_ONLY", "leaked")
	c := detached(`/bin/cat > "$1"; /usr/bin/env >> "$1"`, file)
	c.Env = []string{"A=1"}
	if res, err := NewProcRunner().Run(context.Background(), c); err != nil || res.ExitCode != 0 {
		t.Fatalf("%+v, %v", res, err)
	}
	got, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	// sh adds PWD and the like of its own; the parent's variable must not
	// be there, A must.
	if !strings.Contains(string(got), "A=1\n") || strings.Contains(string(got), "REMOTECC_PARENT_ONLY") {
		t.Errorf("child saw %q", got)
	}
}

// The child runs in a process group of its own.
func TestProcRunnerDetachedOwnProcessGroup(t *testing.T) {
	file := filepath.Join(t.TempDir(), "pgid")
	res, err := NewProcRunner().Run(context.Background(), detached(`/bin/ps -o pgid= -p $$ > "$1"`, file))
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("%+v, %v", res, err)
	}
	got, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if pgid, err := strconv.Atoi(strings.TrimSpace(string(got))); err != nil || pgid == syscall.Getpgrp() {
		t.Errorf("process group of the child = %q, of the parent %d", got, syscall.Getpgrp())
	}
}

func TestProcRunnerDetachedRefusesIO(t *testing.T) {
	file := filepath.Join(t.TempDir(), "ran")
	for name, c := range map[string]port.Cmd{
		"stdin":       {Path: touchPath, Args: []string{file}, Stdin: []byte("x"), Detached: true},
		"interactive": {Path: touchPath, Args: []string{file}, Interactive: true, Detached: true},
	} {
		res, err := NewProcRunner().Run(context.Background(), c)
		wantFailed(t, res, err, port.ErrDetachedIO)
		wantNotStarted(t, file)
		if !errors.Is(c.Validate(), port.ErrDetachedIO) {
			t.Errorf("%s: Validate accepts it", name)
		}
	}
}
