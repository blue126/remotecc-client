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

// interactive returns sh(script, args...) as an interactive command.
func interactive(script string, args ...string) port.Cmd {
	c := sh(script, args...)
	c.Interactive = true
	return c
}

// withStdio replaces os.Stdin and os.Stdout for the rest of the test with a
// file that holds input and an empty file, whose path it returns.
func withStdio(t *testing.T, input string) string {
	t.Helper()
	dir := t.TempDir()
	in := filepath.Join(dir, "in")
	out := filepath.Join(dir, "out")
	if err := os.WriteFile(in, []byte(input), 0o600); err != nil {
		t.Fatal(err)
	}
	inF, err := os.Open(in)
	if err != nil {
		t.Fatal(err)
	}
	outF, err := os.Create(out)
	if err != nil {
		t.Fatal(err)
	}
	stdin, stdout := os.Stdin, os.Stdout
	os.Stdin, os.Stdout = inF, outF
	t.Cleanup(func() {
		os.Stdin, os.Stdout = stdin, stdout
		_ = inF.Close()
		_ = outF.Close()
	})
	return out
}

func TestProcRunnerInteractiveSharesTheStandardStreams(t *testing.T) {
	out := withStdio(t, "typed by the employee\n")
	res, err := NewProcRunner().Run(context.Background(), interactive("/bin/cat; echo done; exit 3"))
	if err != nil {
		t.Fatal(err)
	}
	// The output went to the terminal, uncaptured.
	if res.ExitCode != 3 || res.Stdout != nil || res.Stderr != nil {
		t.Errorf("Result = %+v", res)
	}
	got, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "typed by the employee\ndone\n" {
		t.Errorf("stdout of the child = %q", got)
	}
}

func TestProcRunnerInteractiveHasNoOutputLimit(t *testing.T) {
	out := withStdio(t, "")
	// More than the limit of a captured run.
	res, err := testRunner(16).Run(context.Background(), interactive("/usr/bin/head -c 4096 /dev/zero"))
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("%+v, %v", res, err)
	}
	if fi, err := os.Stat(out); err != nil || fi.Size() != 4096 {
		t.Errorf("stdout of the child: %v, %v", fi, err)
	}
}

func TestProcRunnerInteractiveStaysInTheProcessGroup(t *testing.T) {
	file := filepath.Join(t.TempDir(), "pgid")
	res, err := NewProcRunner().Run(context.Background(), interactive(`/bin/ps -o pgid= -p $$ > "$1"`, file))
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("%+v, %v", res, err)
	}
	got, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if pgid, err := strconv.Atoi(strings.TrimSpace(string(got))); err != nil || pgid != syscall.Getpgrp() {
		t.Errorf("process group of the child = %q, of the parent %d", got, syscall.Getpgrp())
	}
}

func TestProcRunnerInteractiveEnvironment(t *testing.T) {
	out := withStdio(t, "")
	t.Setenv("REMOTECC_PARENT_ONLY", "leaked")
	c := port.Cmd{Path: envPath, Env: []string{"A=1", "LANG=C.UTF-8"}, Interactive: true}
	if res, err := NewProcRunner().Run(context.Background(), c); err != nil || res.ExitCode != 0 {
		t.Fatalf("%+v, %v", res, err)
	}
	got, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "A=1\nLANG=C.UTF-8\n" {
		t.Errorf("environment of the child = %q", got)
	}
}

func TestProcRunnerInteractiveLeavesSIGINTToTheChild(t *testing.T) {
	// The parent survives a SIGINT while the child runs.
	res, err := NewProcRunner().Run(context.Background(), interactive("kill -INT $PPID; sleep 0.3; exit 5"))
	if err != nil || res.ExitCode != 5 {
		t.Fatalf("%+v, %v", res, err)
	}
	// The child has the default handling: SIGINT ends it.
	res, err = NewProcRunner().Run(context.Background(), interactive("kill -INT $$; exit 0"))
	if err != nil || res.ExitCode != -1 {
		t.Errorf("child after SIGINT: %+v, %v", res, err)
	}
}

func TestProcRunnerInteractiveCancel(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	res, err := NewProcRunner().Run(ctx, interactive("exec sleep 10"))
	wantFailed(t, res, err, context.DeadlineExceeded)
	if d := time.Since(start); d > bound {
		t.Errorf("took %v", d)
	}
}

func TestProcRunnerInteractiveRefusesStdin(t *testing.T) {
	file := filepath.Join(t.TempDir(), "ran")
	c := port.Cmd{Path: touchPath, Args: []string{file}, Stdin: []byte("x"), Interactive: true}
	res, err := NewProcRunner().Run(context.Background(), c)
	wantFailed(t, res, err, port.ErrInteractiveStdin)
	wantNotStarted(t, file)
	if !errors.Is(c.Validate(), port.ErrInteractiveStdin) {
		t.Error("Validate accepts it")
	}
}
