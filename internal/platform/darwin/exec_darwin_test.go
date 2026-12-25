package darwin

import (
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
)

// execVar makes TestExecProcess replace itself.
const execVar = "REMOTECC_TEST_EXEC"

// TestExecProcess is the process that TestExecReplacesTheProcess replaces.
func TestExecProcess(t *testing.T) {
	if os.Getenv(execVar) == "" {
		t.Skip("run by TestExecReplacesTheProcess")
	}
	err := Exec("/bin/sh", []string{"sh", "-c", `printf '[%s]' "$$" "$SUDO_UID" "$ONLY_PARENT" "$@"; exit 7`, "x", "a b", ""},
		[]string{"SUDO_UID=501"})
	t.Fatalf("not replaced: %v", err)
}

func TestExecReplacesTheProcess(t *testing.T) {
	cmd := exec.Command(os.Args[0], "-test.run=^TestExecProcess$")
	cmd.Env = append(os.Environ(), execVar+"=1", "ONLY_PARENT=1")
	out, err := cmd.Output()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 7 {
		t.Errorf("run: %v, want exit code 7", err)
	}
	if want := "[" + strconv.Itoa(cmd.Process.Pid) + "][501][][a b][]"; string(out) != want {
		t.Errorf("printed %q, want %q", out, want)
	}
}

// Exec returns when it cannot execute the program.
func TestExecFails(t *testing.T) {
	dir := t.TempDir()
	plain := filepath.Join(dir, "plain")
	if err := os.WriteFile(plain, []byte("#!/bin/sh\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for p, want := range map[string]error{
		filepath.Join(dir, "none"): fs.ErrNotExist,
		plain:                      fs.ErrPermission,
		"bin/sh":                   nil, // relative
	} {
		if err := Exec(p, []string{p}, nil); err == nil || want != nil && !errors.Is(err, want) {
			t.Errorf("Exec(%q) = %v", p, err)
		}
	}
}
