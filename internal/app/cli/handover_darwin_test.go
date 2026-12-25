package cli

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/blue126/remotecc-client/internal/core/paths"
	"github.com/blue126/remotecc-client/internal/platform/darwin"
)

// handoverRootVar holds the install directory for TestHandOverProcess.
const handoverRootVar = "REMOTECC_TEST_HANDOVER_ROOT"

// TestHandOverProcess is the older copy of TestHandOverReplacesTheProcess, in
// a process of its own: its installation is described by the fake, as root
// would own a real one, while the program in it is a real file.
func TestHandOverProcess(t *testing.T) {
	root := os.Getenv(handoverRootVar)
	if root == "" {
		t.Skip("run by TestHandOverReplacesTheProcess")
	}
	d := newHandoverCase(t, root, "1.2.0").deps()
	d.Roots, d.Exec = paths.Roots{Program: root, Data: root}, darwin.Exec
	HandOver([]string{"install", "a b", ""}, d)
	t.Fatal("still the older copy")
}

// R6: the installed program really takes the place of the older copy, with
// the arguments, SUDO_UID, the standard streams and the exit code.
func TestHandOverReplacesTheProcess(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "versions", "1.2.0")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	script := `#!/bin/sh
printf '[%s]' "$@" "$SUDO_UID" "$(cat)" "$$"
printf err >&2
exit 7
`
	if err := os.WriteFile(filepath.Join(dir, "remotecc"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "-test.run=^TestHandOverProcess$")
	cmd.Env = append(os.Environ(), handoverRootVar+"="+root, "SUDO_UID=501")
	cmd.Stdin = strings.NewReader("typed")
	var stdout, stderr strings.Builder
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err = cmd.Run()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 7 {
		t.Errorf("run: %v, want exit code 7", err)
	}
	want := "[install][a b][][501][typed][" + strconv.Itoa(cmd.Process.Pid) + "]"
	if stdout.String() != want || stderr.String() != "err" {
		t.Errorf("stdout %q, want %q; stderr %q", stdout.String(), want, stderr.String())
	}
}
