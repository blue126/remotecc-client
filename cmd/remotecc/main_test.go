package main

import (
	"bytes"
	"encoding/json"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/blue126/remotecc-client/internal/buildinfo"
)

// singleJSONLine asserts out is exactly one newline-terminated JSON object
// and returns it decoded.
func singleJSONLine(t *testing.T, out string) map[string]any {
	t.Helper()
	if !strings.HasSuffix(out, "\n") || strings.Count(out, "\n") != 1 {
		t.Fatalf("stdout is not exactly one line: %q", out)
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(out), &m); err != nil {
		t.Fatalf("stdout is not JSON: %v: %q", err, out)
	}
	return m
}

func TestVersionDefault(t *testing.T) {
	if buildinfo.Version != buildinfo.DevVersion || !buildinfo.IsDev() {
		t.Fatalf("test binary has injected version %q", buildinfo.Version)
	}
	var stdout, stderr bytes.Buffer
	code := run([]string{"version"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0", code)
	}
	const want = `{"schema_version":1,"code":"OK","version":"0.0.0-dev"}` + "\n"
	if stdout.String() != want {
		t.Fatalf("stdout = %q, want %q", stdout.String(), want)
	}
	if stderr.Len() != 0 {
		t.Errorf("stderr = %q, want empty", stderr.String())
	}
}

func TestInvalidArguments(t *testing.T) {
	cases := map[string][]string{
		"unknown command":    {"nope"},
		"missing command":    nil,
		"version extra args": {"version", "x"},
	}
	for name, args := range cases {
		t.Run(name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := run(args, &stdout, &stderr)
			if code != 2 {
				t.Errorf("exit code = %d, want 2", code)
			}
			m := singleJSONLine(t, stdout.String())
			if m["code"] != "INVALID_ARGUMENT" || m["schema_version"] != float64(1) {
				t.Errorf("stdout = %q", stdout.String())
			}
			if !strings.Contains(stderr.String(), "usage: remotecc") {
				t.Errorf("stderr lacks usage: %q", stderr.String())
			}
		})
	}
}

func TestVersionInjectedByLdflags(t *testing.T) {
	if testing.Short() {
		t.Skip("builds a binary")
	}
	exe := ""
	if runtime.GOOS == "windows" {
		exe = ".exe"
	}
	goroot := runtime.GOROOT()
	if goroot == "" {
		t.Skip("GOROOT unknown (binary built with -trimpath)")
	}
	goTool := filepath.Join(goroot, "bin", "go"+exe)
	bin := filepath.Join(t.TempDir(), "remotecc"+exe)
	build := exec.Command(goTool, "build", "-trimpath",
		"-ldflags", "-X github.com/blue126/remotecc-client/internal/buildinfo.Version=1.2.3",
		"-o", bin, ".")
	build.Env = append(build.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	var stdout, stderr bytes.Buffer
	cmd := exec.Command(bin, "version")
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("run: %v\nstderr: %s", err, stderr.String())
	}
	m := singleJSONLine(t, stdout.String())
	if m["version"] != "1.2.3" || m["code"] != "OK" {
		t.Errorf("stdout = %q", stdout.String())
	}

	// The unknown-command path through the real binary: exit code 2.
	stdout.Reset()
	stderr.Reset()
	cmd = exec.Command(bin, "nope")
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	exitErr, ok := err.(*exec.ExitError)
	if !ok || exitErr.ExitCode() != 2 {
		t.Fatalf("run nope: err = %v, want exit code 2", err)
	}
	if m := singleJSONLine(t, stdout.String()); m["code"] != "INVALID_ARGUMENT" {
		t.Errorf("stdout = %q", stdout.String())
	}
}
