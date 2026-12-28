package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/blue126/remotecc-client/internal/app/cli"
	"github.com/blue126/remotecc-client/internal/app/daemon"
	"github.com/blue126/remotecc-client/internal/app/userfschild"
	"github.com/blue126/remotecc-client/internal/buildinfo"
	"github.com/blue126/remotecc-client/internal/core/paths"
	"github.com/blue126/remotecc-client/internal/port/fake"
)

// run invokes the CLI exactly as main does, with captured output.
func run(args []string, stdout, stderr *bytes.Buffer) int {
	return dispatch(args, strings.NewReader(""), stdout, stderr, newDeps)
}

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
	// Human-readable text goes to stderr only.
	if !strings.Contains(stderr.String(), "OK") || strings.Contains(stderr.String(), "{") {
		t.Errorf("stderr = %q, want the explanation of OK and no JSON", stderr.String())
	}
}

func TestInvalidArguments(t *testing.T) {
	cases := map[string][]string{
		"unknown command":    {"nope"},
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

// noArgsCode is what remotecc without arguments answers when its standard
// output is not a terminal: entering the workspace needs one, and other
// systems have no adapters yet.
func noArgsCode() string {
	if runtime.GOOS == "darwin" {
		return "INTERACTIVE_TERMINAL_REQUIRED"
	}
	return "UNSUPPORTED_ENVIRONMENT"
}

// TestNoArgumentsEntersTheWorkspace checks that remotecc without arguments
// is no longer a usage error: it tries to enter the workspace, which needs a
// terminal that tests do not have.
func TestNoArgumentsEntersTheWorkspace(t *testing.T) {
	if fi, err := os.Stdout.Stat(); err == nil && fi.Mode()&os.ModeCharDevice != 0 {
		t.Skip("standard output is a terminal")
	}
	var stdout, stderr bytes.Buffer
	code := run(nil, &stdout, &stderr)
	if code != 3 {
		t.Errorf("exit code = %d, want 3", code)
	}
	if m := singleJSONLine(t, stdout.String()); m["code"] != noArgsCode() {
		t.Errorf("stdout = %q", stdout.String())
	}
	if strings.Contains(stderr.String(), "usage: remotecc") {
		t.Errorf("stderr shows the usage text: %q", stderr.String())
	}
}

func TestHelp(t *testing.T) {
	for _, arg := range []string{"help", "--help", "-h"} {
		t.Run(arg, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := run([]string{arg}, &stdout, &stderr)
			if code != 0 {
				t.Errorf("exit code = %d, want 0", code)
			}
			const want = `{"schema_version":1,"code":"OK"}` + "\n"
			if stdout.String() != want {
				t.Errorf("stdout = %q, want %q", stdout.String(), want)
			}
			if !strings.Contains(stderr.String(), "usage: remotecc") || !strings.Contains(stderr.String(), "version") {
				t.Errorf("stderr lacks usage: %q", stderr.String())
			}
		})
	}
}

// noInstalledVersion is higher than any version that will ever be installed.
// The Mac of a developer may have the real client, and a release build with a
// lower version would hand over to it: a test must never run that one.
const noInstalledVersion = "999999.0.0"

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
		"-ldflags", "-X github.com/blue126/remotecc-client/internal/buildinfo.Version="+noInstalledVersion,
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
	if m["version"] != noInstalledVersion || m["code"] != "OK" {
		t.Errorf("stdout = %q", stdout.String())
	}

	// Paths that end in a non-zero exit code or need no arguments, through
	// the real binary.
	for _, tc := range []struct {
		args      []string
		wantExit  int
		wantCode  string
		wantUsage bool
	}{
		{[]string{"nope"}, 2, "INVALID_ARGUMENT", true},
		// Its standard output is a pipe here, not a terminal.
		{nil, 3, noArgsCode(), false},
		{[]string{"--help"}, 0, "OK", true},
	} {
		stdout.Reset()
		stderr.Reset()
		cmd = exec.Command(bin, tc.args...)
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		exit := 0
		if err := cmd.Run(); err != nil {
			exitErr, ok := err.(*exec.ExitError)
			if !ok {
				t.Fatalf("run %v: %v", tc.args, err)
			}
			exit = exitErr.ExitCode()
		}
		if exit != tc.wantExit {
			t.Errorf("run %v: exit code = %d, want %d", tc.args, exit, tc.wantExit)
		}
		if m := singleJSONLine(t, stdout.String()); m["code"] != tc.wantCode {
			t.Errorf("run %v: stdout = %q", tc.args, stdout.String())
		}
		if strings.Contains(stderr.String(), "usage: remotecc") != tc.wantUsage {
			t.Errorf("run %v: stderr = %q, want usage %v", tc.args, stderr.String(), tc.wantUsage)
		}
	}

	// The daemon role refuses at once: tests do not run as root, and other
	// systems have no adapters.
	if runtime.GOOS == "darwin" && os.Geteuid() == 0 {
		t.Skip("would start the daemon as root")
	}
	want := "UNSUPPORTED_ENVIRONMENT"
	if runtime.GOOS == "darwin" {
		want = "NEEDS_ADMIN"
	}
	stdout.Reset()
	stderr.Reset()
	cmd = exec.Command(bin, "daemon")
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() != 3 {
		t.Errorf("run daemon: %v", err)
	}
	if m := singleJSONLine(t, stdout.String()); m["code"] != want {
		t.Errorf("run daemon: stdout = %q, want %s", stdout.String(), want)
	}
}

// TestUserFSRoleBypassesCLI checks that the internal role reaches its own
// handler: it never answers with the JSON of the CLI.
func TestUserFSRoleBypassesCLI(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := dispatch([]string{userfschild.Role}, strings.NewReader(""), &stdout, &stderr, newDeps)
	if code == 0 || code == 2 || stdout.Len() != 0 {
		t.Fatalf("exit %d, stdout %q", code, stdout.String())
	}
	if strings.Contains(stderr.String(), "usage: remotecc") {
		t.Errorf("the CLI answered: %q", stderr.String())
	}
	if runtime.GOOS != "darwin" || os.Geteuid() == 0 {
		return
	}
	// As an ordinary account the macOS child describes a directory without
	// a link on its way, and refuses one through the link /tmp.
	stdout.Reset()
	if code := dispatch([]string{userfschild.Role, "lstat", "/Library"}, strings.NewReader(""), &stdout, &stderr, newDeps); code != 0 {
		t.Fatalf("lstat /Library: exit %d, %s", code, stderr.String())
	}
	var e struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &e); err != nil || e.Name != "Library" {
		t.Errorf("lstat /Library: %q, %v", stdout.String(), err)
	}
	stdout.Reset()
	if code := dispatch([]string{userfschild.Role, "lstat", "/tmp/x"}, strings.NewReader(""), &stdout, &stderr, newDeps); code != 70 {
		t.Errorf("lstat through the link /tmp: exit %d, want 70", code)
	}
}

// TestTrialRoleBypassesCLI checks that the internal role of the trial run
// answers with its report alone, and without root touches nothing.
func TestTrialRoleBypassesCLI(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("would connect as root")
	}
	want := "UNSUPPORTED_ENVIRONMENT"
	if runtime.GOOS == "darwin" {
		want = "NEEDS_ADMIN"
	}
	var execs []string
	var stdout, stderr bytes.Buffer
	code := dispatch([]string{daemon.TrialRole}, strings.NewReader(""), &stdout, &stderr, olderCopy(t, &execs))
	if line := `{"trial":1,"version":"0.0.0-dev","code":"` + want + `"}` + "\n"; code != 3 || stdout.String() != line || stderr.Len() != 0 {
		t.Errorf("exit %d, stdout %q, stderr %q", code, stdout.String(), stderr.String())
	}
	if len(execs) != 0 {
		t.Errorf("executed %q", execs)
	}
}

// TestInstallWithoutRoot runs install with the adapters of the system as an
// ordinary account: it changes nothing and gives the command to copy.
func TestInstallWithoutRoot(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("checks the refusal without root")
	}
	t.Setenv("PATH", os.Getenv("PATH")) // the install role pins PATH
	var stdout, stderr bytes.Buffer
	code := run([]string{"install", "./device bundle.zip", "--user", "alice"}, &stdout, &stderr)
	m := singleJSONLine(t, stdout.String())
	if runtime.GOOS != "darwin" {
		if m["code"] != "UNSUPPORTED_ENVIRONMENT" {
			t.Errorf("stdout = %q", stdout.String())
		}
		return
	}
	const cmd = "sudo remotecc install './device bundle.zip' --user alice"
	if m["code"] != "NEEDS_ADMIN" || m["command"] != cmd || code == 0 {
		t.Errorf("exit %d, stdout = %q", code, stdout.String())
	}
	if !strings.Contains(stderr.String(), cmd) {
		t.Errorf("stderr = %q", stderr.String())
	}
}

// olderCopy returns the dependencies of a release build that is older than the
// installed program, with fakes and an Exec that records the programs it is
// given in execs and fails.
func olderCopy(t *testing.T, execs *[]string) func(io.Reader) cli.Deps {
	t.Helper()
	fsys := fake.NewPrivFS()
	roots := paths.Roots{Program: "/inst", Data: "/inst"}
	for _, err := range []error{
		fsys.MkdirAll("/inst/versions/2.0.0", 0o755),
		fsys.WriteFileAtomic("/inst/versions/2.0.0/remotecc", nil, 0o755),
		fsys.Symlink("versions/2.0.0", "/inst/current"),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}
	return func(io.Reader) cli.Deps {
		return cli.Deps{
			Version: "1.0.0", PrivFS: fsys, Roots: roots,
			Executable: func() (string, error) { return "/usr/local/bin/remotecc", nil },
			Exec: func(path string, _, _ []string) error {
				*execs = append(*execs, path)
				return errors.New("exec failed")
			},
		}
	}
}

// R6: an older copy hands over before the CLI runs, and runs the command
// itself when that fails; the internal role never hands over.
func TestDispatchHandsOver(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no current link")
	}
	var execs []string
	deps := olderCopy(t, &execs)
	var stdout, stderr bytes.Buffer
	code := dispatch([]string{"version"}, strings.NewReader(""), &stdout, &stderr, deps)
	if !slices.Equal(execs, []string{"/inst/versions/2.0.0/remotecc"}) {
		t.Errorf("executed %q", execs)
	}
	if m := singleJSONLine(t, stdout.String()); code != 0 || m["version"] != "1.0.0" {
		t.Errorf("exit %d, stdout %q", code, stdout.String())
	}
	execs = nil
	dispatch([]string{userfschild.Role}, strings.NewReader(""), &stdout, &stderr, deps)
	if len(execs) != 0 {
		t.Errorf("the internal role executed %q", execs)
	}
}

// The system gives HandOver what it needs, on macOS only.
func TestNewDepsHandsOverOnMacOSOnly(t *testing.T) {
	deps := newDeps(strings.NewReader(""))
	if runtime.GOOS != "darwin" {
		if deps.Exec != nil {
			t.Errorf("hands over on %s", runtime.GOOS)
		}
		return
	}
	roots, _ := paths.DefaultRoots()
	if deps.Exec == nil || deps.PrivFS == nil || deps.Executable == nil || deps.Roots != roots {
		t.Fatalf("HandOver lacks something: %+v", deps)
	}
	exe, err := deps.Executable()
	if real, rerr := filepath.EvalSymlinks(exe); err != nil || rerr != nil || !filepath.IsAbs(exe) || real != exe {
		t.Errorf("executable %q, %v", exe, err)
	}
}

// Without arguments remotecc shows the status screen of the tui role, which
// gets its ports from those of the CLI.
func TestNewDepsWiresTheScreen(t *testing.T) {
	deps := newDeps(strings.NewReader(""))
	if deps.Screen == nil {
		t.Error("no status screen")
	}
	if (deps.Browser != nil) != (runtime.GOOS == "darwin") {
		t.Errorf("browser %v on %s", deps.Browser, runtime.GOOS)
	}
	// Fakes, as other systems have no adapters yet.
	deps.Control, deps.Clock = &fake.ControlDialer{}, fake.NewClock(time.Now())
	deps.Fetcher, deps.Procs, deps.Browser = &fake.Fetcher{}, &fake.ProcRunner{}, &fake.Browser{}
	deps.Version = "9.9.9"
	s := screenDeps(deps)
	if s.Control != deps.Control || s.Clock != deps.Clock || s.Fetcher != deps.Fetcher || s.Procs != deps.Procs || s.Browser != deps.Browser {
		t.Errorf("the screen lacks a port: %+v", s)
	}
	if s.Version != "9.9.9" || s.Location != time.Local {
		t.Errorf("version %q, location %v", s.Version, s.Location)
	}
}
