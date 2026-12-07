package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/blue126/remotecc-client/internal/core/codes"
	"github.com/blue126/remotecc-client/internal/core/control"
	"github.com/blue126/remotecc-client/internal/core/paths"
	"github.com/blue126/remotecc-client/internal/port"
	"github.com/blue126/remotecc-client/internal/port/fake"
)

// fxParentEnv is the environment of the parent in the tests of entering the
// workspace. LOGNAME, SHELL and TMPDIR are not set.
var fxParentEnv = map[string]string{
	"HOME": "/Users/alice", "USER": "alice", "PATH": "/usr/bin:/bin", "TERM": "xterm-256color",
	"SSH_AUTH_SOCK": "/private/tmp/agent.sock",
	"LANG":          "zh_CN.UTF-8", "LC_ALL": "zh_CN.UTF-8", "LC_CTYPE": "UTF-8", "LANGUAGE": "zh_CN",
	"FOO": "bar", "SUDO_UID": "501",
}

// fxMoshEnv is the whole environment that mosh gets from fxParentEnv.
var fxMoshEnv = []string{
	"HOME=/Users/alice", "USER=alice", "PATH=/usr/bin:/bin", "TERM=xterm-256color",
	"SSH_AUTH_SOCK=/private/tmp/agent.sock", "LANG=C.UTF-8",
}

func lookupIn(env map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) {
		v, ok := env[k]
		return v, ok
	}
}

// fixtureEnter returns what entering the workspace needs besides Control and
// Procs: an interactive terminal, mosh of Homebrew on Apple silicon, an Enter
// on the input and fxParentEnv.
func fixtureEnter() (port.Env, io.Reader, func(string) (string, bool)) {
	return &fake.Env{IsInteractive: true, Tools: []string{"/opt/homebrew/bin/mosh"}}, strings.NewReader("\n"), lookupIn(fxParentEnv)
}

// enterCase is one run of remotecc without arguments.
type enterCase struct {
	c     connectDeps
	env   *fake.Env
	stdin *strings.Reader
	// stderrAtRun is what stderr held when mosh started.
	stderrAtRun string
}

// newEnterCase returns a run against a daemon that answers s, in which mosh
// exits with exitCode.
func newEnterCase(s control.StatusData, exitCode int) *enterCase {
	e := &enterCase{
		c:     newConnectDeps(s),
		env:   &fake.Env{IsInteractive: true, Tools: []string{"/opt/homebrew/bin/mosh", "/usr/local/bin/mosh"}},
		stdin: strings.NewReader("\nafter enter"),
	}
	e.c.procs.Handler = func(context.Context, port.Cmd) (port.Result, error) {
		return port.Result{ExitCode: exitCode}, nil
	}
	return e
}

func (e *enterCase) deps() Deps {
	d := e.c.deps()
	d.Env, d.Stdin, d.LookupEnv = e.env, e.stdin, lookupIn(fxParentEnv)
	return d
}

// run runs remotecc without arguments.
func (e *enterCase) run() (stdout, stderr string, exit int) {
	var out, errOut bytes.Buffer
	handler := e.c.procs.Handler
	e.c.procs.Handler = func(ctx context.Context, c port.Cmd) (port.Result, error) {
		e.stderrAtRun = errOut.String()
		return handler(ctx, c)
	}
	exit = Main(nil, &out, &errOut, e.deps())
	return out.String(), errOut.String(), exit
}

// aliceStatus is the status of an installed device whose workspace is that
// of alice.
func aliceStatus() control.StatusData {
	s := fixtureStatus()
	s.VMHostname = ptr("oci-hub-alice")
	return s
}

// R12: in an interactive terminal, Enter runs mosh to <employee ID>-vm with
// the ssh_config of the device, in the foreground and with an environment of
// its own.
func TestEnterRunsMosh(t *testing.T) {
	schema := loadSchema(t)
	s := aliceStatus()
	files, err := paths.EmployeeFiles(s.EmployeeStateDir)
	if err != nil {
		t.Skip("the fixture state directory is not absolute here")
	}
	e := newEnterCase(s, 7)
	stdout, stderr, exit := e.run()
	assertContract(t, schema, stdout, stderr, exit, codes.OK)
	if want := `{"schema_version":1,"code":"OK","exit_code":7}` + "\n"; stdout != want {
		t.Errorf("stdout = %q, want %q", stdout, want)
	}
	if len(e.c.procs.Calls) != 1 {
		t.Fatalf("runs = %d, want 1", len(e.c.procs.Calls))
	}
	want := port.Cmd{
		Path:        "/opt/homebrew/bin/mosh",
		Args:        []string{"--ssh=/usr/bin/ssh -F \"" + files.SSHConfig + "\"", "--", "alice-vm"},
		Env:         fxMoshEnv,
		Interactive: true,
	}
	if got := e.c.procs.Calls[0]; !reflect.DeepEqual(got, want) {
		t.Errorf("mosh run\n got %#v\nwant %#v", got, want)
	}
	for _, kv := range e.c.procs.Calls[0].Env {
		if strings.HasPrefix(kv, "LC_") || strings.HasPrefix(kv, "LANGUAGE=") {
			t.Errorf("mosh gets %s", kv)
		}
	}
	// The prompt was on stderr before mosh started, and never on stdout.
	if !strings.Contains(e.stderrAtRun, "alice-vm") || !strings.Contains(e.stderrAtRun, "Press Enter") {
		t.Errorf("stderr when mosh started = %q", e.stderrAtRun)
	}
	if strings.Contains(stdout, "alice-vm") || strings.Contains(stderr, "usage: remotecc") {
		t.Errorf("stdout %q, stderr %q", stdout, stderr)
	}
	// Only the line up to Enter was read: the rest is the input of mosh.
	if rest, _ := io.ReadAll(e.stdin); string(rest) != "after enter" {
		t.Errorf("left on stdin: %q", rest)
	}
	if e.c.dialer.Dials() != 1 || e.c.fetcher.Calls() != 0 {
		t.Errorf("dials %d, certificates %d", e.c.dialer.Dials(), e.c.fetcher.Calls())
	}
}

func TestEnterMoshOfIntelHomebrew(t *testing.T) {
	e := newEnterCase(aliceStatus(), 0)
	e.env.Tools = []string{"/usr/local/bin/mosh"}
	stdout, _, exit := e.run()
	if stdout != `{"schema_version":1,"code":"OK","exit_code":0}`+"\n" || exit != 0 {
		t.Errorf("stdout %q, exit %d", stdout, exit)
	}
	if len(e.c.procs.Calls) != 1 || e.c.procs.Calls[0].Path != "/usr/local/bin/mosh" {
		t.Errorf("runs %+v", e.c.procs.Calls)
	}
}

// R12: without a terminal nothing is started and the daemon is not asked.
func TestEnterNeedsATerminal(t *testing.T) {
	schema := loadSchema(t)
	e := newEnterCase(aliceStatus(), 0)
	e.env.IsInteractive = false
	stdout, stderr, exit := e.run()
	assertContract(t, schema, stdout, stderr, exit, codes.InteractiveTerminalRequired)
	if stdout != `{"schema_version":1,"code":"INTERACTIVE_TERMINAL_REQUIRED"}`+"\n" {
		t.Errorf("stdout = %q", stdout)
	}
	if len(e.c.procs.Calls) != 0 || e.c.dialer.Dials() != 0 {
		t.Errorf("runs %d, dials %d", len(e.c.procs.Calls), e.c.dialer.Dials())
	}
	if strings.Contains(stderr, "usage: remotecc") {
		t.Errorf("stderr shows the usage text: %q", stderr)
	}
}

// mosh splits --ssh with Perl's shellwords; the ssh_config path must stay one
// argument whatever the home directory holds.
func TestMoshQuoteSurvivesShellwords(t *testing.T) {
	perl, err := exec.LookPath("perl")
	if err != nil {
		t.Skip("no perl to run shellwords")
	}
	for _, p := range []string{
		"/Users/alice/EmployeeWorkspace/remotecc/demo/ssh_config",
		"/Users/John Doe/EmployeeWorkspace/remotecc/demo/ssh_config",
		`/Users/o"brien\x/ssh_config`,
	} {
		value := "/usr/bin/ssh -F " + moshQuote(p)
		out, err := exec.Command(perl, "-MText::ParseWords", "-e",
			`print join("\0", shellwords($ARGV[0]))`, value).Output()
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Split(string(out), "\x00"); !slices.Equal(got, []string{"/usr/bin/ssh", "-F", p}) {
			t.Errorf("%q split into %q", value, got)
		}
	}
}

// As root, mosh and ssh would run what the employee wrote into ssh_config.
func TestEnterRefusesRoot(t *testing.T) {
	schema := loadSchema(t)
	e := newEnterCase(aliceStatus(), 0)
	e.env.IsElevated = true
	stdout, stderr, exit := e.run()
	assertContract(t, schema, stdout, stderr, exit, codes.NotAuthorized)
	if len(e.c.procs.Calls) != 0 || e.c.dialer.Dials() != 0 {
		t.Errorf("runs %d, dials %d", len(e.c.procs.Calls), e.c.dialer.Dials())
	}
}

// R12: without mosh nothing is started.
func TestEnterWithoutMosh(t *testing.T) {
	schema := loadSchema(t)
	e := newEnterCase(aliceStatus(), 0)
	e.env.Tools = []string{"/usr/bin/mosh"}
	stdout, stderr, exit := e.run()
	assertContract(t, schema, stdout, stderr, exit, codes.UnsupportedEnvironment)
	if len(e.c.procs.Calls) != 0 {
		t.Errorf("runs %d", len(e.c.procs.Calls))
	}
	if !strings.Contains(stderr, "mosh is not installed") {
		t.Errorf("stderr = %q", stderr)
	}
}

// R12: without a daemon, or before install, nothing is started.
func TestEnterNotInstalled(t *testing.T) {
	schema := loadSchema(t)
	cases := map[string]struct {
		change func(*control.StatusData, *connectDeps)
		want   codes.Code
		detail string
	}{
		"no daemon": {func(_ *control.StatusData, c *connectDeps) {
			c.dialer.Handler, c.dialer.Err = nil, fmt.Errorf("dial: %w", port.ErrNoEndpoint)
		}, codes.DaemonNotRunning, "did not answer"},
		"refused": {func(_ *control.StatusData, c *connectDeps) {
			c.dialer.Handler, c.dialer.Err = nil, port.ErrRefused
		}, codes.NotAuthorized, "did not answer"},
		"no state directory": {func(s *control.StatusData, _ *connectDeps) { s.EmployeeStateDir = "" },
			codes.DaemonNotRunning, "not installed"},
		"no device": {func(s *control.StatusData, _ *connectDeps) {
			s.DeviceID, s.VMHostname, s.TLSCertificateSHA256, s.DesktopURL = nil, nil, nil, nil
		}, codes.DaemonNotRunning, "not installed"},
		"relative state directory": {func(s *control.StatusData, _ *connectDeps) { s.EmployeeStateDir = "remotecc/demo" },
			codes.DaemonNotRunning, "not installed"},
		"foreign hostname": {func(s *control.StatusData, _ *connectDeps) { s.VMHostname = ptr("alice") },
			codes.DaemonNotRunning, "not installed"},
		"bare prefix": {func(s *control.StatusData, _ *connectDeps) { s.VMHostname = ptr("oci-hub-") },
			codes.DaemonNotRunning, "not installed"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			s := aliceStatus()
			c := newConnectDeps(s)
			tc.change(&s, &c)
			if c.dialer.Err == nil {
				c.dialer.Handler = scriptedDaemon(s) // the changed status
			}
			e := &enterCase{c: c, env: &fake.Env{IsInteractive: true, Tools: []string{"/opt/homebrew/bin/mosh"}}, stdin: strings.NewReader("\n")}
			stdout, stderr, exit := e.run()
			assertContract(t, schema, stdout, stderr, exit, tc.want)
			if len(e.c.procs.Calls) != 0 {
				t.Errorf("runs %d", len(e.c.procs.Calls))
			}
			if !strings.Contains(stderr, tc.detail) {
				t.Errorf("stderr lacks %q: %q", tc.detail, stderr)
			}
			if strings.Contains(stderr, "Press Enter") {
				t.Errorf("prompted: %q", stderr)
			}
		})
	}
}

func TestEnterInputEndsBeforeEnter(t *testing.T) {
	e := newEnterCase(aliceStatus(), 0)
	e.stdin = strings.NewReader("no newline")
	stdout, stderr, exit := e.run()
	if !strings.Contains(stdout, `"INTERACTIVE_TERMINAL_REQUIRED"`) || exit != 3 {
		t.Errorf("stdout %q, exit %d", stdout, exit)
	}
	if len(e.c.procs.Calls) != 0 || !strings.Contains(stderr, "before Enter") {
		t.Errorf("runs %d, stderr %q", len(e.c.procs.Calls), stderr)
	}
}

func TestEnterMoshCannotRun(t *testing.T) {
	e := newEnterCase(aliceStatus(), 0)
	e.c.procs.Handler = func(context.Context, port.Cmd) (port.Result, error) {
		return port.Result{}, errors.New("exec: " + secretMarker)
	}
	stdout, stderr, exit := e.run()
	if stdout != `{"schema_version":1,"code":"INTERNAL_ERROR"}`+"\n" || exit != 1 {
		t.Errorf("stdout %q, exit %d", stdout, exit)
	}
	if strings.Contains(stderr, secretMarker) {
		t.Errorf("stderr shows the error: %q", stderr)
	}
}

func TestEnterUnavailable(t *testing.T) {
	e := newEnterCase(aliceStatus(), 0)
	d := e.deps()
	d.Env = nil
	var out, errOut bytes.Buffer
	if exit := Main(nil, &out, &errOut, d); exit != 3 || !strings.Contains(out.String(), `"UNSUPPORTED_ENVIRONMENT"`) {
		t.Errorf("stdout %q, exit %d", out.String(), exit)
	}
	if len(e.c.procs.Calls) != 0 || e.c.dialer.Dials() != 0 {
		t.Errorf("runs %d, dials %d", len(e.c.procs.Calls), e.c.dialer.Dials())
	}
}

func TestMoshEnvOnlyKeepsWhatIsSet(t *testing.T) {
	got := moshEnv(lookupIn(map[string]string{"TERM": "dumb", "LC_ALL": "C", "EMPTY_OK": ""}))
	if want := []string{"TERM=dumb", "LANG=C.UTF-8"}; !reflect.DeepEqual(got, want) {
		t.Errorf("moshEnv = %q, want %q", got, want)
	}
}
