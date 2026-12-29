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

// fixtureEnter returns what entering the workspace needs besides Control,
// Procs and Screen: an interactive terminal, mosh of Homebrew on Apple
// silicon, an Enter on the input and fxParentEnv.
func fixtureEnter() (port.Env, io.Reader, func(string) (string, bool)) {
	return &fake.Env{IsInteractive: true, Tools: []string{"/opt/homebrew/bin/mosh"}}, strings.NewReader("\n"), lookupIn(fxParentEnv)
}

// screenText is what testScreen draws.
const screenText = "STATUS SCREEN\n"

// screenRun is one call of a testScreen.
type screenRun struct {
	in  io.Reader
	out io.Writer
}

// testScreen stands for the screen of the tui role, which cli cannot
// import: it draws screenText, asks the daemon of d for its status once and
// reads one line of in, a byte at a time. Enter with a status enters; any
// other line, the end of in, or a status that it cannot get quits; the line
// "fail" is an error. Each call is recorded in runs.
func testScreen(d port.ControlDialer, runs *[]screenRun) func(io.Reader, io.Writer) (control.StatusData, bool, error) {
	return func(in io.Reader, out io.Writer) (control.StatusData, bool, error) {
		*runs = append(*runs, screenRun{in, out})
		_, _ = io.WriteString(out, screenText)
		s, err := control.QueryStatus(context.Background(), d)
		var line []byte
		var b [1]byte
		for {
			n, err := in.Read(b[:])
			if n == 1 && b[0] == '\n' {
				break
			}
			if n == 1 {
				line = append(line, b[0])
			}
			if err != nil {
				return control.StatusData{}, false, nil
			}
		}
		if string(line) == "fail" {
			return control.StatusData{}, false, errors.New("screen: " + secretMarker)
		}
		if err != nil || len(line) > 0 {
			return control.StatusData{}, false, nil
		}
		return s, true, nil
	}
}

// enterCase is one run of remotecc without arguments.
type enterCase struct {
	c     connectDeps
	env   *fake.Env
	stdin *strings.Reader
	// stderrAtRun is what stderr held when mosh started.
	stderrAtRun string
	// screens are the calls of the screen.
	screens []screenRun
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
	d.Screen = testScreen(e.c.dialer, &e.screens)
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
	needsSSH(t)
	schema := loadSchema(t)
	s := aliceStatus()
	files, err := paths.EmployeeFiles(s.EmployeeStateDir)
	if err != nil {
		t.Fatal(err)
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
		Args:        []string{"--ssh=/usr/bin/ssh -F " + moshQuote(files.SSHConfig), "--", "alice-vm"},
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
	// The screen was on stderr before mosh started, and never on stdout; it
	// had the input of mosh.
	if e.stderrAtRun != screenText {
		t.Errorf("stderr when mosh started = %q", e.stderrAtRun)
	}
	if len(e.screens) != 1 || e.screens[0].in != io.Reader(e.stdin) {
		t.Errorf("screens %+v", e.screens)
	}
	if strings.Contains(stdout, "STATUS SCREEN") || strings.Contains(stderr, "usage: remotecc") {
		t.Errorf("stdout %q, stderr %q", stdout, stderr)
	}
	if e.c.dialer.Dials() != 1 || e.c.fetcher.Calls() != 0 {
		t.Errorf("dials %d, certificates %d", e.c.dialer.Dials(), e.c.fetcher.Calls())
	}
}

func TestEnterMoshOfIntelHomebrew(t *testing.T) {
	needsSSH(t)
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
	if len(e.c.procs.Calls) != 0 || e.c.dialer.Dials() != 0 || len(e.screens) != 0 {
		t.Errorf("runs %d, dials %d, screens %d", len(e.c.procs.Calls), e.c.dialer.Dials(), len(e.screens))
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
		// On standard input: Windows has a command line in place of arguments,
		// and the perl of Git takes the backslashes in it in its own way.
		cmd := exec.Command(perl, "-MText::ParseWords", "-e", `print join("\0", shellwords(<STDIN>))`)
		cmd.Stdin = strings.NewReader(value)
		out, err := cmd.Output()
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
	if len(e.c.procs.Calls) != 0 || e.c.dialer.Dials() != 0 || len(e.screens) != 0 {
		t.Errorf("runs %d, dials %d, screens %d", len(e.c.procs.Calls), e.c.dialer.Dials(), len(e.screens))
	}
}

// newNoMoshCase is newEnterCase without mosh. The employee presses Enter on
// the status screen and then types input.
func newNoMoshCase(input string, exitCode int) *enterCase {
	e := newEnterCase(aliceStatus(), exitCode)
	e.env.Tools = []string{"/usr/bin/mosh"}
	e.stdin = strings.NewReader("\n" + input)
	return e
}

// R8: without mosh, the screen says how to install it, and Enter runs ssh
// with the ssh_config of the device, in the foreground and with the
// environment that mosh would get.
func TestEnterWithoutMoshRunsSSH(t *testing.T) {
	needsSSH(t)
	schema := loadSchema(t)
	files, err := paths.EmployeeFiles(aliceStatus().EmployeeStateDir)
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		input   string
		prompts int
	}{
		"enter":               {"\n", 1},
		"another word, enter": {"yes\n\n", 2},
	} {
		t.Run(name, func(t *testing.T) {
			e := newNoMoshCase(tc.input+"typed ahead", 255)
			stdout, stderr, exit := e.run()
			assertContract(t, schema, stdout, stderr, exit, codes.OK)
			if want := `{"schema_version":1,"code":"OK","exit_code":255}` + "\n"; stdout != want {
				t.Errorf("stdout = %q, want %q", stdout, want)
			}
			want := port.Cmd{Path: "/usr/bin/ssh", Args: []string{"-F", files.SSHConfig, "--", "alice-vm"}, Env: fxMoshEnv, Interactive: true}
			if len(e.c.procs.Calls) != 1 || !reflect.DeepEqual(e.c.procs.Calls[0], want) {
				t.Errorf("ssh runs\n got %#v\nwant %#v", e.c.procs.Calls, want)
			}
			// The question was on the screen before ssh started.
			if want := screenText + textNoMosh + strings.Repeat(promptSSH, tc.prompts); e.stderrAtRun != want {
				t.Errorf("stderr when ssh started = %q, want %q", e.stderrAtRun, want)
			}
			// What follows the answer is left for ssh.
			if rest, _ := io.ReadAll(e.stdin); string(rest) != "typed ahead" {
				t.Errorf("left on the input: %q", rest)
			}
		})
	}
	for _, s := range []string{"brew install mosh", "press Enter", "type q"} {
		if !strings.Contains(strings.ToLower(textNoMosh+promptSSH), strings.ToLower(s)) {
			t.Errorf("the question lacks %q", s)
		}
	}
}

// R8: q or the end of the input at the question quits like the status
// screen: OK, and nothing is started.
func TestEnterWithoutMoshQuits(t *testing.T) {
	schema := loadSchema(t)
	for name, input := range map[string]string{"q": "q\n\n", "Q": "Q\n", "end of input": "", "end after a letter": "y"} {
		t.Run(name, func(t *testing.T) {
			e := newNoMoshCase(input, 0)
			stdout, stderr, exit := e.run()
			assertContract(t, schema, stdout, stderr, exit, codes.OK)
			if stdout != `{"schema_version":1,"code":"OK"}`+"\n" || len(e.c.procs.Calls) != 0 {
				t.Errorf("stdout %q, runs %d", stdout, len(e.c.procs.Calls))
			}
			if !strings.Contains(stderr, textNoMosh+promptSSH) {
				t.Errorf("stderr = %q", stderr)
			}
		})
	}
}

func TestEnterSSHCannotRun(t *testing.T) {
	e := newNoMoshCase("\n", 0)
	e.c.procs.Handler = func(context.Context, port.Cmd) (port.Result, error) {
		return port.Result{}, errors.New("exec: " + secretMarker)
	}
	stdout, stderr, exit := e.run()
	if stdout != `{"schema_version":1,"code":"INTERNAL_ERROR"}`+"\n" || exit != 1 {
		t.Errorf("stdout %q, exit %d", stdout, exit)
	}
	if !strings.Contains(stderr, "cannot run ssh") || strings.Contains(stderr, secretMarker) {
		t.Errorf("stderr = %q", stderr)
	}
}

// R12, R8: with a status of a device that is not installed, nothing is
// started, and without mosh the question about ssh is not asked.
func TestEnterNotInstalled(t *testing.T) {
	schema := loadSchema(t)
	cases := map[string]func(*control.StatusData){
		"no state directory": func(s *control.StatusData) { s.EmployeeStateDir = "" },
		"no device": func(s *control.StatusData) {
			s.DeviceID, s.VMHostname, s.TLSCertificateSHA256, s.DesktopURL = nil, nil, nil, nil
		},
		"relative state directory": func(s *control.StatusData) { s.EmployeeStateDir = "remotecc/demo" },
		"foreign hostname":         func(s *control.StatusData) { s.VMHostname = ptr("alice") },
		"bare prefix":              func(s *control.StatusData) { s.VMHostname = ptr("oci-hub-") },
	}
	for name, change := range cases {
		for mosh, tools := range map[string][]string{"with mosh": {"/opt/homebrew/bin/mosh"}, "without mosh": nil} {
			t.Run(name+" "+mosh, func(t *testing.T) {
				s := aliceStatus()
				change(&s)
				e := &enterCase{c: newConnectDeps(s), env: &fake.Env{IsInteractive: true, Tools: tools}, stdin: strings.NewReader("\n\n")}
				stdout, stderr, exit := e.run()
				assertContract(t, schema, stdout, stderr, exit, codes.DaemonNotRunning)
				if len(e.c.procs.Calls) != 0 {
					t.Errorf("runs %d", len(e.c.procs.Calls))
				}
				if !strings.Contains(stderr, "remotecc is not installed") {
					t.Errorf("stderr lacks the reason: %q", stderr)
				}
				if strings.Contains(stderr, textNoMosh) || strings.Contains(stderr, promptSSH) {
					t.Errorf("stderr asks about ssh: %q", stderr)
				}
			})
		}
	}
}

// R7: quitting the screen, or the end of its input, is OK and shows
// nothing; mosh is not looked for.
func TestEnterQuit(t *testing.T) {
	schema := loadSchema(t)
	for name, input := range map[string]string{"q": "q\n", "end of input": "no newline", "no daemon": "\n"} {
		t.Run(name, func(t *testing.T) {
			e := newEnterCase(aliceStatus(), 0)
			e.stdin = strings.NewReader(input)
			e.env.Tools = nil
			if name == "no daemon" {
				e.c.dialer.Handler, e.c.dialer.Err = nil, fmt.Errorf("dial: %w", port.ErrNoEndpoint)
			}
			stdout, stderr, exit := e.run()
			assertContract(t, schema, stdout, stderr, exit, codes.OK)
			if stdout != `{"schema_version":1,"code":"OK"}`+"\n" || len(e.c.procs.Calls) != 0 || len(e.screens) != 1 {
				t.Errorf("stdout %q, runs %d, screens %d", stdout, len(e.c.procs.Calls), len(e.screens))
			}

			if name == "no daemon" {
				needsSSH(t) // with a daemon, it runs mosh
			}
			// In a terminal nothing follows the screen.
			e = newEnterCase(aliceStatus(), 0)
			e.stdin = strings.NewReader(input)
			d := e.deps()
			d.StdoutIsTerminal = true
			var out, errOut bytes.Buffer
			if exit := Main(nil, &out, &errOut, d); exit != 0 || out.String() != "" || errOut.String() != screenText {
				t.Errorf("exit %d, stdout %q, stderr %q", exit, out.String(), errOut.String())
			}
		})
	}
}

// A screen that cannot run is INTERNAL_ERROR, without its error.
func TestEnterScreenFails(t *testing.T) {
	e := newEnterCase(aliceStatus(), 0)
	e.stdin = strings.NewReader("fail\n")
	stdout, stderr, exit := e.run()
	if stdout != `{"schema_version":1,"code":"INTERNAL_ERROR"}`+"\n" || exit != 1 || len(e.c.procs.Calls) != 0 {
		t.Errorf("stdout %q, exit %d, runs %d", stdout, exit, len(e.c.procs.Calls))
	}
	if strings.Contains(stderr, secretMarker) {
		t.Errorf("stderr shows the error: %q", stderr)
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
	for name, unset := range map[string]func(*Deps){
		"env":    func(d *Deps) { d.Env = nil },
		"screen": func(d *Deps) { d.Screen = nil },
	} {
		e := newEnterCase(aliceStatus(), 0)
		d := e.deps()
		unset(&d)
		var out, errOut bytes.Buffer
		if exit := Main(nil, &out, &errOut, d); exit != 3 || !strings.Contains(out.String(), `"UNSUPPORTED_ENVIRONMENT"`) {
			t.Errorf("%s: stdout %q, exit %d", name, out.String(), exit)
		}
		if len(e.c.procs.Calls) != 0 || e.c.dialer.Dials() != 0 || len(e.screens) != 0 {
			t.Errorf("%s: runs %d, dials %d, screens %d", name, len(e.c.procs.Calls), e.c.dialer.Dials(), len(e.screens))
		}
	}
}

func TestMoshEnvOnlyKeepsWhatIsSet(t *testing.T) {
	got := moshEnv(lookupIn(map[string]string{"TERM": "dumb", "LC_ALL": "C", "EMPTY_OK": ""}))
	if want := []string{"TERM=dumb", "LANG=C.UTF-8"}; !reflect.DeepEqual(got, want) {
		t.Errorf("moshEnv = %q, want %q", got, want)
	}
}
