package cli

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/blue126/remotecc-client/internal/app/install"
	"github.com/blue126/remotecc-client/internal/core/codes"
	"github.com/blue126/remotecc-client/internal/port/fake"
)

// fixtureUninstall runs the real uninstall role on a machine where the
// process is not elevated: it answers NEEDS_ADMIN before it uses any other
// port.
func fixtureUninstall() install.Result {
	return install.Uninstall(install.Deps{Version: "1.2.3-fixture", Env: &fake.Env{}})
}

// R4: NEEDS_ADMIN gives the command to copy.
func TestUninstallNeedsAdmin(t *testing.T) {
	stdout, stderr, exit := runCLI(Commands(), fixtureDeps(), "uninstall")
	assertContract(t, loadSchema(t), stdout, stderr, exit, codes.NeedsAdmin)
	const cmd = "sudo remotecc uninstall"
	want := `{"schema_version":1,"code":"NEEDS_ADMIN","command":"` + cmd + `"}` + "\n"
	if stdout != want {
		t.Errorf("stdout %s\nwant   %s", stdout, want)
	}
	if !strings.Contains(stderr, cmd) {
		t.Errorf("stderr %q", stderr)
	}
}

func TestUninstallCommand(t *testing.T) {
	calls := 0
	answer := install.Result{Code: codes.OK, Fields: map[string]any{"stage": install.UninstalledStage, "archive": "/Users/alice/EmployeeWorkspace/remotecc/.archive/demo-20261210-090000"},
		Detail: "service: stopped and removed"}
	deps := Deps{Uninstall: func() install.Result { calls++; return answer }}
	stdout, stderr, exit := runCLI(Commands(), deps, "uninstall")
	if exit != 0 || calls != 1 {
		t.Fatalf("exit %d, calls %d", exit, calls)
	}
	var line map[string]any
	if err := json.Unmarshal([]byte(stdout), &line); err != nil || line["code"] != "OK" || line["stage"] != "uninstalled" ||
		line["archive"] != answer.Fields["archive"] {
		t.Errorf("stdout %s", stdout)
	}
	// Success keeps the registry's next step.
	if strings.Contains(stderr, uninstallNextStep) || !strings.Contains(stderr, "Nothing to do.") {
		t.Errorf("stderr %q", stderr)
	}

	// R4: arguments never reach the role.
	stdout, stderr, exit = runCLI(Commands(), deps, "uninstall", "x")
	if exit != codes.InvalidArgument.ExitCode() || calls != 1 || !strings.Contains(stdout, "INVALID_ARGUMENT") || !strings.Contains(stderr, uninstallUsage) {
		t.Errorf("exit %d, stdout %s, stderr %q", exit, stdout, stderr)
	}

	// Without the role.
	stdout, _, _ = runCLI(Commands(), Deps{}, "uninstall")
	if !strings.Contains(stdout, "UNSUPPORTED_ENVIRONMENT") {
		t.Errorf("stdout %s", stdout)
	}
}

// R4: a person sees where the employee files went, and a failed uninstall
// says to run uninstall again, not install.
func TestUninstallHuman(t *testing.T) {
	const archive = "/Users/alice/EmployeeWorkspace/remotecc/.archive/demo-20261210-090000"
	deps := Deps{StdoutIsTerminal: true, Uninstall: func() install.Result {
		return install.Result{Code: codes.OK, Fields: map[string]any{"stage": install.UninstalledStage, "archive": archive}, Detail: "x"}
	}}
	stdout, _, _ := runCLI(Commands(), deps, "uninstall")
	if !strings.Contains(stdout, "Employee files archived to: "+archive) || strings.Contains(stdout, uninstallNextStep) {
		t.Errorf("stdout %q", stdout)
	}

	deps.Uninstall = func() install.Result {
		return install.Result{Code: codes.SSHConfigUnsafe, Fields: map[string]any{"archive": archive}, Detail: "~/.ssh/config: is a symbolic link"}
	}
	stdout, _, _ = runCLI(Commands(), deps, "uninstall")
	e, _ := codes.Lookup(codes.SSHConfigUnsafe)
	if !strings.Contains(stdout, "Next step: "+uninstallNextStep) || strings.Contains(stdout, e.CLI.NextStep) ||
		!strings.Contains(stdout, "Employee files archived to: "+archive) {
		t.Errorf("stdout %q", stdout)
	}

	// A complete uninstall that left the recorded state directory says so
	// instead of running uninstall again (story 3.8).
	const left = "Uninstall is complete; check the directory named above yourself."
	deps.Uninstall = func() install.Result {
		return install.Result{Code: codes.StatePathUnsafe, Detail: "x", NextStep: left}
	}
	stdout, _, _ = runCLI(Commands(), deps, "uninstall")
	if !strings.Contains(stdout, "Next step: "+left) || strings.Contains(stdout, uninstallNextStep) {
		t.Errorf("stdout %q", stdout)
	}

	// Where uninstall did not run, the registry's next step stays.
	for _, c := range []codes.Code{codes.NeedsAdmin, codes.UnsupportedEnvironment} {
		deps.Uninstall = func() install.Result { return install.Result{Code: c} }
		stdout, _, _ = runCLI(Commands(), deps, "uninstall")
		e, _ := codes.Lookup(c)
		if !strings.Contains(stdout, "Next step: "+e.CLI.NextStep) || strings.Contains(stdout, uninstallNextStep) {
			t.Errorf("%s: stdout %q", c, stdout)
		}
	}
}

// R4: with legacy state on the device, a person sees what became of the
// legacy tunnel in one line and how to connect again: as the next step
// after a success, on a line of its own beside uninstall's next step after
// a failure. Scripts get the field legacy_tunnel and the detail on stderr.
func TestUninstallLegacyTunnel(t *testing.T) {
	advice := &install.LegacyAdvice{Situation: "Legacy tunnel: stopped; its files from the bootstrap script are still there.",
		NextStep: "To connect the old way, run the connect command of the bootstrap script, or install remotecc again with the device bundle."}
	const detail = "legacy tunnel: the legacy tunnel x does not run; next step: To connect the old way"
	answer := install.Result{Code: codes.OK, Legacy: advice, Detail: detail,
		Fields: map[string]any{"stage": install.UninstalledStage, "legacy_tunnel": install.LegacyStopped}}
	deps := Deps{StdoutIsTerminal: true, Uninstall: func() install.Result { return answer }}
	stdout, _, _ := runCLI(Commands(), deps, "uninstall")
	e, _ := codes.Lookup(codes.OK)
	if !strings.Contains(stdout, "\n"+advice.Situation+"\n") || !strings.Contains(stdout, "Next step: "+advice.NextStep+"\n") ||
		strings.Contains(stdout, e.CLI.NextStep) || strings.Count(stdout, advice.NextStep) != 1 {
		t.Errorf("stdout %q", stdout)
	}

	answer.Code = codes.SSHConfigUnsafe
	delete(answer.Fields, "stage")
	stdout, _, _ = runCLI(Commands(), deps, "uninstall")
	if !strings.Contains(stdout, "\n"+advice.Situation+"\n") || !strings.Contains(stdout, "\n"+advice.NextStep+"\n") ||
		!strings.Contains(stdout, "Next step: "+uninstallNextStep) {
		t.Errorf("failure: stdout %q", stdout)
	}

	deps.StdoutIsTerminal = false
	stdout, stderr, exit := runCLI(Commands(), deps, "uninstall")
	assertContract(t, loadSchema(t), stdout, stderr, exit, codes.SSHConfigUnsafe)
	var line map[string]any
	if err := json.Unmarshal([]byte(stdout), &line); err != nil || line["legacy_tunnel"] != install.LegacyStopped {
		t.Errorf("stdout %s", stdout)
	}
	if !strings.Contains(stderr, detail) {
		t.Errorf("stderr %q", stderr)
	}

	// Without legacy state, no line about it.
	deps.StdoutIsTerminal = true
	deps.Uninstall = func() install.Result {
		return install.Result{Code: codes.OK, Fields: map[string]any{"stage": install.UninstalledStage}}
	}
	stdout, _, _ = runCLI(Commands(), deps, "uninstall")
	if strings.Contains(stdout, "Legacy tunnel") || !strings.Contains(stdout, "Next step: "+e.CLI.NextStep) {
		t.Errorf("no legacy state: stdout %q", stdout)
	}
}

// R4: the note on the recorded state directory that uninstall left reaches
// a person in a terminal and scripts on stderr, with or without --json,
// and says that the uninstall is complete when it is: stderr has no other
// line that says so. The JSON line stays as it was. With an entry of the
// install directory left too, the next step is to run uninstall again
// (story 3.9).
func TestUninstallRecordedNote(t *testing.T) {
	const note = "state.json named /Users/alice/x, which is not the employee state directory of this device; remotecc left that directory as it is. Check it yourself: it may still hold a private key."
	const completeNote = "Uninstall is complete, but " + note
	const complete = "Uninstall is complete; check the directory named above yourself."
	answer := install.Result{Code: codes.StatePathUnsafe, Notes: []string{completeNote}, NextStep: complete,
		Fields: map[string]any{"archive": "/Users/alice/EmployeeWorkspace/remotecc/.archive/demo-20261210-090000"}, Detail: "employee state directory: not touched"}
	deps := Deps{Uninstall: func() install.Result { return answer }}
	// A script, and --json in a terminal.
	for _, c := range []struct {
		terminal bool
		args     []string
	}{{false, []string{"uninstall"}}, {true, []string{"--json", "uninstall"}}} {
		deps.StdoutIsTerminal = c.terminal
		stdout, stderr, exit := runCLI(Commands(), deps, c.args...)
		assertContract(t, loadSchema(t), stdout, stderr, exit, codes.StatePathUnsafe)
		want := `{"schema_version":1,"code":"STATE_PATH_UNSAFE","archive":"` + answer.Fields["archive"].(string) + `"}` + "\n"
		if stdout != want || !strings.Contains(stderr, completeNote) || !strings.Contains(stderr, "Uninstall is complete") {
			t.Errorf("%q: stdout %s, stderr %q", c.args, stdout, stderr)
		}
	}

	deps.StdoutIsTerminal = true
	stdout, _, _ := runCLI(Commands(), deps, "uninstall")
	if !strings.Contains(stdout, completeNote+"\n") || !strings.Contains(stdout, "Next step: "+complete) || strings.Count(stdout, "/Users/alice/x") != 1 {
		t.Errorf("terminal: stdout %q", stdout)
	}

	answer = install.Result{Code: codes.InternalError, Notes: []string{note}, Detail: "install directory: not removed: /x (cannot be removed: busy)"}
	stdout, _, _ = runCLI(Commands(), deps, "uninstall")
	if !strings.Contains(stdout, note+"\n") || !strings.Contains(stdout, "Next step: "+uninstallNextStep) {
		t.Errorf("entries left: stdout %q", stdout)
	}
	deps.StdoutIsTerminal = false
	stdout, stderr, exit := runCLI(Commands(), deps, "uninstall")
	assertContract(t, loadSchema(t), stdout, stderr, exit, codes.InternalError)
	if stdout != `{"schema_version":1,"code":"INTERNAL_ERROR"}`+"\n" || !strings.Contains(stderr, note) {
		t.Errorf("entries left: stdout %s, stderr %q", stdout, stderr)
	}
}
