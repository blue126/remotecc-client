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
