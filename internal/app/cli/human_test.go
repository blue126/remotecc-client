package cli

import (
	"bytes"
	"slices"
	"strings"
	"testing"

	"github.com/blue126/remotecc-client/internal/app/install"
	"github.com/blue126/remotecc-client/internal/core/codes"
)

// terminal returns deps whose stdout is a terminal.
func terminal(d Deps) Deps {
	d.StdoutIsTerminal = true
	return d
}

// stubInstall answers every install with res and records the request.
func stubInstall(res install.Result, got *install.Request) func(install.Request) install.Result {
	return func(req install.Request) install.Result {
		if got != nil {
			*got = req
		}
		return res
	}
}

// installedResult is a successful install as the install role reports it.
var installedResult = install.Result{
	Code: codes.Installed,
	Fields: map[string]any{
		"registered_user": "alice", "vm_hostname": "rcc-e1", "desktop_url": "https://desktop.example/",
		"verify": codes.ConnectionVerified, "device_id": "d1", "version": "1.2.3",
	},
	Notes:   []string{install.LoginItemsReminder},
	LogPath: "/Library/Application Support/remotecc/logs/install.log",
}

func wantLines(t *testing.T, out string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(out, w+"\n") {
			t.Errorf("output lacks the line %q:\n%s", w, out)
		}
	}
}

func TestTerminalInstalled(t *testing.T) {
	deps := terminal(Deps{Install: stubInstall(installedResult, nil)})
	stdout, stderr, exit := runCLI(Commands(), deps, "install")
	if exit != 0 || stderr != "" {
		t.Fatalf("exit %d, stderr %q", exit, stderr)
	}
	e, _ := codes.Lookup(codes.Installed)
	want := strings.Join([]string{
		"✓ Installed: " + e.CLI.Meaning,
		"Employee: alice",
		"Workspace: rcc-e1",
		"Remote desktop: https://desktop.example/",
		install.LoginItemsReminder,
		"Next step: " + e.CLI.NextStep,
		"(result code INSTALLED)",
	}, "\n") + "\n"
	if stdout != want {
		t.Errorf("stdout:\n%s\nwant:\n%s", stdout, want)
	}
}

func TestTerminalFailureHidesTheDetail(t *testing.T) {
	failed := install.Result{
		Code:    codes.InstallRolledBack,
		Fields:  map[string]any{"dev_build": true},
		Notes:   []string{install.DevBuildWarning},
		Detail:  "the tunnel did not come up within 2m0s: no recent handshake",
		LogPath: "/var/log/install.log",
	}
	deps := terminal(Deps{Install: stubInstall(failed, nil)})
	stdout, stderr, exit := runCLI(Commands(), deps, "install")
	if exit != codes.InstallRolledBack.ExitCode() || stderr != "" {
		t.Fatalf("exit %d, stderr %q", exit, stderr)
	}
	wantLines(t, stdout, install.DevBuildWarning, "(result code INSTALL_ROLLED_BACK; details in /var/log/install.log)")
	if !strings.HasPrefix(stdout, "✗ Install rolled back: ") || strings.Contains(stdout, "tunnel did not") || strings.Contains(stdout, "{") {
		t.Errorf("stdout:\n%s", stdout)
	}

	// --verbose shows it, and needs no pointer to the log.
	stdout, _, _ = runCLI(Commands(), deps, "install", "--verbose")
	wantLines(t, stdout, "Detail:", "  "+failed.Detail, "(result code INSTALL_ROLLED_BACK)")

	// Without a log, the last line points to --verbose.
	failed.LogPath = ""
	deps = terminal(Deps{Install: stubInstall(failed, nil)})
	stdout, _, _ = runCLI(Commands(), deps, "install")
	wantLines(t, stdout, "(result code INSTALL_ROLLED_BACK; add --verbose for details)")
}

func TestTerminalInstallLines(t *testing.T) {
	for _, tc := range []struct {
		res  install.Result
		want []string
	}{
		{install.Result{Code: codes.NeedsAdmin, Fields: map[string]any{"command": "sudo remotecc install '/a b.zip'"}, Detail: "install needs root"},
			[]string{"Run: sudo remotecc install '/a b.zip'", "(result code NEEDS_ADMIN)"}},
		{install.Result{Code: codes.BundleAmbiguous, Fields: map[string]any{"candidates": []string{"device-bundle.zip", "device-bundle (1).zip"}}, Detail: "2 device bundles"},
			[]string{"Device bundles found:", "  device-bundle.zip", "  device-bundle (1).zip"}},
		{install.Result{Code: codes.InstalledVerifyFailed, Fields: map[string]any{"registered_user": "alice", "verify": codes.TLSPinFailed}, Detail: "verify answered TLS_PIN_FAILED"},
			[]string{"Employee: alice", "Connection check: Certificate fingerprint mismatch (TLS_PIN_FAILED): The certificate fingerprint of the remote desktop address differs from the device bundle's; the connection may be intercepted.", "What to do: Do not open that address or continue in the browser; contact your administrator."}},
	} {
		stdout, _, _ := runCLI(Commands(), terminal(Deps{Install: stubInstall(tc.res, nil)}), "install")
		wantLines(t, stdout, tc.want...)
	}
}

func TestTerminalShowsUsageErrors(t *testing.T) {
	stdout, stderr, exit := runCLI(Commands(), terminal(Deps{}), "install", "--force")
	if exit != codes.InvalidArgument.ExitCode() || stderr != "" {
		t.Fatalf("exit %d, stderr %q", exit, stderr)
	}
	wantLines(t, stdout, "  unknown option --force", "  "+installUsage, "(result code INVALID_ARGUMENT)")
}

func TestJSONOptionInATerminal(t *testing.T) {
	schema := loadSchema(t)
	var req install.Request
	deps := terminal(Deps{Install: stubInstall(installedResult, &req)})
	for _, args := range [][]string{{"--json", "install", "--verbose"}, {"install", "--json"}} {
		stdout, stderr, exit := runCLI(Commands(), deps, args...)
		assertContract(t, schema, stdout, stderr, exit, codes.Installed)
		if slices.Contains(req.Args, "--json") || slices.Contains(req.Args, "--verbose") {
			t.Errorf("%q reached install as %q", args, req.Args)
		}
	}
}

func TestScriptOutputSaysItOnce(t *testing.T) {
	stdout, stderr, _ := runCLI(Commands(), Deps{Install: stubInstall(installedResult, nil)}, "install")
	if !strings.HasPrefix(stdout, `{"schema_version":1,"code":"INSTALLED"`) {
		t.Errorf("stdout %q", stdout)
	}
	want := "remotecc: " + install.LoginItemsReminder + "\n" + explanation(codes.Installed)
	if stderr != want {
		t.Errorf("stderr %q, want %q", stderr, want)
	}
}

func TestTerminalVersionAndHelp(t *testing.T) {
	stdout, _, exit := runCLI(Commands(), terminal(Deps{Version: "4.5.6"}), "version")
	if stdout != "remotecc 4.5.6\n" || exit != 0 {
		t.Errorf("version: %q, exit %d", stdout, exit)
	}
	stdout, _, exit = runCLI(Commands(), terminal(Deps{}), "help")
	if stdout != usage(Commands()) || exit != 0 {
		t.Errorf("help: %q, exit %d", stdout, exit)
	}
}

func TestTerminalStatusAndVerify(t *testing.T) {
	deps := terminal(fixtureDeps())
	stdout, _, exit := runCLI(Commands(), deps, "status")
	if exit != 0 || strings.Contains(stdout, "result code") {
		t.Errorf("status: exit %d\n%s", exit, stdout)
	}
	wantLines(t, stdout, "Tunnel: up", "Route: 主线路", "Auto check: on", "Workspace: "+fxVM, "Version: client 1.2.3-fixture, daemon 1.2.3")

	needsSSH(t)
	stdout, _, exit = runCLI(Commands(), deps, "verify")
	if exit != 0 {
		t.Errorf("verify: exit %d\n%s", exit, stdout)
	}
	wantLines(t, stdout, "Checks: daemon ✓ · tunnel ✓ · handshake ✓ · certificate ✓ · ssh ✓ · workspace ✓", "Workspace: "+fxVM, "(result code CONNECTION_VERIFIED)")
}

func TestTerminalStdoutWriteFailure(t *testing.T) {
	var errOut bytes.Buffer
	exit := run(Commands(), []string{"version"}, &failingWriter{}, &errOut, terminal(Deps{Version: "1"}))
	if exit != codes.InternalError.ExitCode() || !strings.Contains(errOut.String(), "could not be written") {
		t.Errorf("exit %d, stderr %q", exit, errOut.String())
	}
}

func TestSplitOptions(t *testing.T) {
	rest, o := splitOptions([]string{"--verbose", "install", "--json", "a.zip", "--json"})
	if !slices.Equal(rest, []string{"install", "a.zip"}) || !o.json || !o.verbose {
		t.Errorf("%q %+v", rest, o)
	}
}
