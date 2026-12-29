package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/blue126/remotecc-client/internal/app/install"
	"github.com/blue126/remotecc-client/internal/core/codes"
	"github.com/blue126/remotecc-client/internal/port/fake"
)

// fixtureInstall runs the real install role on a machine where the process
// is not elevated: it answers NEEDS_ADMIN before it uses any other port.
func fixtureInstall(req install.Request) install.Result {
	return install.Run(install.Deps{Version: "1.2.3-fixture", Env: &fake.Env{}}, req)
}

func TestParseInstall(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		args []string
		want install.Request
	}{
		{nil, install.Request{}},
		{[]string{absolute("a", "device-bundle.zip")}, install.Request{BundlePath: absolute("a", "device-bundle.zip")}},
		{[]string{"rel/device-bundle (1).zip"}, install.Request{BundlePath: filepath.Join(wd, "rel/device-bundle (1).zip")}},
		{[]string{"--user", "alice"}, install.Request{User: "alice"}},
		{[]string{"--user=alice", "--allow-dev-build", absolute("b.zip")}, install.Request{User: "alice", AllowDevBuild: true, BundlePath: absolute("b.zip")}},
		{[]string{absolute("x") + "/../b.zip", "--allow-dev-build", "--allow-dev-build"}, install.Request{AllowDevBuild: true, BundlePath: absolute("b.zip")}},
	} {
		got, detail := parseInstall(tc.args)
		tc.want.Args = append([]string{}, tc.args...)
		if detail != "" || !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%q: %+v %q, want %+v", tc.args, got, detail, tc.want)
		}
	}
	for _, args := range [][]string{
		{"--user"},
		{"--user", ""},
		{"--user", "--allow-dev-build"},
		{"--user="},
		{"--user", "a", "--user", "b"},
		{"--user=a", "--user", "b"},
		{"-u", "alice"},
		{"--force"},
		{"a.zip", "b.zip"},
		{""},
	} {
		if _, detail := parseInstall(args); detail == "" {
			t.Errorf("%q accepted", args)
		}
	}
}

func TestInstallCommand(t *testing.T) {
	var got []install.Request
	deps := Deps{Install: func(req install.Request) install.Result {
		got = append(got, req)
		return install.Result{Code: codes.Installed, Fields: map[string]any{
			"registered_user": "alice", "device_id": "demo", "vm_hostname": "oci-hub-demo", "desktop_url": "https://192.0.2.10:8443/",
			"version": "1.2.3", "verify": codes.ConnectionVerified, "dev_build": true,
		}, Detail: install.DevBuildWarning + "\n" + install.LoginItemsReminder}
	}}
	stdout, stderr, exit := runCLI(Commands(), deps, "install", absolute("d", "device-bundle.zip"), "--user", "alice", "--allow-dev-build")
	if exit != 0 || len(got) != 1 || got[0].BundlePath != absolute("d", "device-bundle.zip") || got[0].User != "alice" || !got[0].AllowDevBuild {
		t.Fatalf("exit %d, requests %+v", exit, got)
	}
	var line map[string]any
	if err := json.Unmarshal([]byte(stdout), &line); err != nil || line["code"] != "INSTALLED" || line["registered_user"] != "alice" ||
		line["verify"] != "CONNECTION_VERIFIED" || line["vm_hostname"] != "oci-hub-demo" || line["desktop_url"] != "https://192.0.2.10:8443/" ||
		line["device_id"] != "demo" || line["version"] != "1.2.3" || line["dev_build"] != true {
		t.Errorf("stdout %s", stdout)
	}
	if !strings.Contains(stderr, install.DevBuildWarning) || !strings.Contains(stderr, install.LoginItemsReminder) {
		t.Errorf("stderr %q", stderr)
	}

	// Wrong arguments never reach the role.
	stdout, stderr, exit = runCLI(Commands(), deps, "install", "--bogus")
	if exit != codes.InvalidArgument.ExitCode() || len(got) != 1 || !strings.Contains(stdout, "INVALID_ARGUMENT") || !strings.Contains(stderr, "remotecc install") {
		t.Errorf("exit %d, stdout %s, stderr %q", exit, stdout, stderr)
	}

	// Without the role.
	stdout, _, _ = runCLI(Commands(), Deps{}, "install")
	if !strings.Contains(stdout, "UNSUPPORTED_ENVIRONMENT") {
		t.Errorf("stdout %s", stdout)
	}
}

// R4: a person sees the next step install gives when it could not clean
// up after another device, in place of the registry's; scripts keep the
// registry's text on stderr.
func TestInstallNextStep(t *testing.T) {
	const next = "The tunnel is installed and verified, but /Users/alice/EmployeeWorkspace/remotecc/laptop, the employee state directory of device laptop used on this Mac before, was not archived: /Users/alice/EmployeeWorkspace/remotecc/laptop/sub is not a plain file. Fix that, then run the install again."
	answer := install.Result{Code: codes.StatePathUnsafe, NextStep: next, Fields: map[string]any{"registered_user": "alice"},
		Detail: "other device laptop: not archived"}
	deps := Deps{StdoutIsTerminal: true, Install: func(install.Request) install.Result { return answer }}
	stdout, _, _ := runCLI(Commands(), deps, "install")
	e, _ := codes.Lookup(codes.StatePathUnsafe)
	if !strings.Contains(stdout, "Next step: "+next+"\n") || strings.Contains(stdout, e.CLI.NextStep) {
		t.Errorf("stdout %q", stdout)
	}

	deps.StdoutIsTerminal = false
	stdout, stderr, exit := runCLI(Commands(), deps, "install")
	assertContract(t, loadSchema(t), stdout, stderr, exit, codes.StatePathUnsafe)

	// Without it, the registry's next step.
	answer.NextStep = ""
	deps.StdoutIsTerminal = true
	stdout, _, _ = runCLI(Commands(), deps, "install")
	if !strings.Contains(stdout, "Next step: "+e.CLI.NextStep) {
		t.Errorf("stdout %q", stdout)
	}
}

// R2: NEEDS_ADMIN gives the command to copy, with the arguments as typed,
// on stdout and on stderr.
func TestInstallNeedsAdmin(t *testing.T) {
	stdout, stderr, exit := runCLI(Commands(), fixtureDeps(), "install", "my bundle.zip", "--user=alice")
	assertContract(t, loadSchema(t), stdout, stderr, exit, codes.NeedsAdmin)
	const cmd = "sudo remotecc install 'my bundle.zip' --user=alice"
	want := `{"schema_version":1,"code":"NEEDS_ADMIN","command":"` + cmd + `"}` + "\n"
	if stdout != want {
		t.Errorf("stdout %s\nwant   %s", stdout, want)
	}
	if !strings.Contains(stderr, cmd) {
		t.Errorf("stderr %q", stderr)
	}
}
