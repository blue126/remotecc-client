package cli

import (
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/blue126/remotecc-client/internal/core/bundle"
	"github.com/blue126/remotecc-client/internal/core/control"
	"github.com/blue126/remotecc-client/internal/core/paths"
	"github.com/blue126/remotecc-client/internal/core/sshconfig"
	"github.com/blue126/remotecc-client/internal/core/verify"
)

// Install (1.13) writes the Host entry; verify (1.11) and entering the
// workspace (1.14) name the workspace by their own rules. Both names have to
// be on the Host line install writes, or ssh finds no entry.
func TestWorkspaceNamesMatchTheDeviceSSHConfig(t *testing.T) {
	needsSSH(t)
	dir := absolute("Users", "alice", "EmployeeWorkspace", "remotecc", "demo")
	part := bundle.EmployeePart{
		DeviceID: "demo", SSHAlias: "oci-hub-demo", SSHUser: "employee",
		Gateway: netip.MustParseAddr("192.0.2.10"), VMHostname: "oci-hub-alice", MoshPorts: "60000:61000",
	}
	files, err := paths.EmployeeFiles(dir)
	if err != nil {
		t.Fatal(err)
	}
	config, err := sshconfig.Device(part, files)
	if err != nil {
		t.Fatal(err)
	}
	first, _, _ := strings.Cut(string(config), "\n")
	names := strings.Fields(strings.TrimPrefix(first, "Host "))
	if !strings.HasPrefix(first, "Host ") || len(names) == 0 {
		t.Fatalf("first line %q", first)
	}

	// verify: the word after "--".
	args := verify.SSHCommand(dir, part.VMHostname).Args
	at := slices.Index(args, "--")
	if at < 0 || at+1 >= len(args) || !slices.Contains(names, args[at+1]) {
		t.Errorf("verify targets %v, the Host line declares %q", args, names)
	}

	// Entering the workspace: the target workspaceOf derives from status.
	vm := part.VMHostname
	target, sshConfig, ok := workspaceOf(control.StatusData{VMHostname: &vm, EmployeeStateDir: dir})
	if !ok || !slices.Contains(names, target) || sshConfig != files.SSHConfig {
		t.Errorf("mosh targets %q with %q, the Host line declares %q", target, sshConfig, names)
	}
}
