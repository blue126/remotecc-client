package sshconfig

import (
	"bytes"
	"errors"
	"net/netip"
	"os"
	"testing"

	"github.com/blue126/remotecc-client/internal/core/bundle"
	"github.com/blue126/remotecc-client/internal/core/paths"
)

const stateDir = "/Users/alice/EmployeeWorkspace/remotecc/demo"

func part() bundle.EmployeePart {
	return bundle.EmployeePart{
		DeviceID:   "demo",
		SSHAlias:   "oci-hub-demo",
		SSHUser:    "employee",
		Gateway:    netip.MustParseAddr("192.0.2.10"),
		VMHostname: "oci-hub-alice",
		MoshPorts:  "60000:61000",
	}
}

func files(dir string) paths.EmployeeFileSet {
	return paths.EmployeeFileSet{ClientKey: dir + "/client-key", KnownHosts: dir + "/known_hosts", SSHConfig: dir + "/ssh_config"}
}

// R5: the ssh_config of the device equals the golden file byte for byte.
func TestDeviceGolden(t *testing.T) {
	want, err := os.ReadFile("testdata/ssh_config.golden")
	if err != nil {
		t.Fatal(err)
	}
	got, err := Device(part(), files(stateDir))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("ssh_config differs from the golden file:\n%s", got)
	}
}

func TestDeviceQuotesAndRefuses(t *testing.T) {
	got, err := Device(part(), files("/Users/a b/s"))
	if err != nil || !bytes.Contains(got, []byte("  IdentityFile \"/Users/a b/s/client-key\"\n")) ||
		!bytes.Contains(got, []byte("  UserKnownHostsFile \"/Users/a b/s/known_hosts\"\n")) {
		t.Errorf("space: %s, %v", got, err)
	}
	for _, dir := range []string{"/Users/a%d", "/Users/${HOME}", `/Users/a"b`, "/Users/a\nHost *", `/Users/a\b`, "/Users/a*", "rel"} {
		if _, err := Device(part(), files(dir)); !errors.Is(err, ErrPath) {
			t.Errorf("%q: %v", dir, err)
		}
	}
	p := part()
	p.VMHostname = "alice"
	if _, err := Device(p, files(stateDir)); !errors.Is(err, ErrHostname) {
		t.Errorf("hostname without prefix: %v", err)
	}
}

func TestBlockAndPrepend(t *testing.T) {
	block, err := Block(stateDir + "/ssh_config")
	if err != nil {
		t.Fatal(err)
	}
	want := "# BEGIN remotecc (managed, do not edit)\nInclude \"" + stateDir + "/ssh_config\"\n# END remotecc\n"
	if string(block) != want {
		t.Errorf("block %q", block)
	}
	old := []byte("Host x\n  User y\n")
	out, changed := Prepend(old, block)
	if !changed || string(out) != want+string(old) {
		t.Errorf("prepend %q, %v", out, changed)
	}
	// Already first: unchanged, not added twice.
	again, changed := Prepend(out, block)
	if changed || !bytes.Equal(again, out) {
		t.Errorf("second prepend %q, %v", again, changed)
	}
	// Empty and without a final newline.
	if out, _ := Prepend(nil, block); string(out) != want {
		t.Errorf("empty %q", out)
	}
	if out, _ := Prepend([]byte("Host z"), block); string(out) != want+"Host z" {
		t.Errorf("no newline %q", out)
	}
	// A block elsewhere stays, and a new one goes first.
	moved := append([]byte("Host a\n"), block...)
	if out, changed := Prepend(moved, block); !changed || string(out) != want+string(moved) {
		t.Errorf("block not first %q", out)
	}
	if _, err := Block("/a%b"); !errors.Is(err, ErrPath) {
		t.Errorf("unsafe include: %v", err)
	}
}
