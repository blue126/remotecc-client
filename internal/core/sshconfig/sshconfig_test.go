package sshconfig

import (
	"bytes"
	"errors"
	"net/netip"
	"os"
	"strings"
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

func TestRemoveIncludeLine(t *testing.T) {
	const target = "/Users/alice/EmployeeWorkspace/devices/oci-hub/demo/ssh_config"
	inc := `Include "` + target + `"`
	for name, tc := range map[string]struct {
		in, want string
		removed  bool
	}{
		"first":          {inc + "\nHost a\n", "Host a\n", true},
		"middle":         {"Host a\n" + inc + "\nHost b\n", "Host a\nHost b\n", true},
		"last no LF":     {"Host a\n" + inc, "Host a\n", true},
		"CRLF":           {"Host a\r\n" + inc + "\r\nHost b\r\n", "Host a\r\nHost b\r\n", true},
		"several":        {inc + "\nHost a\n" + inc + "\n\n" + inc + "\r\n", "Host a\n\n", true},
		"only":           {inc + "\n", "", true},
		"none":           {"Host a\n", "Host a\n", false},
		"empty":          {"", "", false},
		"indented":       {"  " + inc + "\n", "  " + inc + "\n", false},
		"trailing space": {inc + " \n", inc + " \n", false},
		"unquoted":       {"Include " + target + "\n", "Include " + target + "\n", false},
		"lower case":     {`include "` + target + "\"\n", `include "` + target + "\"\n", false},
		"other target":   {`Include "` + target + `.bak"` + "\n", `Include "` + target + `.bak"` + "\n", false},
		"other bytes":    {"Host a\n\tUser x \r\n# " + inc + "\n" + inc + "\n", "Host a\n\tUser x \r\n# " + inc + "\n", true},
	} {
		got, removed := RemoveIncludeLine([]byte(tc.in), target)
		if string(got) != tc.want || removed != tc.removed {
			t.Errorf("%s: %q, %v; want %q, %v", name, got, removed, tc.want, tc.removed)
		}
	}
	if got, removed := RemoveIncludeLine([]byte("Include \"\"\n"), ""); removed || string(got) != "Include \"\"\n" {
		t.Errorf("empty target: %q, %v", got, removed)
	}
}

func TestRemoveBlock(t *testing.T) {
	block, err := Block("/Users/alice/EmployeeWorkspace/remotecc/demo/ssh_config")
	if err != nil {
		t.Fatal(err)
	}
	b := string(block)
	other, err := Block("/Users/alice/EmployeeWorkspace/remotecc/other/ssh_config")
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		in, want string
		found    bool
		err      error
	}{
		"block and rest": {b + "Host a\r\n  User x \n", "Host a\r\n  User x \n", true, nil},
		"block only":     {b, "", true, nil},
		"block twice":    {b + b, b, true, nil},
		"no block":       {"Host a\n" + b, "Host a\n" + b, false, nil},
		"empty":          {"", "", false, nil},
		"other block":    {string(other) + "Host a\n", string(other) + "Host a\n", false, ErrBlockChanged},
		"edited block":   {BlockBegin + "\nInclude \"/x\"\nHost a\n" + BlockEnd + "\n", BlockBegin + "\nInclude \"/x\"\nHost a\n" + BlockEnd + "\n", false, ErrBlockChanged},
		"marker cut":     {strings.TrimSuffix(b, "\n"), strings.TrimSuffix(b, "\n"), false, ErrBlockChanged},
		"indented":       {" " + b, " " + b, false, nil},
	} {
		got, found, err := RemoveBlock([]byte(tc.in), block)
		if string(got) != tc.want || found != tc.found || !errors.Is(err, tc.err) || (tc.err == nil) != (err == nil) {
			t.Errorf("%s: %q, %v, %v; want %q, %v, %v", name, got, found, err, tc.want, tc.found, tc.err)
		}
	}
	// The result does not share the input.
	in := []byte(b + "Host a\n")
	got, _, _ := RemoveBlock(in, block)
	in[len(b)] = 'X'
	if string(got) != "Host a\n" {
		t.Errorf("shares input: %q", got)
	}
}
