package sshconfig

import (
	"bytes"
	"errors"
	"net/netip"
	"os"
	"slices"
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

// R4: Blocks finds every managed block of three whole lines, with LF,
// CRLF or no final line end, wherever it is; RemoveBlocks takes out those
// asked for and leaves every other byte.
func TestBlocks(t *testing.T) {
	const demo = "/Users/alice/EmployeeWorkspace/remotecc/demo/ssh_config"
	const other = "/Users/alice/EmployeeWorkspace/remotecc/other/ssh_config"
	block := func(p string) string {
		b, err := Block(p)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	crlf := func(s string) string { return strings.ReplaceAll(s, "\n", "\r\n") }
	b, o := block(demo), block(other)
	for name, tc := range map[string]struct {
		in string
		// want are the paths of the blocks found, and keep what is left
		// once they are all removed.
		want []string
		keep string
	}{
		"empty":             {"", nil, ""},
		"none":              {"Host a\n  User x\n", nil, "Host a\n  User x\n"},
		"one at the top":    {b + "Host a\r\n  User x \n", []string{demo}, "Host a\r\n  User x \n"},
		"in the middle":     {"Host a\n" + o + "Host b\n", []string{other}, "Host a\nHost b\n"},
		"three":             {b + "Host a\n" + o + b, []string{demo, other, demo}, "Host a\n"},
		"next to each":      {o + b + o, []string{other, demo, other}, ""},
		"CRLF":              {crlf(b + "Host a\n" + o), []string{demo, other}, "Host a\r\n"},
		"mixed line ends":   {BlockBegin + "\r\nInclude \"" + demo + "\"\n" + BlockEnd + "\r\nHost a", []string{demo}, "Host a"},
		"last without LF":   {"Host a\n" + strings.TrimSuffix(b, "\n"), []string{demo}, "Host a\n"},
		"last without CRLF": {"Host a\r\n" + strings.TrimSuffix(crlf(b), "\r\n"), []string{demo}, "Host a\r\n"},
		"indented marker":   {" " + BlockBegin + "\nHost a\n", nil, " " + BlockBegin + "\nHost a\n"},
		"marker in a line":  {"# " + BlockBegin + "\n", nil, "# " + BlockBegin + "\n"},
		"lone end marker":   {BlockEnd + "\n" + b, []string{demo}, BlockEnd + "\n"},
	} {
		found, err := Blocks([]byte(tc.in))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		var got []string
		for _, f := range found {
			got = append(got, f.Config)
			if !strings.HasPrefix(tc.in[f.Start:f.End], BlockBegin) || !strings.Contains(tc.in[f.Start:f.End], f.Config) {
				t.Errorf("%s: block %q", name, tc.in[f.Start:f.End])
			}
			if line := strings.Count(tc.in[:f.Start], "\n") + 1; f.Line != line {
				t.Errorf("%s: line %d, want %d", name, f.Line, line)
			}
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s: blocks %q, want %q", name, got, tc.want)
		}
		if out := RemoveBlocks([]byte(tc.in), found); string(out) != tc.keep {
			t.Errorf("%s: without the blocks %q, want %q", name, out, tc.keep)
		}
	}

	// Only the blocks asked for go, in any order; the result does not share
	// the input.
	in := []byte(b + "Host a\n" + o + "Host b\n" + b)
	found, err := Blocks(in)
	if err != nil || len(found) != 3 {
		t.Fatalf("%v, %v", found, err)
	}
	out := RemoveBlocks(in, []Found{found[2], found[1]})
	if string(out) != b+"Host a\nHost b\n" {
		t.Errorf("without the last two: %q", out)
	}
	in[0] = 'X'
	if out[0] != '#' {
		t.Error("shares the input")
	}
	if out := RemoveBlocks(in, nil); string(out) != string(in) {
		t.Errorf("without none: %q", out)
	}
}

// R4: a begin marker that does not start three lines of a managed block is
// a ShapeError with its line, whatever else config holds.
func TestBlocksShape(t *testing.T) {
	const demo = "/Users/alice/EmployeeWorkspace/remotecc/demo/ssh_config"
	b, err := Block(demo)
	if err != nil {
		t.Fatal(err)
	}
	inc := "Include \"" + demo + "\"\n"
	for name, tc := range map[string]struct {
		in   string
		line int
	}{
		"line added":          {BlockBegin + "\n" + inc + "  User root\n" + BlockEnd + "\n", 1},
		"end removed":         {"Host a\n" + BlockBegin + "\n" + inc + "Host b\n", 2},
		"cut after Include":   {string(b) + BlockBegin + "\n" + inc, 4},
		"marker alone":        {BlockBegin, 1},
		"Include edited":      {BlockBegin + "\nInclude \"" + demo + "\" \n" + BlockEnd + "\n", 1},
		"Include unquoted":    {BlockBegin + "\nInclude " + demo + "\n" + BlockEnd + "\n", 1},
		"Include relative":    {BlockBegin + "\nInclude \"demo/ssh_config\"\n" + BlockEnd + "\n", 1},
		"Include two paths":   {BlockBegin + "\nInclude \"/a\" \"/b\"\n" + BlockEnd + "\n", 1},
		"Include wildcard":    {BlockBegin + "\nInclude \"/a/*\"\n" + BlockEnd + "\n", 1},
		"Include empty":       {BlockBegin + "\nInclude \"\"\n" + BlockEnd + "\n", 1},
		"two begin markers":   {BlockBegin + "\n" + string(b), 1},
		"marker with spaces":  {BlockBegin + " \n" + inc + BlockEnd + "\n" + string(b), 0},
		"end marker indented": {BlockBegin + "\n" + inc + " " + BlockEnd + "\n", 1},
	} {
		found, err := Blocks([]byte(tc.in))
		if tc.line == 0 {
			// Not a marker: the line is the employee's.
			if err != nil || len(found) != 1 {
				t.Errorf("%s: %v, %v", name, found, err)
			}
			continue
		}
		var se *ShapeError
		if !errors.As(err, &se) || se.Line != tc.line || !errors.Is(err, ErrBlockShape) || found != nil {
			t.Errorf("%s: %v, %v; want line %d", name, found, err, tc.line)
		}
	}
}
