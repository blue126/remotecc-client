package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// events are lines of go test -json: "<action> <package> <test> <output>".
func events(lines ...string) string {
	var b strings.Builder
	for _, l := range lines {
		f := strings.SplitN(l, " ", 4)
		for len(f) < 4 {
			f = append(f, "")
		}
		fmt.Fprintf(&b, `{"Action":%q,"Package":%q,"Test":%q,"Output":%q}`+"\n", f[0], module+f[1], f[2], f[3])
	}
	return b.String()
}

func TestCheck(t *testing.T) {
	const list = "# a comment\n\nwindows | a | no adapter | epic 6: brings it\nany | b | run by TestC | helper: of TestC\n"
	skipped := func(pkg, name, message string) []string {
		return []string{"run " + pkg + " " + name, "output " + pkg + " " + name + "     x_test.go:12: " + message + "\n", "output " + pkg + " " + name + " --- SKIP: " + name + " (0.00s)\n", "skip " + pkg + " " + name}
	}
	good := []string{"start a", "run a TestOK", "pass a TestOK", "pass a", "start c", "skip c"}
	and := func(more ...string) []string { return append(slices.Clone(good), more...) }
	for name, tc := range map[string]struct {
		in, goos string
		want     string // in the output or the error, "" when all is well
	}{
		"all pass":            {events(good...), "linux", ""},
		"skip in the list":    {events(and(skipped("a", "TestA", "no adapter")...)...), "windows", ""},
		"subtest, any system": {events(and(skipped("b", "TestB/x_y", "run by TestC")...)...), "linux", ""},
		"another system":      {events(and(skipped("a", "TestA", "no adapter")...)...), "linux", "SKIPPED, and not in the list: a TestA\n    x_test.go:12: no adapter"},
		"another package":     {events(and(skipped("b", "TestA", "no adapter")...)...), "windows", "not in the list: b TestA"},
		"another message":     {events(and(skipped("a", "TestA", "no adapter today")...)...), "windows", "not in the list: a TestA"},
		"no message":          {events(and("run a TestA", "skip a TestA")...), "windows", "not in the list: a TestA"},
		"failure":             {events(and("run a TestF", "output a TestF wrong", "fail a TestF", "fail a")...), "linux", "FAILED a TestF\nwrong"},
		"package failure":     {events(and("start d", "output d  no such file", "fail d")...), "linux", "FAILED d\nno such file"},
		"does not compile":    {`{"ImportPath":"` + module + `d [x.test]","Action":"build-output","Output":"undefined: x"}` + "\n" + `{"ImportPath":"` + module + `d [x.test]","Action":"build-fail"}` + "\n" + events(and("start d", "fail d")...), "linux", "FAILED d\nundefined: x"},
		"crash":               {events(and("start d", "run d TestD", "output d TestD panic: x", "fail d")...), "linux", "NOT FINISHED d TestD\npanic: x"},
		"output ends early":   {events("start a", "run a TestOK", "pass a TestOK"), "linux", "NOT FINISHED a"},
		"nothing ran":         {events("start c", "skip c"), "linux", "no test ran"},
		"empty":               {"", "linux", "no test ran"},
		"another output":      {"ok a 0.1s\n", "linux", "not the output"},
	} {
		var out bytes.Buffer
		err := check(strings.NewReader(tc.in), list, tc.goos, &out)
		if got := fmt.Sprint(out.String(), err); (err != nil) != (tc.want != "") || !strings.Contains(got, tc.want) {
			t.Errorf("%s: %s, want %q", name, got, tc.want)
		}
	}
	for _, bad := range []string{"linux | a | no adapter", "linux | a | no adapter | ", "linux"} {
		if err := check(strings.NewReader(events(good...)), bad, "linux", new(bytes.Buffer)); err == nil {
			t.Errorf("the list %q passes", bad)
		}
	}
}

// TestList keeps the real list exact: every line names an existing package,
// and Linux and Windows wait only for the epics that bring their adapters.
func TestList(t *testing.T) {
	data, err := os.ReadFile("../../../test/skips.txt")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := allowed(string(data), "linux"); err != nil {
		t.Fatal(err)
	}
	for i, line := range strings.Split(string(data), "\n") {
		f := strings.Split(line, " | ")
		if len(f) != 4 || strings.HasPrefix(line, "#") {
			continue // allowed has looked at the form
		}
		want := map[string]string{"linux": "epic 5: ", "windows": "epic 6: ", "any": "helper: "}[f[0]]
		if want == "" || !strings.HasPrefix(f[3], want) {
			t.Errorf("line %d: %s with the reason %q", i+1, f[0], f[3])
		}
		if tests, _ := filepath.Glob("../../../" + f[1] + "/*_test.go"); len(tests) == 0 {
			t.Errorf("line %d: no tests in %s", i+1, f[1])
		}
	}
}
