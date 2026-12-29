// Command checktests reads the output of "go test -json ./..." on standard
// input and decides whether the tests of this platform passed (R12.13). A
// skipped test counts as a failure unless the list of allowed ones has it, so
// that a test cannot drop out unnoticed. .github/workflows/test.yml runs it.
//
//	go test -json ./... | checktests <list>
//
// Each line of the list is "<os> | <package> | <message> | <reason>": <os> as in
// GOOS, or "any"; <package> without the module path; <message> exactly as the
// test gives it to Skip, so that one line covers the tests of a package that
// wait for the same thing, and no other one. A line that begins with # is a
// comment.
//
// It prints the output of what failed, and the name of every skipped test. Exit code 0 when every test passed or
// was skipped as the list allows, else 1.
package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"runtime"
	"slices"
	"strings"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: go test -json ./... | checktests <list>")
		os.Exit(1)
	}
	list, err := os.ReadFile(os.Args[1])
	if err == nil {
		err = check(os.Stdin, string(list), runtime.GOOS, os.Stdout)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "checktests:", err)
		os.Exit(1)
	}
}

const module = "github.com/blue126/remotecc-client/"

// event is a line of go test -json.
type event struct {
	Action, Package, Test, Output, ImportPath, FailedBuild string
}

// test is a test, or with an empty name a package.
type test struct{ pkg, name string }

func (t test) String() string { return strings.TrimSpace(t.pkg + " " + t.name) }

// skip is a line of the list: tests of pkg that are skipped with message.
type skip struct{ pkg, message string }

// allowed returns the skips that the list allows on goos.
func allowed(list, goos string) (map[skip]bool, error) {
	out := map[skip]bool{}
	for i, line := range strings.Split(list, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Split(line, " | ")
		if len(f) != 4 || slices.ContainsFunc(f, func(s string) bool { return strings.TrimSpace(s) == "" }) {
			return nil, fmt.Errorf("line %d of the list has no reason, or is not complete", i+1)
		}
		if f[0] == goos || f[0] == "any" {
			out[skip{f[1], f[2]}] = false
		}
	}
	return out, nil
}

// said is a line that a test has logged.
var said = regexp.MustCompile(`^\s+\S+\.go:\d+: (.*)\n?$`)

// message returns what a skipped test gave to Skip: the last that it logged.
func message(output []string) string {
	for _, line := range slices.Backward(output) {
		if m := said.FindStringSubmatch(line); m != nil {
			return strings.TrimSpace(m[1])
		}
	}
	return ""
}

// check reads the events and returns an error unless all is well.
func check(in io.Reader, list, goos string, out io.Writer) error {
	allow, err := allowed(list, goos)
	if err != nil {
		return err
	}
	output := map[test][]string{}
	ended := map[test]string{} // the action that ended each
	var started, failed, skipped []test
	passed := 0
	r := bufio.NewReader(in)
	for {
		line, err := r.ReadString('\n')
		if strings.TrimSpace(line) != "" {
			var e event
			if json.Unmarshal([]byte(line), &e) != nil {
				return fmt.Errorf("not the output of go test -json: %q", line)
			}
			pkg := e.Package
			if pkg == "" { // the output of a build
				pkg, _, _ = strings.Cut(e.ImportPath, " ")
			}
			t := test{strings.TrimPrefix(pkg, module), e.Test}
			switch e.Action {
			case "start", "run":
				started = append(started, t)
			case "output", "build-output":
				output[t] = append(output[t], e.Output)
			case "pass", "fail", "skip":
				ended[t] = e.Action
				switch {
				case e.Action == "fail":
					failed = append(failed, t)
				case e.Action == "skip" && t.name != "": // a package without tests is skipped as well
					skipped = append(skipped, t)
				case e.Action == "pass" && t.name != "":
					passed++
				}
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
	}

	problems := 0
	for _, t := range failed {
		problems++
		fmt.Fprintf(out, "FAILED %s\n%s\n", t, strings.Join(output[t], ""))
	}
	for t, lines := range output { // a package that does not compile has no other event of its own
		if ended[t] == "" && !slices.Contains(started, t) && t.name == "" {
			fmt.Fprintf(out, "%s\n%s\n", t, strings.Join(lines, ""))
		}
	}
	for _, t := range started {
		if ended[t] == "" {
			problems++
			fmt.Fprintf(out, "NOT FINISHED %s\n%s\n", t, strings.Join(output[t], ""))
		}
	}
	for _, t := range skipped {
		k := skip{t.pkg, message(output[t])}
		if _, ok := allow[k]; ok {
			allow[k] = true
			fmt.Fprintf(out, "skipped %s: %s\n", t, k.message)
			continue
		}
		problems++
		fmt.Fprintf(out, "SKIPPED, and not in the list: %s\n%s\n", t, strings.Join(output[t], ""))
	}
	for k, seen := range allow {
		if !seen {
			fmt.Fprintf(out, "note: no test of %s was skipped with %q, which the list allows\n", k.pkg, k.message)
		}
	}
	fmt.Fprintf(out, "%d tests passed, %d skipped, %d problems\n", passed, len(skipped), problems)
	switch {
	case problems > 0:
		return errors.New("the tests of this platform did not pass")
	case passed == 0:
		return errors.New("no test ran")
	}
	return nil
}
