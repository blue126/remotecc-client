package archtest

import (
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/blue126/remotecc-client/internal/app/cli"
	"github.com/blue126/remotecc-client/internal/core/codes"
)

// The README is what the AI assistant of an employee goes by. It says the
// same in both languages: a command in a block is for the employee, one in
// the text for the assistant, which cannot type a password (R8).

// readmes are the two languages of the README.
var readmes = []string{"README.md", "README.zh-CN.md"}

// installScript is the only file of a release that the README may name.
const installScript = "https://github.com/blue126/remotecc-client/releases/latest/download/install.sh"

var (
	readmeBlock = regexp.MustCompile("(?ms)^```[^\n]*\n(.*?)^```$")
	readmeSpan  = regexp.MustCompile("`([^`\n]+)`")
	readmeStep  = regexp.MustCompile(`(?m)^### (\d+)\. `)
	// readmeCode is a word that looks like a result code: one with an
	// underscore anywhere, and any in capitals that is a span of its own.
	readmeCode    = regexp.MustCompile("\\b[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+\\b|`[A-Z][A-Z0-9]*`|\\(result code \\w+\\)")
	readmeCommand = regexp.MustCompile(`(?:^|[\s/])remotecc[ \t]+([^\s-]\S*)`)
	releaseURL    = regexp.MustCompile(`[\w./:-]*/releases\b[^\s)"'` + "`" + `]*`)
)

// readme is what the two languages have to agree on.
type readme struct {
	blocks []string
	// spans are the pieces of code in the text, sorted and each once: the
	// commands of the assistant, fields and result codes.
	spans, codes []string
}

// parseReadme returns the code of a README, and what is wrong with it.
func parseReadme(text string) (readme, []string) {
	var r readme
	var out []string
	report := func(format string, args ...any) { out = append(out, fmt.Sprintf(format, args...)) }
	sorted := func(set map[string]bool) []string { return slices.Sorted(maps.Keys(set)) }

	var steps []string
	for _, m := range readmeStep.FindAllStringSubmatch(text, -1) {
		steps = append(steps, m[1])
	}
	if !slices.Equal(steps, []string{"1", "2", "3", "4"}) {
		report("the steps are %q, want 1 to 4", steps)
	}

	for _, m := range readmeBlock.FindAllStringSubmatch(text, -1) {
		r.blocks = append(r.blocks, m[1])
	}
	prose := readmeBlock.ReplaceAllString(text, "")
	spans := map[string]bool{}
	for _, m := range readmeSpan.FindAllStringSubmatch(prose, -1) {
		spans[m[1]] = true
		if strings.HasPrefix(m[1], "sudo ") {
			report("%q is in the text, where the commands of the assistant are", m[1])
		}
	}
	r.spans = sorted(spans)

	found := map[string]bool{}
	for _, m := range readmeCode.FindAllString(text, -1) {
		code := strings.Trim(strings.TrimPrefix(m, "(result code "), "`)")
		found[code] = true
		if _, ok := codes.Lookup(codes.Code(code)); !ok {
			report("%s is not a result code", code)
		}
	}
	r.codes = sorted(found)
	if !strings.Contains(text, "](docs/contracts/result-codes.md)") {
		report("no link to the generated table of result codes")
	}

	for _, code := range append(slices.Clone(r.blocks), r.spans...) {
		for _, m := range readmeCommand.FindAllStringSubmatch(code, -1) {
			if !slices.ContainsFunc(cli.Commands(), func(c cli.Command) bool { return c.Name == m[1] }) {
				report("remotecc has no command %q", m[1])
			}
		}
	}

	// Only by the command line, and the same for every Mac.
	for _, url := range releaseURL.FindAllString(text, -1) {
		if url != installScript {
			report("%s is not the install script", url)
		}
	}
	if strings.Contains(text, "uname") {
		report("a script that looks at the platform")
	}
	return r, out
}

func readReadmes(t *testing.T) []string {
	t.Helper()
	var texts []string
	for _, name := range readmes {
		data, err := os.ReadFile(filepath.Join(repoRoot(t), name))
		if err != nil {
			t.Fatal(err)
		}
		texts = append(texts, string(data))
	}
	return texts
}

// differences returns what a and b do not agree on.
func differences(a, b readme) []string {
	var out []string
	for _, d := range []struct {
		what string
		a, b []string
	}{{"blocks", a.blocks, b.blocks}, {"code in the text", a.spans, b.spans}, {"result codes", a.codes, b.codes}} {
		if !slices.Equal(d.a, d.b) {
			out = append(out, fmt.Sprintf("the %s differ:\n%q\n%q", d.what, d.a, d.b))
		}
	}
	return out
}

func TestReadme(t *testing.T) {
	var parsed []readme
	for i, text := range readReadmes(t) {
		r, problems := parseReadme(text)
		for _, p := range problems {
			t.Errorf("%s: %s", readmes[i], p)
		}
		// Else the two could agree on nothing.
		if len(r.blocks) == 0 || len(r.spans) == 0 || len(r.codes) == 0 {
			t.Errorf("%s: found %d blocks, %d pieces of code and %d result codes", readmes[i], len(r.blocks), len(r.spans), len(r.codes))
		}
		parsed = append(parsed, r)
	}
	for _, d := range differences(parsed[0], parsed[1]) {
		t.Error(d)
	}
}

func TestReadmeProblems(t *testing.T) {
	good := readReadmes(t)[0]
	same, _ := parseReadme(good)
	const last = "## Good to know"
	for name, tc := range map[string]struct{ old, new, want string }{
		"missing step":            {"### 3. ", "### ", "the steps are"},
		"fifth step":              {last, "### 5. More\n\n" + last, "the steps are"},
		"unknown code":            {"`BUNDLE_NOT_FOUND`", "`BUNDLE_LOST`", "BUNDLE_LOST is not"},
		"unknown code, no span":   {"`BUNDLE_NOT_FOUND`", "BUNDLE_LOST", "BUNDLE_LOST is not"},
		"unknown code, one word":  {"- `INSTALLED`:", "- `DONE`:", "DONE is not"},
		"unknown code of a line":  {"(result code INSTALLED)", "(result code DONE)", "DONE is not"},
		"another code":            {"`BUNDLE_NOT_FOUND`", "`BUNDLE_INVALID`", "the result codes differ"},
		"no table of the codes":   {"docs/contracts/result-codes.md", "docs/codes.md", "no link"},
		"unknown command":         {"`remotecc verify --json`", "`remotecc check --json`", `no command "check"`},
		"unknown command, block":  {"sudo remotecc install --verbose", "sudo remotecc setup --verbose", `no command "setup"`},
		"another option":          {"`remotecc verify --json`", "`remotecc verify`", "the code in the text differ"},
		"sudo for the assistant":  {"`remotecc verify --json`", "`sudo remotecc verify --json`", "is in the text"},
		"web page of the release": {last, "[Releases](https://github.com/blue126/remotecc-client/releases/latest)\n\n" + last, "is not the install script"},
		"program of the release":  {last, installScript + "/../remotecc_darwin_arm64\n\n" + last, "is not the install script"},
		"platform":                {"sh \"$HOME", "uname -m; sh \"$HOME", "looks at the platform"},
		"another block":           {"(1).zip", "(2).zip", "the blocks differ"},
		"one more block":          {last, "```sh\nls\n```\n\n" + last, "the blocks differ"},
	} {
		if !strings.Contains(good, tc.old) {
			t.Errorf("%s: the README has no %q", name, tc.old)
			continue
		}
		r, problems := parseReadme(strings.ReplaceAll(good, tc.old, tc.new))
		problems = append(problems, differences(same, r)...)
		if !slices.ContainsFunc(problems, func(p string) bool { return strings.Contains(p, tc.want) }) {
			t.Errorf("%s: problems %q, want %q", name, problems, tc.want)
		}
	}
}
