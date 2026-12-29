package archtest

import (
	"fmt"
	"go/build"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// The workflows run on the public repository, where whoever takes over an
// action or a token could change a release. They hold nothing worth taking:
// they read, use only actions at a fixed commit, and know no secret (R12.11).

var (
	usesLine    = regexp.MustCompile(`^\s*(?:-\s+)?["']?uses["']?\s*:\s*(.*?)\s*$`)
	pinnedUse   = regexp.MustCompile(`^[\w.-]+/[\w./-]+@[0-9a-f]{40}( # v\d+\.\d+\.\d+)?$`)
	triggerLine = regexp.MustCompile(`(?m)^on:\n((?:  .*\n|\n)+)`)
	eventLine   = regexp.MustCompile(`(?m)^  ([\w-]+):`)
	runnerWord  = regexp.MustCompile(`self-hosted`)
	valueLine   = regexp.MustCompile(`^\s+(?:name|runs-on|ref|[A-Z_]+): (?:refs/tags/)?\$\{\{[^{}]*\}\}$`)
	expression  = regexp.MustCompile(`\$\{\{\s*(.*?)\s*\}\}`)
)

// expressions are the values a workflow may take from GitHub. github.token is
// the token of the job, which can do no more than its permissions.
var expressions = []string{"matrix.name", "matrix.runner", "inputs.tag", "github.token", "env.TAG"}

// workflowProblems returns what a workflow with the events may not do.
func workflowProblems(text string, events ...string) []string {
	var out []string
	report := func(format string, args ...any) { out = append(out, fmt.Sprintf(format, args...)) }
	lines := strings.Split(text, "\n")
	permissions := 0
	for i, line := range lines {
		code := line
		if at := strings.Index(line, "#"); at >= 0 && strings.TrimSpace(line[:at]) == "" {
			continue // a comment
		}
		if m := usesLine.FindStringSubmatch(code); m != nil && !pinnedUse.MatchString(m[1]) {
			report("line %d: %q is not an action at a full commit ID", i+1, m[1])
		}
		if strings.Contains(code, "uses") && strings.Contains(code, "@") && usesLine.FindString(code) == "" {
			report("line %d: an action in a form that is not checked", i+1)
		}
		if strings.Contains(code, "permissions") {
			permissions++
			if line != "permissions:" || i+2 >= len(lines) || lines[i+1] != "  contents: read" || strings.HasPrefix(lines[i+2], " ") {
				report("line %d: permissions other than contents: read for the whole workflow", i+1)
			}
		}
		if strings.Contains(strings.ToLower(code), "secrets") {
			report("line %d: refers to a secret", i+1)
		}
		if runnerWord.MatchString(code) {
			report("line %d: runs on a computer that is not GitHub's", i+1)
		}
		for _, m := range expression.FindAllStringSubmatch(code, -1) {
			if !slices.Contains(expressions, m[1]) {
				report("line %d: the expression %s", i+1, m[1])
			}
		}
		// Text of others in a script could run as a part of it.
		if strings.Contains(code, "${{") && !valueLine.MatchString(code) {
			report("line %d: an expression that is not the whole value of a key", i+1)
		}
	}
	if permissions != 1 {
		report("%d blocks of permissions, want 1", permissions)
	}
	var found []string
	if m := triggerLine.FindStringSubmatch(text); m != nil {
		for _, e := range eventLine.FindAllStringSubmatch(m[1], -1) {
			found = append(found, e[1])
		}
	}
	if !slices.Equal(found, events) {
		report("started by %q, want %q", found, events)
	}
	return out
}

func readWorkflow(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(repoRoot(t), ".github", "workflows", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestWorkflows(t *testing.T) {
	events := map[string][]string{
		"test.yml":                      {"push", "workflow_dispatch"},
		"weekly-vulnerability-scan.yml": {"schedule", "workflow_dispatch"},
	}
	entries, err := os.ReadDir(filepath.Join(repoRoot(t), ".github", "workflows"))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		want, ok := events[e.Name()]
		if !ok {
			t.Errorf("%s is not known here", e.Name())
			continue
		}
		delete(events, e.Name())
		for _, p := range workflowProblems(readWorkflow(t, e.Name()), want...) {
			t.Errorf("%s: %s", e.Name(), p)
		}
	}
	for name := range events {
		t.Errorf("there is no %s", name)
	}

	// What scripts/release-client of the private repository relies on.
	for _, want := range []string{"    branches: [main]\n    tags: ['v*']\n", "          - name: linux\n            runner: ubuntu-latest\n",
		"          - name: windows\n            runner: windows-latest\n", "    name: ${{ matrix.name }}\n", "          go test -timeout 30m -json ./... | \"$RUNNER_TEMP/checktests.exe\" test/skips.txt\n", "        shell: bash\n"} {
		if !strings.Contains(readWorkflow(t, "test.yml"), want) {
			t.Errorf("test.yml lacks %q", want)
		}
	}
	// The log is public.
	if !strings.Contains(readWorkflow(t, "weekly-vulnerability-scan.yml"), "scan-vulnerabilities --quiet release\n") {
		t.Error("the weekly scan does not leave out what it found")
	}
}

func TestWorkflowProblems(t *testing.T) {
	good := readWorkflow(t, "test.yml")
	replaced := func(old, new string) string {
		if !strings.Contains(good, old) {
			t.Fatalf("test.yml has no %q", old)
		}
		return strings.Replace(good, old, new, 1)
	}
	const checkout = "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1"
	for name, text := range map[string]string{
		"tag of an action":     replaced(checkout, "actions/checkout@v7"),
		"short commit":         replaced(checkout, "actions/checkout@3d3c42e"),
		"branch behind the ID": replaced(checkout+" # v7.0.1", "actions/checkout@main # "+checkout[17:]),
		"local action":         replaced(checkout, "./action"),
		"flow style":           replaced("- uses: "+checkout, "- {uses: "+checkout+"}"),
		"write":                replaced("contents: read", "contents: write"),
		"more permissions":     replaced("  contents: read\n", "  contents: read\n  actions: write\n"),
		"no permissions":       replaced("permissions:\n  contents: read\n", ""),
		"job permissions":      replaced("    timeout-minutes", "    permissions: write-all\n    timeout-minutes"),
		"secret":               replaced("persist-credentials: false", "token: ${{ secrets.X }}"),
		"all secrets":          replaced("persist-credentials: false", "x: ${{ toJSON(secrets) }}"),
		"another trigger":      replaced("  workflow_dispatch:\n", "  workflow_dispatch:\n  pull_request_target:\n"),
		"no trigger":           replaced("  workflow_dispatch:\n", ""),
		"input in a script":    replaced("run: go vet ./...", "run: go vet ${{ inputs.tag }}"),
		"input in a block":     replaced("          go build", "          echo ${{ inputs.tag }}\n          go build"),
		"own runner":           replaced("runner: ubuntu-latest", "runner: self-hosted"),
	} {
		if len(workflowProblems(text, "push", "workflow_dispatch")) == 0 {
			t.Errorf("%s: no problem", name)
		}
	}
	if p := workflowProblems(good, "push", "workflow_dispatch"); len(p) != 0 {
		t.Errorf("test.yml: %q", p)
	}
}

// TestToolchain has every place build with the Go version of go.mod (R12.6),
// for the same platforms.
func TestToolchain(t *testing.T) {
	root := repoRoot(t)
	read := func(name string) string { return string(readForScan(t, root, name)) }
	if !regexp.MustCompile(`(?m)^toolchain go\d+\.\d+\.\d+$`).MatchString(read("go.mod")) {
		t.Error("go.mod names no exact toolchain")
	}
	const fromModule = `$1 == "toolchain" { print $2 }`
	for _, name := range []string{"scripts/check", "scripts/scan-vulnerabilities", ".github/workflows/test.yml", "Makefile"} {
		text := strings.ReplaceAll(read(name), "$$", "$")
		if !strings.Contains(text, fromModule) || !strings.Contains(text, "env GOVERSION") {
			t.Errorf("%s does not take the toolchain from go.mod, or does not check it", name)
		}
	}
	targets := strings.Join(releaseTargets, " ")
	if !strings.Contains(read("Makefile"), "\nTARGETS := "+targets+"\n") || !strings.Contains(read("scripts/scan-vulnerabilities"), "\ntargets=\""+targets+"\"\n") {
		t.Errorf("Makefile and scan-vulnerabilities are not both for %s", targets)
	}
}

// leftOut are the test files that a build constraint leaves out on Linux or
// Windows, with the reason. Like a skipped test (test/skips.txt), a test must
// not drop out there unnoticed. The tests of the macOS adapters are in files
// named *_darwin_test.go.
var leftOut = map[string]struct{ on, reason string }{
	"internal/app/cli/daemon_unix_test.go":     {"windows", "sends signals, which Windows does not have"},
	"internal/core/control/unixclient_test.go": {"windows", "Unix sockets; Windows has a named pipe (epic 6)"},
	"internal/core/control/unixsock_test.go":   {"windows", "Unix sockets; Windows has a named pipe (epic 6)"},
	"test/installer/installer_test.go":         {"linux windows", "install.sh is for macOS"},
	"test/memory/memory_test.go":               {"linux windows", "takes ten minutes; scripts/check runs it"},
	"test/releasekey/releasekey_test.go":       {"windows", "a script that runs on the Mac of the owner"},
}

func TestNoTestFileIsLeftOut(t *testing.T) {
	root := repoRoot(t)
	seen := map[string]bool{}
	for _, f := range repositoryFiles(t, root) {
		if !strings.HasSuffix(f, "_test.go") || strings.HasSuffix(f, "_darwin_test.go") || under(f, "prototype") {
			continue
		}
		for _, goos := range []string{"linux", "windows"} {
			c := build.Default
			c.GOOS, c.GOARCH, c.CgoEnabled = goos, "amd64", false
			dir, name := filepath.Split(filepath.Join(root, filepath.FromSlash(f)))
			built, err := c.MatchFile(dir, name)
			if err != nil {
				t.Fatal(err)
			}
			if !built {
				seen[goos+" "+f] = true
				if !slices.Contains(strings.Fields(leftOut[f].on), goos) {
					t.Errorf("%s is not built on %s", f, goos)
				}
			}
		}
	}
	for f, out := range leftOut {
		for _, goos := range strings.Fields(out.on) {
			if !seen[goos+" "+f] {
				t.Errorf("leftOut has %s, which is built on %s or is not there", f, goos)
			}
		}
	}
}
