package archtest

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// The tests in this file are about what the program links, which commands it
// runs, when it reads its standard input and what it asks for.

// releaseTargets are the platforms of a release.
var releaseTargets = []string{
	"darwin/amd64", "darwin/arm64", "linux/amd64", "linux/arm64", "windows/amd64", "windows/arm64",
}

// linkedModules are the only modules that may be linked into the program, on
// any platform (R14.1). A new one needs a look at what it does: the program
// runs as root and connects to nothing but the Hub and the releases.
var linkedModules = map[string]string{
	"github.com/blue126/remotecc-client": "the program itself",

	"golang.zx2c4.com/wireguard":   "the tunnel",
	"golang.zx2c4.com/wintun":      "the network interface of the tunnel on Windows",
	"golang.org/x/net":             "used by wireguard and crypto",
	"golang.org/x/crypto":          "the ciphers of the tunnel, and signatures",
	"golang.org/x/sys":             "system calls",
	"golang.org/x/sync":            "used by the status screen",
	"github.com/kardianos/service": "the LaunchDaemon on macOS (AD-11)",

	"charm.land/bubbletea/v2":               "the status screen",
	"charm.land/lipgloss/v2":                "the status screen, layout",
	"github.com/charmbracelet/colorprofile": "the status screen, colors",
	"github.com/charmbracelet/ultraviolet":  "the status screen, drawing",
	"github.com/charmbracelet/x/ansi":       "the status screen, control sequences",
	"github.com/charmbracelet/x/term":       "the status screen, terminal modes",
	"github.com/charmbracelet/x/termios":    "the status screen, terminal modes",
	"github.com/charmbracelet/x/windows":    "the status screen, terminal modes on Windows",
	"github.com/clipperhouse/displaywidth":  "the status screen, width of characters",
	"github.com/clipperhouse/uax29/v2":      "the status screen, width of characters",
	"github.com/lucasb-eyer/go-colorful":    "the status screen, colors",
	"github.com/mattn/go-runewidth":         "the status screen, width of characters",
	"github.com/muesli/cancelreader":        "the status screen, input",
	"github.com/rivo/uniseg":                "the status screen, width of characters",
	"github.com/xo/terminfo":                "the status screen, colors",
}

func TestLinkedModules(t *testing.T) {
	root := repoRoot(t)
	used := map[string]bool{}
	for _, target := range releaseTargets {
		goos, goarch, _ := strings.Cut(target, "/")
		cmd := exec.Command("go", "list", "-deps", "-f", "{{with .Module}}{{.Path}}{{end}}", "./cmd/remotecc")
		cmd.Dir = root
		cmd.Env = append(os.Environ(), "GOOS="+goos, "GOARCH="+goarch, "CGO_ENABLED=0")
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("%s: go list: %v", target, err)
		}
		for _, m := range strings.Fields(string(out)) {
			if linkedModules[m] == "" && !used[m] {
				t.Errorf("%s: the program links %s, which is not in linkedModules", target, m)
			}
			used[m] = true
		}
	}
	for m := range linkedModules {
		if !used[m] {
			t.Errorf("linkedModules has %s, which the program does not link", m)
		}
	}
}

// finding is a place in the source that breaks a rule.
type finding struct {
	file string
	line int
	what string
}

func (f finding) String() string { return fmt.Sprintf("%s:%d: %s", f.file, f.line, f.what) }

// findInSource calls look for every node of every production file below the
// directories dirs of root.
func findInSource(t *testing.T, root string, dirs []string, look func(file string, n ast.Node) string) []finding {
	t.Helper()
	var found []finding
	fset, files := token.NewFileSet(), 0
	err := walkGoFiles(root, func(p, rel string) error {
		if !slices.ContainsFunc(dirs, func(d string) bool { return under(rel, d) }) {
			return nil
		}
		files++
		f, err := parser.ParseFile(fset, p, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		ast.Inspect(f, func(n ast.Node) bool {
			if _, ok := n.(*ast.ImportSpec); ok || n == nil {
				return false
			}
			if what := look(rel, n); what != "" {
				found = append(found, finding{rel, fset.Position(n.Pos()).Line, what})
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if files == 0 {
		t.Fatalf("no file below %q", dirs)
	}
	return found
}

// stringValue returns the value of a string literal.
func stringValue(n ast.Node) (string, bool) {
	lit, ok := n.(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING {
		return "", false
	}
	v, err := strconv.Unquote(lit.Value)
	return v, err == nil
}

// programDirs hold the source of the program.
var programDirs = []string{"cmd", "internal/app", "internal/buildinfo", "internal/core", "internal/platform", "internal/port"}

// systemCommands are the commands of the system that the program may name, by
// absolute path, and where (AD-3).
var systemCommands = map[string]string{
	"/bin/ls":                "internal/platform/darwin/controllistener_darwin.go",
	"/bin/chmod":             "internal/platform/darwin/controllistener_darwin.go",
	"/usr/bin/id":            "internal/platform/darwin/controllistener_darwin.go",
	"/usr/bin/dsmemberutil":  "internal/platform/darwin/controllistener_darwin.go",
	"/usr/bin/open":          "internal/platform/darwin/browser_darwin.go",
	"/sbin/ifconfig":         "internal/platform/darwin/netconfig_darwin.go",
	"/sbin/route":            "internal/platform/darwin/netconfig_darwin.go",
	"/usr/sbin/netstat":      "internal/platform/darwin/netconfig_darwin.go",
	"/bin/launchctl":         "internal/platform/darwin/service_darwin.go",
	"/usr/bin/ssh":           "internal/core/verify/verify.go",
	"/opt/homebrew/bin/mosh": "internal/app/cli/enter.go",
	"/usr/local/bin/mosh":    "internal/app/cli/enter.go",
}

// legacyTools stop and restore the legacy tunnel of a Mac, the one exception
// of R35: the two files find them and run them.
var (
	legacyTools     = []string{"wg", "wg-quick", "bash"}
	legacyToolFiles = []string{"internal/platform/darwin/legacytunnel_darwin.go", "internal/platform/darwin/legacyrestore_darwin.go"}
)

var (
	// neverRun are commands that the program must not depend on (R12.7).
	neverRun = regexp.MustCompile(`^(?:/[\w./-]*/)?(wg|wg-quick|bash|sh|zsh|dash|ksh|jq|env|cmd\.exe|powershell|powershell\.exe|pwsh)$`)
	// commandPath is a program in a directory of programs.
	commandPath = regexp.MustCompile(`^/(?:[\w.-]+/)*s?bin/[\w.-]+$`)
)

// commandProblem is the rule for a string literal of the program.
func commandProblem(file string, n ast.Node) string {
	v, ok := stringValue(n)
	if !ok {
		return ""
	}
	if m := neverRun.FindStringSubmatch(v); m != nil {
		if slices.Contains(legacyTools, m[1]) && slices.Contains(legacyToolFiles, file) {
			return ""
		}
		return strconv.Quote(v) + " names a command that the program must not run"
	}
	if commandPath.MatchString(v) && systemCommands[v] != file {
		return strconv.Quote(v) + " is not in systemCommands for this file"
	}
	return ""
}

func TestSystemCommands(t *testing.T) {
	root := repoRoot(t)
	for _, f := range findInSource(t, root, programDirs, commandProblem) {
		t.Error(f)
	}
	named := map[string]bool{}
	findInSource(t, root, programDirs, func(file string, n ast.Node) string {
		if v, ok := stringValue(n); ok && systemCommands[v] == file {
			named[v] = true
		}
		return ""
	})
	for c := range systemCommands {
		if !named[c] {
			t.Errorf("systemCommands has %s, which its file does not name", c)
		}
	}
}

// inputFiles are the only files that may refer to a standard input, with the
// reason (R14.3): every subcommand has the same result with and without one.
var inputFiles = map[string]string{
	"cmd/remotecc/main.go":                           "hands it to the status screen and to the child of UserFS",
	"internal/app/cli/cli.go":                        "declares the input of the status screen",
	"internal/app/cli/enter.go":                      "enters the workspace",
	"internal/port/procrunner.go":                    "declares the input of a child process",
	"internal/port/fake/procrunner.go":               "records the input of a child process",
	"internal/platform/darwin/procrunner_darwin.go":  "gives a child its input, or the terminal to mosh and ssh",
	"internal/platform/darwin/userfs_darwin.go":      "sends a file to the child of UserFS",
	"internal/platform/darwin/userfschild_darwin.go": "the child of UserFS, which is no subcommand",
	"internal/app/userfschild/userfschild_darwin.go": "the child of UserFS, which is no subcommand",
}

// inputProblem reports a use of a standard input, of the terminal by its path,
// and of a child that gets the terminal.
func inputProblem(file string, n ast.Node) string {
	if v, ok := stringValue(n); ok && (v == "/dev/tty" || v == "/dev/stdin" || v == "CONIN$") {
		return "opens the terminal: " + v
	}
	if sel, ok := n.(*ast.SelectorExpr); ok {
		x, _ := sel.X.(*ast.Ident)
		if x != nil && slices.Contains([]string{"fmt.Scan", "fmt.Scanf", "fmt.Scanln"}, x.Name+"."+sel.Sel.Name) {
			return "may read the standard input: " + x.Name + "." + sel.Sel.Name
		}
	}
	if call, ok := n.(*ast.CallExpr); ok && len(call.Args) == 2 {
		if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "NewFile" {
			if fd, ok := call.Args[0].(*ast.BasicLit); ok && fd.Value == "0" {
				return "opens the standard input"
			}
		}
	}
	id, ok := n.(*ast.Ident)
	switch {
	case !ok:
		return ""
	case strings.EqualFold(id.Name, "stdin") && inputFiles[file] == "":
		return "uses a standard input"
	}
	return ""
}

// interactiveProblem reports a command that is given the terminal anywhere but
// where the employee enters the workspace.
func interactiveProblem(file string, n ast.Node) string {
	if file == "internal/app/cli/enter.go" {
		return ""
	}
	var set []ast.Expr
	switch n := n.(type) {
	case *ast.KeyValueExpr:
		set = []ast.Expr{n.Key}
	case *ast.AssignStmt:
		set = n.Lhs
	}
	for _, e := range set {
		if sel, ok := e.(*ast.SelectorExpr); ok {
			e = sel.Sel
		}
		if id, ok := e.(*ast.Ident); ok && id.Name == "Interactive" {
			return "gives a child the terminal"
		}
	}
	return ""
}

func TestStandardInput(t *testing.T) {
	root := repoRoot(t)
	for _, f := range findInSource(t, root, programDirs, inputProblem) {
		t.Error(f)
	}
	for _, f := range findInSource(t, root, programDirs, interactiveProblem) {
		t.Error(f)
	}
	for file := range inputFiles {
		if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(file))); err != nil {
			t.Errorf("inputFiles: %v", err)
		}
	}
}

// secretWords are what a text would ask an employee for (R14.4).
var secretWords = regexp.MustCompile(`(?i)密码|口令|验证码|令牌|动态码|\b(?:passwords?|passphrases?|passcodes?|tokens?|otp|one-time code|verification code|security code)\b`)

// secretProblem reports a string literal with one of secretWords.
func secretProblem(_ string, n ast.Node) string {
	if v, ok := stringValue(n); ok {
		if w := secretWords.FindString(v); w != "" {
			return fmt.Sprintf("%q speaks of %q", v, w)
		}
	}
	return ""
}

// TestTextAsksForNoSecret covers the texts of the result codes, in both
// languages, of the status screen, of the command line and of install. It leaves
// install.sh out, which says why sudo asks for the password of the Mac.
func TestTextAsksForNoSecret(t *testing.T) {
	root := repoRoot(t)
	for _, f := range findInSource(t, root, []string{"cmd", "internal/app", codesPkg}, secretProblem) {
		t.Error(f)
	}
	for _, name := range []string{contractsDir + "/result-codes.md", contractsDir + "/tui-copy.md"} {
		for i, line := range strings.Split(string(readForScan(t, root, name)), "\n") {
			if w := secretWords.FindString(line); w != "" {
				t.Errorf("%s:%d: speaks of %q", name, i+1, w)
			}
		}
	}
}

// TestProgramRules breaks each rule once.
func TestProgramRules(t *testing.T) {
	legacy := legacyToolFiles[0]
	for name, tc := range map[string]struct {
		file, code string
		look       func(string, ast.Node) string
		found      int
	}{
		"shell":                {"internal/app/a.go", `"/bin/sh"`, commandProblem, 1},
		"command by name":      {"internal/app/a.go", `"jq"`, commandProblem, 1},
		"wg-quick":             {"internal/app/a.go", `"/opt/homebrew/bin/wg-quick"`, commandProblem, 1},
		"wg, legacy tunnel":    {legacy, `"wg"`, commandProblem, 0},
		"sh, legacy tunnel":    {legacy, `"sh"`, commandProblem, 1},
		"unknown command":      {"internal/app/a.go", `"/usr/bin/curl"`, commandProblem, 1},
		"command elsewhere":    {"internal/app/a.go", `"/bin/ls"`, commandProblem, 1},
		"no command":           {"internal/app/a.go", `"/usr/bin:/bin" + "wgs" + "a sh b"`, commandProblem, 0},
		"os.Stdin":             {"internal/app/a.go", `os.Stdin`, inputProblem, 1},
		"fmt.Scanln":           {"internal/app/a.go", `fmt.Scanln`, inputProblem, 1},
		"file 0":               {"internal/app/a.go", `os.NewFile(0, "")`, inputProblem, 1},
		"fmt.Sscan":            {"internal/app/a.go", `fmt.Sscan`, inputProblem, 0},
		"interactive, set":     {"internal/app/a.go", `func() { cmd.Interactive = true }`, interactiveProblem, 1},
		"terminal":             {"internal/app/cli/enter.go", `"/dev/tty"`, inputProblem, 1},
		"allowed input":        {"internal/app/cli/enter.go", `deps.Stdin`, inputProblem, 0},
		"interactive child":    {"internal/app/a.go", `port.Cmd{Interactive: true}`, interactiveProblem, 1},
		"interactive, allowed": {"internal/app/cli/enter.go", `port.Cmd{Interactive: true}`, interactiveProblem, 0},
		"password":             {"internal/app/a.go", `"请输入密码"`, secretProblem, 1},
		"password, English":    {"internal/app/a.go", `"Enter your Password:"`, secretProblem, 1},
		"token":                {"internal/app/a.go", `"paste the token"`, secretProblem, 1},
		"no secret":            {"internal/app/a.go", `"tokenize, 密钥"`, secretProblem, 0},
	} {
		root := t.TempDir()
		writeFiles(t, root, map[string]string{tc.file: "package " + path.Base(path.Dir(tc.file)) + "\n\nvar x = " + tc.code + "\n"})
		if got := findInSource(t, root, []string{"internal"}, tc.look); len(got) != tc.found {
			t.Errorf("%s: %v, want %d", name, got, tc.found)
		}
	}
}

// TestScenariosUseEveryFake keeps every port of AD-13 in use by the
// end-to-end tests (R13.2): a fake that none of them makes says nothing.
func TestScenariosUseEveryFake(t *testing.T) {
	made := fakesMade(t, filepath.Join(repoRoot(t), "test", "e2e"))
	for _, name := range portInventory {
		// Only the Windows adapter will load Wintun (epic 6).
		if name != "WintunLoader" && !made[name] {
			t.Errorf("no test in test/e2e makes a fake.%s", name)
		}
	}
	root := t.TempDir()
	writeFiles(t, root, map[string]string{"a_test.go": "package a\n\nvar (\n\ta fake.A\n\tb = &fake.B{X: 1}\n\tc = fake.NewC()\n\td = fake.NewInstalledD(true)\n)\n"})
	if made := fakesMade(t, root); made["A"] || !made["B"] || !made["C"] || !made["D"] {
		t.Errorf("fakes made: %v", made)
	}
}

// fakesMade returns the types of package fake that the tests directly in dir
// make: by a composite literal, New<type> or NewInstalled<type>.
func fakesMade(t *testing.T, dir string) map[string]bool {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(dir, "*_test.go"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no tests in %s: %v", dir, err)
	}
	made := map[string]bool{}
	ofFake := func(e ast.Expr) string {
		sel, ok := e.(*ast.SelectorExpr)
		if !ok {
			return ""
		}
		if x, ok := sel.X.(*ast.Ident); !ok || x.Name != "fake" {
			return ""
		}
		return sel.Sel.Name
	}
	for _, name := range files {
		f, err := parser.ParseFile(token.NewFileSet(), name, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.CompositeLit:
				made[ofFake(n.Type)] = true
			case *ast.CallExpr:
				made[strings.TrimPrefix(strings.TrimPrefix(ofFake(n.Fun), "New"), "Installed")] = true
			}
			return true
		})
	}
	return made
}
