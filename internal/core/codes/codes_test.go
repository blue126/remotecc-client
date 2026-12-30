package codes

import (
	"errors"
	"fmt"
	"go/ast"
	"go/constant"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"maps"
	"os"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"unicode"
)

// wantByExit is the frozen code list of the result code registry, grouped
// by exit code. Changing an existing line is a breaking change to the CLI
// contract; a new code is added to the registry and to this list.
var wantByExit = map[int][]Code{
	0: {"OK", "INSTALLED", "CONNECTION_VERIFIED", "ROUTE_CHANGED"},
	1: {"INTERNAL_ERROR"},
	2: {"INVALID_ARGUMENT", "COMMAND_REJECTED"},
	3: {
		"NEEDS_ADMIN", "NOT_AUTHORIZED", "REGISTERED_USER_UNKNOWN", "UNSUPPORTED_ENVIRONMENT",
		"SMART_APP_CONTROL_ENABLED", "INSTALL_PATH_UNSAFE", "STATE_PATH_UNSAFE",
		"INTERACTIVE_TERMINAL_REQUIRED", "DEV_BUILD_REFUSED", "BINARY_SIGNATURE_INVALID",
		"INSTALL_DOWNGRADE_REJECTED",
	},
	4: {
		"BUNDLE_NOT_FOUND", "BUNDLE_AMBIGUOUS", "BUNDLE_INVALID", "BUNDLE_SIGNATURE_INVALID",
		"BUNDLE_SUPERSEDED", "MANIFEST_INVALID", "MANIFEST_UNSUPPORTED",
	},
	5: {"TUNNEL_CONFLICT", "ROUTE_CONFLICT", "ALREADY_RUNNING", "CONTROL_BUSY", "UPDATE_BUSY"},
	6: {"INSTALL_ROLLED_BACK", "INSTALLED_VERIFY_FAILED", "SSH_CONFIG_UNSAFE", "SSH_CONFIG_WRITE_FAILED"},
	7: {
		"DAEMON_NOT_RUNNING", "TUNNEL_DOWN", "NO_RECENT_HANDSHAKE", "TLS_PIN_FAILED",
		"SSH_HOST_KEY_MISMATCH", "SSH_CONNECTION_FAILED", "WORKSPACE_ID_MISMATCH",
		"PROTOCOL_MISMATCH", "ROUTE_APPLY_FAILED",
	},
	8: {
		"UPDATE_SIGNATURE_INVALID", "UPDATE_MANIFEST_INVALID", "UPDATE_HASH_MISMATCH", "UPDATE_MANIFEST_EXPIRED",
		"UPDATE_DOWNGRADE_REJECTED", "UPDATE_TOO_LARGE", "UPDATE_FETCH_FAILED",
		"UPDATE_TRIAL_FAILED", "UPDATE_ROLLED_BACK",
	},
}

const wantCodeCount = 52

var codeShape = regexp.MustCompile(`^[A-Z][A-Z0-9]*(_[A-Z0-9]+)*$`)

func TestCodesAreUniqueAndWellFormed(t *testing.T) {
	seen := map[Code]bool{}
	for _, e := range All() {
		if seen[e.Code] {
			t.Errorf("%s is registered more than once", e.Code)
		}
		seen[e.Code] = true
		if !codeShape.MatchString(string(e.Code)) {
			t.Errorf("%q is not upper snake case", e.Code)
		}
	}
}

func TestEntryTextIsPresentAndClean(t *testing.T) {
	check := func(owner, field, s string) {
		t.Helper()
		switch {
		case s == "":
			t.Errorf("%s: %s is empty", owner, field)
		case strings.TrimSpace(s) != s:
			t.Errorf("%s: %s has leading or trailing space: %q", owner, field, s)
		case strings.ContainsFunc(s, unicode.IsControl):
			t.Errorf("%s: %s contains a control character: %q", owner, field, s)
		case strings.Contains(s, "|"):
			t.Errorf("%s: %s contains a table separator: %q", owner, field, s)
		}
	}
	for _, e := range All() {
		check(string(e.Code), "Label", e.Label)
		check(string(e.Code), "Meaning", e.Meaning)
		check(string(e.Code), "NextStep", e.NextStep)
		check(string(e.Code), "CLI.Label", e.CLI.Label)
		check(string(e.Code), "CLI.Meaning", e.CLI.Meaning)
		check(string(e.Code), "CLI.NextStep", e.CLI.NextStep)
		for _, s := range []string{e.CLI.Label, e.CLI.Meaning, e.CLI.NextStep} {
			if strings.ContainsFunc(s, func(r rune) bool { return r > unicode.MaxASCII }) {
				t.Errorf("%s: the CLI text is not plain English: %q", e.Code, s)
			}
		}
	}
	for _, c := range Categories() {
		owner := "category " + strconv.Itoa(c.Exit)
		check(owner, "Name", c.Name)
		check(owner, "Meaning", c.Meaning)
	}
}

// TestRefusedProgramIsNotDeleted keeps the next step of a program that did not
// pass the signature check from having it deleted: it may be the installed
// one, which the daemon runs.
func TestRefusedProgramIsNotDeleted(t *testing.T) {
	e, _ := Lookup(BinarySignatureInvalid)
	for text, want := range map[string][]string{
		e.NextStep:     {"README 第 1 步的安装命令", "不要删除安装目录里的文件", "管理员"},
		e.CLI.NextStep: {"step 1 of the README", "Do not delete anything in the install directory", "administrator"},
	} {
		for _, w := range want {
			if !strings.Contains(text, w) {
				t.Errorf("next step %q, want %q in it", text, w)
			}
		}
	}
}

func TestCategoriesAreTheDefinedExitCodes(t *testing.T) {
	want := []int{
		ExitSuccess, ExitInternal, ExitUsage, ExitEnvironment, ExitBundle,
		ExitConflict, ExitIncomplete, ExitConnection, ExitUpdate,
	}
	var got []int
	for _, c := range Categories() {
		got = append(got, c.Exit)
	}
	if !slices.Equal(got, want) {
		t.Fatalf("category exit codes = %v, want %v", got, want)
	}
	if !slices.Equal(want, []int{0, 1, 2, 3, 4, 5, 6, 7, 8}) {
		t.Fatalf("exit code constants changed: %v", want)
	}
	used := map[int]bool{}
	for _, e := range All() {
		if !slices.Contains(want, e.Exit) {
			t.Errorf("%s has exit code %d, which is not a defined category", e.Code, e.Exit)
		}
		used[e.Exit] = true
	}
	for _, x := range want {
		if !used[x] {
			t.Errorf("category %d has no code", x)
		}
	}
}

func TestRegistryEqualsFrozenList(t *testing.T) {
	want := map[Code]int{}
	for exit, list := range wantByExit {
		for _, c := range list {
			if _, dup := want[c]; dup {
				t.Fatalf("test list names %s twice", c)
			}
			want[c] = exit
		}
	}
	if len(want) != wantCodeCount {
		t.Fatalf("test list has %d codes, want %d", len(want), wantCodeCount)
	}
	all := All()
	if len(all) != wantCodeCount {
		t.Errorf("registry has %d codes, want %d", len(all), wantCodeCount)
	}
	got := map[Code]bool{}
	for _, e := range all {
		got[e.Code] = true
		exit, ok := want[e.Code]
		switch {
		case !ok:
			t.Errorf("registry has %s, which is not in the frozen list", e.Code)
		case exit != e.Exit:
			t.Errorf("%s has exit code %d, want %d", e.Code, e.Exit, exit)
		}
		if e.Code.ExitCode() != e.Exit {
			t.Errorf("%s.ExitCode() = %d, want %d", e.Code, e.Code.ExitCode(), e.Exit)
		}
	}
	for c := range want {
		if !got[c] {
			t.Errorf("registry lacks %s", c)
		}
	}
}

func TestRegistryIsOrderedByExitCode(t *testing.T) {
	if !slices.IsSortedFunc(All(), func(a, b Entry) int { return a.Exit - b.Exit }) {
		t.Error("registry is not grouped by ascending exit code")
	}
}

func TestSuccessAndPartialCompletionSets(t *testing.T) {
	success := []Code{"OK", "INSTALLED", "CONNECTION_VERIFIED", "ROUTE_CHANGED"}
	partial := []Code{"INSTALLED_VERIFY_FAILED", "SSH_CONFIG_UNSAFE", "SSH_CONFIG_WRITE_FAILED", "INSTALL_ROLLED_BACK"}
	for _, e := range All() {
		want := slices.Contains(success, e.Code)
		if e.Code.Success() != want {
			t.Errorf("%s.Success() = %v, want %v", e.Code, e.Code.Success(), want)
		}
		if want != (e.Exit == 0) {
			t.Errorf("%s: exit code %d does not match success = %v", e.Code, e.Exit, want)
		}
	}
	for _, c := range success {
		if _, ok := Lookup(c); !ok {
			t.Errorf("success code %s is not registered", c)
		}
	}
	for _, c := range partial {
		e, ok := Lookup(c)
		if !ok {
			t.Errorf("partial-completion code %s is not registered", c)
			continue
		}
		if c.Success() || e.Exit == 0 {
			t.Errorf("partial-completion code %s counts as success", c)
		}
	}
}

func TestLookupAndUnknownCode(t *testing.T) {
	e, ok := Lookup(InvalidArgument)
	if !ok || e.Code != InvalidArgument || e.Exit != ExitUsage {
		t.Errorf("Lookup(InvalidArgument) = %+v, %v", e, ok)
	}
	const unknown Code = "NOT_A_REGISTERED_CODE"
	if _, ok := Lookup(unknown); ok {
		t.Error("Lookup of an unregistered code succeeded")
	}
	if got, want := unknown.ExitCode(), InternalError.ExitCode(); got != want || got != 1 {
		t.Errorf("unregistered code exit = %d, want %d (INTERNAL_ERROR)", got, want)
	}
	if unknown.Success() || Code("").Success() {
		t.Error("an unregistered code counts as success")
	}
}

func TestAllAndCategoriesReturnCopies(t *testing.T) {
	a := All()
	a[0].Code = "CHANGED"
	if All()[0].Code != OK {
		t.Error("All() exposes the registry's backing array")
	}
	c := Categories()
	c[0].Name = "changed"
	if Categories()[0].Name == "changed" {
		t.Error("Categories() exposes the backing array")
	}
}

// codeConstants type-checks one package and returns every constant in it,
// at package level or inside a function, whose type is the package's Code
// type, as value -> constant names. Going by resolved type catches
// constants however they are written: "X Code = ...", "X = Code(...)" or a
// spec that implicitly repeats the previous one.
func codeConstants(fset *token.FileSet, files []*ast.File) (map[string][]string, error) {
	info := &types.Info{Defs: map[*ast.Ident]types.Object{}}
	conf := types.Config{Importer: importer.ForCompiler(fset, "source", nil)}
	pkg, err := conf.Check("codes", fset, files, info)
	if err != nil {
		return nil, err
	}
	codeObj, ok := pkg.Scope().Lookup("Code").(*types.TypeName)
	if !ok {
		return nil, errors.New("package declares no type Code")
	}
	out := map[string][]string{}
	for _, obj := range info.Defs {
		c, ok := obj.(*types.Const)
		if !ok || !types.Identical(c.Type(), codeObj.Type()) {
			continue
		}
		if c.Val().Kind() != constant.String {
			return nil, fmt.Errorf("constant %s of type Code is not a string", c.Name())
		}
		val := constant.StringVal(c.Val())
		out[val] = append(out[val], c.Name())
	}
	for _, names := range out {
		sort.Strings(names)
	}
	return out, nil
}

// TestConstantsMatchRegistry type-checks the package source: every
// constant of type Code must be registered, and every registered code must
// have exactly one constant.
func TestConstantsMatchRegistry(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	var files []*ast.File
	for _, de := range entries {
		name := de.Name()
		if de.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, f)
	}
	consts, err := codeConstants(fset, files)
	if err != nil {
		t.Fatal(err)
	}
	if len(consts) == 0 {
		t.Fatal("found no Code constants; the source scan is broken")
	}
	registered := map[string]bool{}
	for _, e := range All() {
		registered[string(e.Code)] = true
		if len(consts[string(e.Code)]) == 0 {
			t.Errorf("registry entry %s has no Code constant", e.Code)
		}
	}
	for val, names := range consts {
		if !registered[val] {
			t.Errorf("constant %s (%q) is not in the registry", strings.Join(names, ", "), val)
		}
		if len(names) > 1 {
			t.Errorf("constants %s share the value %q", strings.Join(names, ", "), val)
		}
	}
}

// TestCodeConstantsSeesEverySpelling proves the scan above does not depend
// on how a constant is written.
func TestCodeConstantsSeesEverySpelling(t *testing.T) {
	const src = `package codes

type Code string

const (
	Plain     Code = "PLAIN"
	Converted      = Code("CONVERTED")
	Left, Right Code = "LEFT", "RIGHT"
)

const (
	First Code = "FIRST"
	Repeated // implicitly repeats the spec above
)

const Derived = Plain + "_MORE"

const notACode = "OTHER"

type other string

const AlsoNotACode other = "ELSE"

func f() Code {
	const local = Code("LOCAL")
	return local
}
`
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "synthetic.go", src, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	got, err := codeConstants(fset, []*ast.File{f})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string][]string{
		"PLAIN":      {"Plain"},
		"CONVERTED":  {"Converted"},
		"LEFT":       {"Left"},
		"RIGHT":      {"Right"},
		"FIRST":      {"First", "Repeated"},
		"PLAIN_MORE": {"Derived"},
		"LOCAL":      {"local"},
	}
	if !maps.EqualFunc(got, want, slices.Equal[[]string]) {
		t.Errorf("codeConstants = %v, want %v", got, want)
	}
}
