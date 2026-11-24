package archtest

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"path"
	"slices"
	"strings"
	"testing"

	"github.com/blue126/remotecc-client/internal/core/paths"
)

// stateFileNames are the names that only core/paths may spell.
var stateFileNames = []string{"antirollback.json", "device.json", "state.json"}

// spellsStateFile reports whether a component of the path s is a state file.
// File systems may ignore case.
func spellsStateFile(s string) bool {
	return slices.ContainsFunc(strings.FieldsFunc(s, func(r rune) bool { return r == '/' || r == '\\' }), func(part string) bool {
		return slices.ContainsFunc(stateFileNames, func(name string) bool { return strings.EqualFold(part, name) })
	})
}

// constDecls returns the constant declarations below n.
func constDecls(n ast.Node) []*ast.GenDecl {
	var decls []*ast.GenDecl
	ast.Inspect(n, func(n ast.Node) bool {
		if d, ok := n.(*ast.GenDecl); ok && d.Tok == token.CONST {
			decls = append(decls, d)
		}
		return true
	})
	return decls
}

// stringConstants returns known and the string constants in decls that are
// built from literals, from known and from one another. A name in decls
// counts before one in known.
func stringConstants(decls []*ast.GenDecl, known map[string]string) map[string]string {
	own, all := map[string]string{}, map[string]string{}
	maps.Copy(all, known)
	for before := -1; before != len(own); {
		before = len(own)
		for _, d := range decls {
			for _, s := range d.Specs {
				spec := s.(*ast.ValueSpec)
				for i, name := range spec.Names {
					if _, done := own[name.Name]; done || i >= len(spec.Values) {
						continue
					}
					if parts, _ := stringRuns(spec.Values[i], all); len(parts) == 1 && parts[0].whole {
						own[name.Name], all[name.Name] = parts[0].text, parts[0].text
					}
				}
			}
		}
	}
	return all
}

// packageConstants returns the string constants that the files of each
// directory declare at package level.
func packageConstants(root string) (map[string]map[string]string, error) {
	decls := map[string][]*ast.GenDecl{}
	fset := token.NewFileSet()
	err := walkGoFiles(root, func(p, rel string) error {
		f, err := parser.ParseFile(fset, p, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		for _, d := range f.Decls {
			if g, ok := d.(*ast.GenDecl); ok {
				decls[path.Dir(rel)] = append(decls[path.Dir(rel)], constDecls(g)...)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	out := map[string]map[string]string{}
	for dir, list := range decls {
		out[dir] = stringConstants(list, map[string]string{})
	}
	return out, nil
}

// stringRun is a run of constant strings joined by +.
type stringRun struct {
	text string
	// whole says that the run is the whole expression.
	whole bool
}

// stringRuns returns the runs of constants in e, which + may join with parts
// that are not constant, and those parts.
func stringRuns(e ast.Expr, consts map[string]string) (runs []stringRun, rest []ast.Expr) {
	open := false
	var add func(e ast.Expr)
	add = func(e ast.Expr) {
		switch x := e.(type) {
		case *ast.ParenExpr:
			add(x.X)
			return
		case *ast.BinaryExpr:
			if x.Op == token.ADD {
				add(x.X)
				add(x.Y)
				return
			}
		}
		s, ok := constantString(e)
		if id, isIdent := e.(*ast.Ident); isIdent {
			s, ok = consts[id.Name]
		}
		if !ok {
			open = false
			rest = append(rest, e)
			return
		}
		if !open {
			runs = append(runs, stringRun{})
			open = true
		}
		runs[len(runs)-1].text += s
	}
	add(e)
	for i := range runs {
		runs[i].whole = len(rest) == 0
	}
	return runs, rest
}

// stateFileProblems scans the production files outside core/paths for
// strings that spell a state file.
func stateFileProblems(root string) ([]string, error) {
	constants, err := packageConstants(root)
	if err != nil {
		return nil, err
	}
	var problems []string
	fset := token.NewFileSet()
	err = walkGoFiles(root, func(p, rel string) error {
		if under(rel, pathsPkg) {
			return nil
		}
		f, err := parser.ParseFile(fset, p, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		consts := stringConstants(constDecls(f), constants[path.Dir(rel)])
		check := func(e ast.Expr) []ast.Expr {
			runs, rest := stringRuns(e, consts)
			for _, run := range runs {
				if spellsStateFile(run.text) {
					problems = append(problems, fmt.Sprintf("%s:%d: %q", rel, fset.Position(e.Pos()).Line, run.text))
				}
			}
			return rest
		}
		var visit func(n ast.Node) bool
		visit = func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.ImportSpec:
				return false
			case *ast.BasicLit:
				check(n)
			case *ast.BinaryExpr:
				if n.Op != token.ADD {
					return true
				}
				for _, part := range check(n) { // calls and the like
					ast.Inspect(part, visit)
				}
				return false
			}
			return true
		}
		ast.Inspect(f, visit)
		return nil
	})
	return problems, err
}

func TestOnlyPathsSpellsTheStateFiles(t *testing.T) {
	problems, err := stateFileProblems(repoRoot(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range problems {
		t.Error(p)
	}
	root, _ := paths.DefaultRoots()
	if root == (paths.Roots{}) {
		root = paths.Roots{Program: `C:\p`, Data: `C:\d`}
	}
	files, err := paths.StateFiles(root)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, f := range []paths.File{files.AntiRollback, files.Device, files.State} {
		names = append(names, path.Base(strings.ReplaceAll(f.Path, `\`, "/")))
	}
	if !slices.Equal(names, stateFileNames) {
		t.Errorf("core/paths has %v, the check %v", names, stateFileNames)
	}
}

func TestStateFileCheckCatchesViolations(t *testing.T) {
	root := t.TempDir()
	line := func(pkg, value string) string { return "package " + pkg + "\n\nvar s = " + value + "\n" }
	writeFiles(t, root, map[string]string{
		"go.mod":                         "module example.com/m\n\ngo 1.27\n",
		"internal/core/state/a.go":       line("state", `"state.json"`),
		"internal/core/state/b.go":       line("state", "`antirollback.json`"),
		"internal/app/install/a.go":      line("install", `"/opt/remotecc/device.json"`),
		"internal/app/install/b.go":      line("install", `"device" + (".js" + "on")`),
		"internal/app/install/c.go":      line("install", `root + "/state" + ".json"`),
		"internal/app/install/d.go":      line("install", `f(root+"/", "State.json")`),
		"internal/app/install/e.go":      line("install", `root + f("device.json") + "x"`),
		"internal/app/install/f.go":      "package install\n\nconst ext = \".json\"\n\nvar s = \"/state\" + ext\n",
		"internal/app/install/g.go":      "package install\n\nfunc f() {\n\tconst base = \"state\"\n\tg(base + \".json\")\n}\n",
		"internal/app/install/h.go":      line("install", `map[string]bool{"device.json": true}`),
		"internal/app/tui/a.go":          line("tui", `root + "/state" + ext`),
		"internal/app/tui/b.go":          "package tui\n\nconst ext = dot + \"json\"\n",
		"internal/app/tui/c.go":          "package tui\n\nconst dot = \".\"\n",
		"internal/platform/windows/a.go": line("windows", "`D:\\remotecc\\state.json`"),
		"internal/platform/windows/b.go": line("windows", `"a\\antirollback.json\\b"`),
		"internal/port/fake/a.go":        line("fake", `"state.json/"`),
		"internal/tools/x/a.go":          line("main", `"x/device.json"`),
		"cmd/remotecc/a.go":              line("main", `"state.json" == name`),
		"test/e2e/a.go":                  line("e2e", `"antirollback.json"`),
		// Allowed.
		"internal/app/cli/ok.go":         line("cli", `root + "/state" + ext`), // ext is of another package
		"internal/core/paths/ok.go":      line("paths", `"state.json"`),
		"internal/tools/genschema/ok.go": line("main", `"docs/contracts/state.schema.json"`),
		"internal/tools/x/ok.go":         line("main", `[]string{"docs/contracts/state.json.md", "device.schema.json", "mystate.json", "state.json.tmp", "wg.key", "state", "json"}`),
		"internal/app/install/ok.go":     "package install\n\n// s is not state.json.\nvar s2 = \"state.json is not a path\"\n",
		"internal/app/install/ok2.go":    "package install\n\nimport _ \"example.com/state.json\"\n",
		"internal/app/install/ok3.go":    "package install\n\ntype t struct {\n\tF string `json:\"device.json\"`\n}\n",
		"internal/app/install/ok4.go":    line("install", `"state" + name + ".json"`),
		"internal/app/install/ok5.go":    line("install", `root + "my" + "state.json"`),
		"internal/app/install/l_test.go": line("install", `"state.json"`),
	})
	want := []string{
		`cmd/remotecc/a.go:3: "state.json"`,
		`internal/app/install/a.go:3: "/opt/remotecc/device.json"`,
		`internal/app/install/b.go:3: "device.json"`,
		`internal/app/install/c.go:3: "/state.json"`,
		`internal/app/install/d.go:3: "State.json"`,
		`internal/app/install/e.go:3: "device.json"`,
		`internal/app/install/f.go:5: "/state.json"`,
		`internal/app/install/g.go:5: "state.json"`,
		`internal/app/install/h.go:3: "device.json"`,
		`internal/app/tui/a.go:3: "/state.json"`,
		`internal/core/state/a.go:3: "state.json"`,
		`internal/core/state/b.go:3: "antirollback.json"`,
		`internal/platform/windows/a.go:3: "D:\\remotecc\\state.json"`,
		`internal/platform/windows/b.go:3: "a\\antirollback.json\\b"`,
		`internal/port/fake/a.go:3: "state.json/"`,
		`internal/tools/x/a.go:3: "x/device.json"`,
		`test/e2e/a.go:3: "antirollback.json"`,
	}
	got, err := stateFileProblems(root)
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Errorf("problems:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}
