package archtest

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// tunPkg has the TUN device interface, which core uses, and the functions
// that make interfaces, which only platform adapters may call. wintunPkg makes
// interfaces on Windows.
const (
	tunPkg    = "golang.zx2c4.com/wireguard/tun"
	wintunPkg = "golang.zx2c4.com/wintun"
)

// tunMaker reports whether a function of tunPkg makes an interface.
func tunMaker(name string) bool { return strings.HasPrefix(name, "Create") }

// tunProblems scans the production files outside internal/platform and
// test/e2e for references to the functions that make interfaces, for dot
// imports that would hide them, and for imports of wintun.
func tunProblems(root string) ([]string, error) {
	var problems []string
	fset := token.NewFileSet()
	err := walkGoFiles(root, func(p, rel string) error {
		if under(rel, "internal/platform") || under(rel, "test/e2e") {
			return nil
		}
		f, err := parser.ParseFile(fset, p, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		report := func(n ast.Node, what string) {
			problems = append(problems, fmt.Sprintf("%s:%d: %s", rel, fset.Position(n.Pos()).Line, what))
		}
		for _, spec := range f.Imports {
			imp, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				return err
			}
			if imp == tunPkg && spec.Name != nil && spec.Name.Name == "." {
				report(spec, "dot import of "+imp)
			}
			if under(imp, wintunPkg) {
				report(spec, "import of "+imp)
			}
		}
		ast.Inspect(f, func(n ast.Node) bool {
			if s, ok := n.(*ast.SelectorExpr); ok {
				if x, ok := s.X.(*ast.Ident); ok && importOf(f, x.Name) == tunPkg && tunMaker(s.Sel.Name) {
					report(n, "uses tun."+s.Sel.Name)
				}
			}
			return true
		})
		return nil
	})
	return problems, err
}

func TestOnlyPlatformMakesInterfaces(t *testing.T) {
	problems, err := tunProblems(repoRoot(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range problems {
		t.Error(p)
	}
}

// TestTUNMakersAreKnown looks at the pinned library for functions that
// return a device, on any platform.
func TestTUNMakersAreKnown(t *testing.T) {
	cmd := exec.Command("go", "list", "-f", "{{.Dir}}", tunPkg)
	cmd.Dir = repoRoot(t)
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	files, err := filepath.Glob(filepath.Join(strings.TrimSpace(string(out)), "*.go"))
	if err != nil {
		t.Fatal(err)
	}
	var makers []string
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), file, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Recv != nil || !fn.Name.IsExported() || fn.Type.Results == nil {
				continue
			}
			for _, r := range fn.Type.Results.List {
				e := r.Type
				if s, ok := e.(*ast.StarExpr); ok {
					e = s.X
				}
				if id, ok := e.(*ast.Ident); ok && (id.Name == "Device" || id.Name == "NativeTun") {
					makers = append(makers, fn.Name.Name)
					if !tunMaker(fn.Name.Name) {
						t.Errorf("tun.%s makes an interface and is not covered", fn.Name.Name)
					}
				}
			}
		}
	}
	for _, want := range []string{"CreateTUN", "CreateTUNFromFile", "CreateUnmonitoredTUNFromFD", "CreateTUNWithRequestedGUID"} {
		if !slices.Contains(makers, want) {
			t.Errorf("tun.%s not found", want)
		}
	}
}

func TestTUNCheckCatchesViolations(t *testing.T) {
	const imp = "import \"" + tunPkg + "\"\n\n"
	root := t.TempDir()
	writeFiles(t, root, map[string]string{
		"go.mod":                                 "module example.com/m\n\ngo 1.27\n",
		"internal/core/tunnel/call.go":           "package tunnel\n\n" + imp + "func f() { _, _ = tun.CreateTUN(\"x\", 1280) }\n",
		"internal/core/tunnel/value.go":          "package tunnel\n\n" + imp + "var open = tun.CreateTUNFromFile\n",
		"internal/core/tunnel/win_windows.go":    "package tunnel\n\n" + imp + "var guid = tun.CreateTUNWithRequestedGUID\n",
		"internal/core/tunnel/fd.go":             "//go:build linux\n\npackage tunnel\n\n" + imp + "var fd = tun.CreateUnmonitoredTUNFromFD\n",
		"internal/core/update/alias.go":          "package update\n\nimport wg \"" + tunPkg + "\"\n\nvar open = wg.CreateTUN\n",
		"internal/core/update/dot.go":            "package update\n\nimport . \"" + tunPkg + "\"\n\nvar open2 = CreateTUN\n",
		"internal/core/tunnel/wintun_windows.go": "package tunnel\n\nimport _ \"" + wintunPkg + "\"\n",
		"internal/app/daemon/call.go":            "package daemon\n\n" + imp + "var open = tun.CreateTUN\n",
		"internal/app/daemon/wintun.go":          "package daemon\n\nimport w \"" + wintunPkg + "/sub\"\n\nvar a = w.CreateAdapter\n",
		"internal/port/call.go":                  "package port\n\n" + imp + "var open = tun.CreateTUN\n",
		"cmd/remotecc/call.go":                   "package main\n\n" + imp + "var open = tun.CreateTUN\n",
		// Allowed.
		"internal/platform/windows/wintun.go": "package windows\n\nimport \"" + wintunPkg + "\"\n\nvar a = wintun.CreateAdapter\n",
		"test/e2e/fakehub/create.go":          "package fakehub\n\n" + imp + "import \"" + wintunPkg + "\"\n\nvar open = tun.CreateTUN\n\nvar a = wintun.CreateAdapter\n",
		"internal/app/daemon/ok.go":           "package daemon\n\nimport \"golang.zx2c4.com/wintuna\"\n\nvar a = wintuna.CreateTUN\n",
		"internal/core/tunnel/ok.go":          "package tunnel\n\n" + imp + "var dev tun.Device\n\nconst up = tun.EventUp\n\nvar many = tun.ErrTooManySegments\n",
		"internal/core/tunnel/ok_test.go":     "package tunnel\n\n" + imp + "var open = tun.CreateTUN\n",
		"internal/core/tunnel/other.go":       "package tunnel\n\nimport \"example.com/other/tun\"\n\nvar open = tun.CreateTUN\n",
		"internal/platform/darwin/create.go":  "package darwin\n\n" + imp + "var open = tun.CreateTUN\n",
	})
	want := []string{
		"cmd/remotecc/call.go:5: uses tun.CreateTUN",
		"internal/app/daemon/call.go:5: uses tun.CreateTUN",
		"internal/app/daemon/wintun.go:3: import of " + wintunPkg + "/sub",
		"internal/core/tunnel/call.go:5: uses tun.CreateTUN",
		"internal/core/tunnel/fd.go:7: uses tun.CreateUnmonitoredTUNFromFD",
		"internal/core/tunnel/value.go:5: uses tun.CreateTUNFromFile",
		"internal/core/tunnel/win_windows.go:5: uses tun.CreateTUNWithRequestedGUID",
		"internal/core/tunnel/wintun_windows.go:3: import of " + wintunPkg,
		"internal/core/update/alias.go:5: uses tun.CreateTUN",
		"internal/core/update/dot.go:3: dot import of " + tunPkg,
		"internal/port/call.go:5: uses tun.CreateTUN",
	}
	got, err := tunProblems(root)
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Errorf("problems:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}
