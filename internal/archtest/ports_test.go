package archtest

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
)

// portInventory is the fixed port list from AD-13.
var portInventory = []string{
	"NetConfig", "Service", "PeerCred", "PrivFS", "UserFS",
	"ProcRunner", "Clock", "LegacyTunnel", "Env", "NetEvents",
	"Resolver", "Fetcher", "InstanceLock", "Browser", "WintunLoader",
	"ControlListener", "ControlDialer",
}

// auxiliaryInterfaces are interfaces in package port that are values
// returned by a port rather than ports themselves. They need no fake of
// their own and do not count towards the inventory.
var auxiliaryInterfaces = []string{
	"Timer", // returned by Clock.NewTimer
}

// parseDir parses every non-test .go file directly inside dir.
func parseDir(t *testing.T, dir string) []*ast.File {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	var files []*ast.File
	for _, e := range entries {
		n := e.Name()
		if e.IsDir() || !strings.HasSuffix(n, ".go") || strings.HasSuffix(n, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, filepath.Join(dir, n), nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, f)
	}
	return files
}

// checkPorts compares the interfaces declared in portDir and the types in
// fakeDir against the inventory and returns one message per problem.
func checkPorts(t *testing.T, portDir, fakeDir string, inventory, auxiliary []string) []string {
	t.Helper()
	var problems []string

	interfaces := map[string]bool{}
	for _, f := range parseDir(t, portDir) {
		ast.Inspect(f, func(n ast.Node) bool {
			ts, ok := n.(*ast.TypeSpec)
			if !ok || !ts.Name.IsExported() {
				return true
			}
			if _, ok := ts.Type.(*ast.InterfaceType); ok {
				interfaces[ts.Name.Name] = true
			}
			return true
		})
	}
	for _, name := range inventory {
		if !interfaces[name] {
			problems = append(problems, "port: missing interface "+name)
		}
	}
	for name := range interfaces {
		if !slices.Contains(inventory, name) && !slices.Contains(auxiliary, name) {
			problems = append(problems, "port: interface "+name+" is not in the AD-13 inventory")
		}
	}

	types := map[string]bool{}
	asserted := map[string]bool{}
	for _, f := range parseDir(t, fakeDir) {
		for _, decl := range f.Decls {
			gd, ok := decl.(*ast.GenDecl)
			if !ok {
				continue
			}
			for _, spec := range gd.Specs {
				switch s := spec.(type) {
				case *ast.TypeSpec:
					types[s.Name.Name] = true
				case *ast.ValueSpec:
					if name := assertedPort(s); name != "" {
						asserted[name] = true
					}
				}
			}
		}
	}
	for _, name := range inventory {
		if !types[name] {
			problems = append(problems, "fake: missing type "+name)
		}
		if !asserted[name] {
			problems = append(problems, "fake: missing assertion var _ port."+name+" = (*"+name+")(nil)")
		}
	}
	sort.Strings(problems)
	return problems
}

// assertedPort recognizes `var _ port.X = (*X)(nil)` and returns X.
func assertedPort(s *ast.ValueSpec) string {
	if len(s.Names) != 1 || s.Names[0].Name != "_" || len(s.Values) != 1 {
		return ""
	}
	sel, ok := s.Type.(*ast.SelectorExpr)
	if !ok {
		return ""
	}
	if pkg, ok := sel.X.(*ast.Ident); !ok || pkg.Name != "port" {
		return ""
	}
	call, ok := s.Values[0].(*ast.CallExpr)
	if !ok || len(call.Args) != 1 {
		return ""
	}
	if nilArg, ok := call.Args[0].(*ast.Ident); !ok || nilArg.Name != "nil" {
		return ""
	}
	paren, ok := call.Fun.(*ast.ParenExpr)
	if !ok {
		return ""
	}
	star, ok := paren.X.(*ast.StarExpr)
	if !ok {
		return ""
	}
	typ, ok := star.X.(*ast.Ident)
	if !ok || typ.Name != sel.Sel.Name {
		return ""
	}
	return typ.Name
}

func TestPortInventoryHasFakes(t *testing.T) {
	root := repoRoot(t)
	portDir := filepath.Join(root, "internal", "port")
	fakeDir := filepath.Join(portDir, "fake")
	if len(portInventory) != 17 {
		t.Fatalf("inventory has %d ports, want 17", len(portInventory))
	}
	for _, p := range checkPorts(t, portDir, fakeDir, portInventory, auxiliaryInterfaces) {
		t.Error(p)
	}
}

func TestPortCheckReportsMissingAndExtra(t *testing.T) {
	root := t.TempDir()
	writeFiles(t, root, map[string]string{
		"port/port.go": "package port\n\ntype A interface{ M() }\ntype B interface{ M() }\ntype Extra interface{ M() }\ntype Aux interface{ M() }\ntype data struct{}\n",
		"fake/fake.go": "package fake\n\nimport \"example.com/m/port\"\n\nvar _ port.A = (*A)(nil)\n\ntype A struct{}\n\n// B lacks its assertion.\ntype B struct{}\n",
	})
	got := checkPorts(t, filepath.Join(root, "port"), filepath.Join(root, "fake"),
		[]string{"A", "B", "C"}, []string{"Aux"})
	want := []string{
		"fake: missing assertion var _ port.B = (*B)(nil)",
		"fake: missing assertion var _ port.C = (*C)(nil)",
		"fake: missing type C",
		"port: interface Extra is not in the AD-13 inventory",
		"port: missing interface C",
	}
	if !slices.Equal(got, want) {
		t.Errorf("problems:\n got  %q\n want %q", got, want)
	}
}
