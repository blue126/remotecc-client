package archtest

import (
	"slices"
	"strings"
	"testing"

	"github.com/blue126/remotecc-client/internal/core/codes"
)

func TestRepositoryHasNoResultCodeLiterals(t *testing.T) {
	root := repoRoot(t)
	mod, err := ModulePath(root)
	if err != nil {
		t.Fatal(err)
	}
	rep, err := CheckLiterals(root, mod)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range rep.Violations {
		t.Errorf("result code outside the registry: %s", v)
	}
	for _, want := range []string{
		"cmd/remotecc/main.go",
		"internal/app/cli/cli.go",
		"internal/archtest/literals.go",
		"internal/tools/gencodes/main.go",
		"internal/port/fake/env.go",
	} {
		if !slices.Contains(rep.Files, want) {
			t.Errorf("scan did not include %s", want)
		}
	}
	for _, f := range rep.Files {
		if strings.HasPrefix(f, "internal/core/codes/") || strings.HasPrefix(f, "prototype/") ||
			strings.HasSuffix(f, "_test.go") {
			t.Errorf("scan included excluded file %s", f)
		}
	}
}

func TestSyntheticLiteralViolationsAreReported(t *testing.T) {
	const mod = "example.com/m"
	root := t.TempDir()
	imp := `"` + mod + `/internal/core/codes"`

	type want struct {
		file   string
		line   int
		reason string
	}
	wants := []want{
		// A code that is not registered yet, and a registered one.
		{"internal/app/cli/a.go", 4, "shaped like a result code"},
		{"internal/app/cli/a.go", 5, "result code literal"},
		// A single-word registered code has no underscore.
		{"internal/app/cli/a.go", 6, "result code literal"},
		// Raw strings and nested expressions.
		{"internal/app/daemon/b.go", 6, "shaped like a result code"},
		{"internal/app/daemon/b.go", 7, "result code literal"},
		// Conversions: plain, aliased, dot-imported, parenthesized.
		{"internal/app/daemon/c.go", 5, "conversion to codes.Code"},
		{"internal/app/tui/d.go", 5, "conversion to codes.Code"},
		{"internal/app/tui/e.go", 5, "conversion to codes.Code"},
		{"internal/app/tui/f.go", 5, "conversion to codes.Code"},
		// Other layers and platform-specific files are scanned too.
		{"internal/core/update/g_windows.go", 3, "shaped like a result code"},
		{"cmd/remotecc/h.go", 3, "result code literal"},
		// The allowlist is exact: a near miss is still reported.
		{"internal/platform/linux/i.go", 4, "shaped like a result code"},
	}
	writeFiles(t, root, map[string]string{
		"go.mod": "module " + mod + "\n\ngo 1.27\n",

		"internal/app/cli/a.go":             "package cli\n\nvar (\n\ta = \"UPDATE_APPLIED\"\n\tb = \"INSTALLED\"\n\tc = \"OK\"\n)\n",
		"internal/app/daemon/b.go":          "package daemon\n\nimport \"fmt\"\n\nfunc f() {\n\tfmt.Println(`TUNNEL_STALE`)\n\tfmt.Println(map[string]int{\"NEEDS_ADMIN\": 1})\n}\n",
		"internal/app/daemon/c.go":          "package daemon\n\nimport " + imp + "\n\nfunc g(s string) codes.Code { return codes.Code(s) }\n",
		"internal/app/tui/d.go":             "package tui\n\nimport rc " + imp + "\n\nfunc g(s string) rc.Code { return rc.Code(s) }\n",
		"internal/app/tui/e.go":             "package tui\n\nimport . " + imp + "\n\nfunc h(s string) Code { return Code(s) }\n",
		"internal/app/tui/f.go":             "package tui\n\nimport " + imp + "\n\nfunc i(s string) codes.Code { return (codes.Code)(s) }\n",
		"internal/core/update/g_windows.go": "package update\n\nconst busy = \"UPDATE_PAUSED\"\n",
		"cmd/remotecc/h.go":                 "package main\n\nconst c = \"ROUTE_CHANGED\"\n",
		"internal/platform/linux/i.go":      "package linux\n\nconst uid = \"SUDO_UID\"\nconst gid = \"SUDO_GID\"\n",

		// None of the following may be reported.
		"internal/core/codes/codes.go":   "package codes\n\ntype Code string\n\nconst Installed Code = \"INSTALLED\"\n\nfunc from(s string) Code { return Code(s) }\n",
		"internal/app/cli/ok.go":         "package cli\n\nimport " + imp + "\n\ntype line struct {\n\tCode codes.Code `json:\"SCHEMA_VERSION\"`\n}\n\nvar texts = []string{\"ok\", \"Installed\", \"A\", \"AB\", \"_X\", \"A_\", \"a_B\", \"A-B\", \"A_b\", \"\"}\n\nfunc k() codes.Code { return codes.Installed }\n",
		"internal/app/cli/other.go":      "package cli\n\nimport codes \"example.com/other/codes\"\n\nfunc o(s string) codes.Code { return codes.Code(s) }\n",
		"internal/app/cli/local.go":      "package cli\n\ntype Code string\n\nfunc l(s string) Code { return Code(s) }\n",
		"internal/app/cli/x_test.go":     "package cli\n\nconst want = \"INSTALLED\"\n",
		"internal/app/cli/testdata/t.go": "package t\n\nconst c = \"INSTALLED\"\n",
		"prototype/main.go":              "package main\n\nconst c = \"AGENT_NOT_RUNNING\"\n",
		"_bmad/x.go":                     "package x\n\nconst c = \"INSTALLED\"\n",
	})

	rep, err := checkLiterals(root, mod, map[string]bool{"SUDO_UID": true})
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range wants {
		found := false
		for _, v := range rep.Violations {
			if v.File == w.file && v.Line == w.line {
				found = true
				if !strings.Contains(v.Reason, w.reason) {
					t.Errorf("%s:%d: reason = %q, want it to contain %q", w.file, w.line, v.Reason, w.reason)
				}
				if !strings.HasPrefix(v.String(), w.file+":") {
					t.Errorf("String() = %q does not start with file:line", v.String())
				}
			}
		}
		if !found {
			t.Errorf("violation not reported: %s:%d (%s)", w.file, w.line, w.reason)
		}
	}
	if len(rep.Violations) != len(wants) {
		for _, v := range rep.Violations {
			t.Logf("reported: %s", v)
		}
		t.Errorf("got %d violations, want %d", len(rep.Violations), len(wants))
	}

	// Without the allowlist entry the environment variable name is reported.
	strict, err := checkLiterals(root, mod, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(strict.Violations) != len(wants)+1 {
		t.Errorf("without allowlist: got %d violations, want %d", len(strict.Violations), len(wants)+1)
	}
	if !slices.ContainsFunc(strict.Violations, func(v LiteralViolation) bool {
		return v.File == "internal/platform/linux/i.go" && v.Line == 3
	}) {
		t.Error("without allowlist: SUDO_UID literal was not reported")
	}
}

// TestAllowlistHoldsNoResultCodes keeps the allowlist from hiding a real
// code.
func TestAllowlistHoldsNoResultCodes(t *testing.T) {
	for _, e := range codes.All() {
		if literalAllowlist[string(e.Code)] {
			t.Errorf("allowlist contains the registered code %s", e.Code)
		}
	}
}
