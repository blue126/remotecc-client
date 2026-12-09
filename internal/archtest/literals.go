package archtest

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"regexp"
	"sort"
	"strconv"

	"github.com/blue126/remotecc-client/internal/core/codes"
)

// codesPkg is the only package allowed to spell result codes, relative to
// the module root.
const codesPkg = "internal/core/codes"

// codeLike matches the shape of a result code with at least one underscore.
// Single-word codes are caught by comparing against the registry instead.
var codeLike = regexp.MustCompile(`^[A-Z][A-Z0-9]*(_[A-Z0-9]+)+$`)

// literalAllowlist is the explicit set of string literal values that look
// like result codes but are not, such as environment variable names. Add a
// value here only when production code must spell it.
var literalAllowlist = map[string]bool{
	// The variable that makes wireguard-go write the name of a new utun
	// interface to a file (internal/platform/darwin refuses it).
	"WG_TUN_NAME_FILE": true,
	// The variable in which sudo passes the user ID of the account that ran
	// it (internal/platform/darwin reads it to find the registered
	// employee).
	"SUDO_UID": true,
	// The variable of the ssh agent socket, which mosh keeps when the
	// employee enters the workspace (internal/app/cli).
	"SSH_AUTH_SOCK": true,
	// The variables with which the wg-quick of macOS is told to use
	// wireguard-go and how often wg resolves an endpoint name, when a
	// legacy tunnel is stopped or restored (internal/platform/darwin).
	"WG_QUICK_USERSPACE_IMPLEMENTATION": true,
	"WG_ENDPOINT_RESOLUTION_RETRIES":    true,
}

// LiteralViolation is one place outside internal/core/codes where
// production code spells a result code instead of using a registry
// constant.
type LiteralViolation struct {
	// File is slash-separated and relative to the root.
	File string
	// Line is the 1-based line of the offending expression.
	Line int
	// Text is the offending source text.
	Text string
	// Reason explains which rule was broken.
	Reason string
}

func (v LiteralViolation) String() string {
	return fmt.Sprintf("%s:%d: %s: %s", v.File, v.Line, v.Text, v.Reason)
}

// LiteralReport is the outcome of a CheckLiterals.
type LiteralReport struct {
	// Files lists every scanned file, slash-separated and relative to the root.
	Files []string
	// Violations lists every finding, sorted by file and line.
	Violations []LiteralViolation
}

// CheckLiterals scans the production .go files under root, except those in
// internal/core/codes, for result codes that bypass the registry (AD-9).
// It reports:
//
//   - a string literal whose value has the shape of a result code
//     (upper snake case with an underscore) or equals a registered code,
//     unless the value is in the allowlist;
//   - a conversion to the codes.Code type, which would mint a code from an
//     arbitrary string.
//
// Import paths and struct tags are not string values and are ignored. The
// files scanned are those Check scans: no tests, no prototype directory.
func CheckLiterals(root, module string) (LiteralReport, error) {
	return checkLiterals(root, module, literalAllowlist)
}

func checkLiterals(root, module string, allow map[string]bool) (LiteralReport, error) {
	registered := map[string]bool{}
	for _, e := range codes.All() {
		registered[string(e.Code)] = true
	}
	codesImport := module + "/" + codesPkg

	var rep LiteralReport
	fset := token.NewFileSet()
	err := walkGoFiles(root, func(p, rel string) error {
		if under(rel, codesPkg) {
			return nil
		}
		f, err := parser.ParseFile(fset, p, nil, parser.SkipObjectResolution)
		if err != nil {
			return fmt.Errorf("parse %s: %w", rel, err)
		}
		rep.Files = append(rep.Files, rel)
		report := func(n ast.Node, text, reason string) {
			rep.Violations = append(rep.Violations, LiteralViolation{
				File: rel, Line: fset.Position(n.Pos()).Line, Text: text, Reason: reason,
			})
		}

		// Local names under which this file can reach the codes package:
		// qualifiers for "codes.Code", and whether a dot import makes a
		// bare "Code" refer to it.
		qualifiers := map[string]bool{}
		dotImport := false
		for _, spec := range f.Imports {
			imp, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				return fmt.Errorf("%s: bad import path %s: %w", rel, spec.Path.Value, err)
			}
			if imp != codesImport {
				continue
			}
			switch {
			case spec.Name == nil:
				qualifiers["codes"] = true
			case spec.Name.Name == ".":
				dotImport = true
			case spec.Name.Name != "_":
				qualifiers[spec.Name.Name] = true
			}
		}

		tags := map[*ast.BasicLit]bool{}
		ast.Inspect(f, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.ImportSpec:
				return false
			case *ast.Field:
				if n.Tag != nil {
					tags[n.Tag] = true
				}
			case *ast.BasicLit:
				if n.Kind != token.STRING || tags[n] {
					return true
				}
				val, err := strconv.Unquote(n.Value)
				if err != nil || allow[val] {
					return true
				}
				switch {
				case registered[val]:
					report(n, n.Value, "result code literal outside "+codesPkg+" (use the registry constant)")
				case codeLike.MatchString(val):
					report(n, n.Value, "string literal shaped like a result code outside "+codesPkg+" (register the code, or add the value to the allowlist in archtest/literals.go)")
				}
			case *ast.CallExpr:
				if len(n.Args) != 1 {
					return true
				}
				fun := n.Fun
				for {
					paren, ok := fun.(*ast.ParenExpr)
					if !ok {
						break
					}
					fun = paren.X
				}
				converts := false
				switch fn := fun.(type) {
				case *ast.SelectorExpr:
					x, ok := fn.X.(*ast.Ident)
					converts = ok && qualifiers[x.Name] && fn.Sel.Name == "Code"
				case *ast.Ident:
					converts = dotImport && fn.Name == "Code"
				}
				if converts {
					report(n, "codes.Code(...)", "conversion to codes.Code outside "+codesPkg+" (only registered constants are result codes)")
				}
			}
			return true
		})
		return nil
	})
	if err != nil {
		return LiteralReport{}, err
	}
	sort.Strings(rep.Files)
	sort.SliceStable(rep.Violations, func(i, j int) bool {
		a, b := rep.Violations[i], rep.Violations[j]
		if a.File != b.File {
			return a.File < b.File
		}
		return a.Line < b.Line
	})
	return rep, nil
}
