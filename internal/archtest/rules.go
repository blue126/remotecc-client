package archtest

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// The packages that take untrusted device bundle bytes, relative to the
// module root.
const (
	bundlePkg = "internal/core/bundle"
	trustPkg  = "internal/core/trust"
)

// statePkg reads and writes the state files.
const statePkg = "internal/core/state"

// controlPkg holds the control protocol, whose message types genschema
// renders.
const controlPkg = "internal/core/control"

// updatePkg holds the release manifest types, which genschema renders.
const updatePkg = "internal/core/update"

// stateImporters are the only packages that may import statePkg: who may
// write state, and what is derived from its types.
var stateImporters = []string{
	"internal/app/daemon", "internal/app/install", "internal/core/update", "internal/tools/genschema", "test/e2e",
}

// appImporters lists, for each app package, the packages besides cmd and
// itself that may import it (AD-1): the CLI dispatches to the daemon and
// install roles, and checkbundle reuses the check install runs. Any other
// import of an app package, from another app package or a tool, is a
// violation.
var appImporters = map[string][]string{
	"internal/app/daemon":  {"internal/app/cli"},
	"internal/app/install": {"internal/app/cli", "internal/tools/checkbundle"},
}

// scanTool runs git to read what a push would publish. It is a tool for the
// computer of a developer and has no part in the program.
const scanTool = "internal/tools/publicscan"

// The user-space network stack, which must not ship in the binary.
const (
	netstackPkg  = "golang.zx2c4.com/wireguard/tun/netstack"
	gvisorModule = "gvisor.dev"
)

// isNetstack reports whether imp belongs to the user-space network stack.
func isNetstack(imp string) bool {
	return under(imp, netstackPkg) || under(imp, gvisorModule)
}

// Violation is a single import that breaks a dependency rule.
type Violation struct {
	// File is the importing file, slash-separated and relative to the root.
	File string
	// Package is the importing package directory, relative to the root.
	Package string
	// Import is the imported package path.
	Import string
	// Name is the import name: an alias, "." for a dot import, "_" for a
	// blank import, or "" for a plain import.
	Name string
	// Reason explains which rule was broken.
	Reason string
}

func (v Violation) String() string {
	imp := strconv.Quote(v.Import)
	if v.Name != "" {
		imp = v.Name + " " + imp
	}
	return fmt.Sprintf("%s: package %s imports %s: %s", v.File, v.Package, imp, v.Reason)
}

// Report is the outcome of a Check.
type Report struct {
	// Files lists every scanned file, slash-separated and relative to the root.
	Files []string
	// Violations lists every broken rule, sorted by file and import.
	Violations []Violation
}

// ModulePath reads the module path from root/go.mod.
func ModulePath(root string) (string, error) {
	data, err := os.ReadFile(filepath.Join(root, "go.mod"))
	if err != nil {
		return "", fmt.Errorf("read go.mod: %w", err)
	}
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line := sc.Text()
		if i := strings.Index(line, "//"); i >= 0 {
			line = line[:i]
		}
		line = strings.TrimSpace(line)
		if rest, ok := strings.CutPrefix(line, "module"); ok && rest != "" && (rest[0] == ' ' || rest[0] == '\t') {
			mod := strings.TrimSpace(rest)
			if unq, err := strconv.Unquote(mod); err == nil {
				mod = unq
			}
			return mod, nil
		}
	}
	return "", errors.New("go.mod has no module directive")
}

// Check scans every non-test .go file under root, regardless of GOOS/GOARCH
// file suffixes or build constraints, and reports imports that break the
// hexagonal dependency rules for module.
//
// Skipped: _test.go files, testdata directories, directories whose name
// starts with "." or "_", vendor, the prototype directory and nested
// modules (subdirectories containing their own go.mod).
func Check(root, module string) (Report, error) {
	var rep Report
	fset := token.NewFileSet()
	err := walkGoFiles(root, func(p, rel string) error {
		f, err := parser.ParseFile(fset, p, nil, parser.ImportsOnly|parser.SkipObjectResolution)
		if err != nil {
			return fmt.Errorf("parse %s: %w", rel, err)
		}
		rep.Files = append(rep.Files, rel)
		pkgDir := path.Dir(rel)
		for _, spec := range f.Imports {
			imp, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				return fmt.Errorf("%s: bad import path %s: %w", rel, spec.Path.Value, err)
			}
			name := ""
			if spec.Name != nil {
				name = spec.Name.Name
			}
			if reason := checkImport(module, rel, imp); reason != "" {
				rep.Violations = append(rep.Violations, Violation{
					File: rel, Package: pkgDir, Import: imp, Name: name, Reason: reason,
				})
			}
		}
		return nil
	})
	if err != nil {
		return Report{}, err
	}
	sort.Strings(rep.Files)
	sort.Slice(rep.Violations, func(i, j int) bool {
		a, b := rep.Violations[i], rep.Violations[j]
		if a.File != b.File {
			return a.File < b.File
		}
		return a.Import < b.Import
	})
	return rep, nil
}

// walkGoFiles calls fn for every production .go file under root with its
// path and its slash-separated path relative to root. It applies the skip
// rules documented on Check.
func walkGoFiles(root string, fn func(p, rel string) error) error {
	return filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if rel == "." {
				return nil
			}
			if skipDir(rel, d.Name()) {
				return filepath.SkipDir
			}
			if _, err := os.Stat(filepath.Join(p, "go.mod")); err == nil {
				return filepath.SkipDir // nested module
			}
			return nil
		}
		if !strings.HasSuffix(d.Name(), ".go") || strings.HasSuffix(d.Name(), "_test.go") {
			return nil
		}
		return fn(p, rel)
	})
}

func skipDir(rel, name string) bool {
	if strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") {
		return true
	}
	switch name {
	case "testdata", "vendor":
		return true
	}
	return rel == "prototype"
}

// under reports whether rel is dir or inside it.
func under(rel, dir string) bool {
	return rel == dir || strings.HasPrefix(rel, dir+"/")
}

// checkImport returns the reason why file, a non-test file whose path is
// slash-separated and relative to the module root, may not import imp, or ""
// if the import is allowed. Most rules depend on the package directory alone.
func checkImport(module, file, imp string) string {
	pkgDir := path.Dir(file)
	internal := imp == module || strings.HasPrefix(imp, module+"/")
	target := ""
	if internal {
		target = strings.TrimPrefix(strings.TrimPrefix(imp, module), "/")
	}
	std := !internal && isStdlib(imp)

	switch {
	case under(pkgDir, "internal/core"):
		switch {
		case internal && under(target, "internal/app"):
			return "core must not import internal/app"
		case internal && under(target, "internal/platform"):
			return "core must not import internal/platform (use port interfaces)"
		case internal && under(target, "internal/port/fake"):
			return "core must not import internal/port/fake (fakes are for tests)"
		case internal && under(target, "internal/buildinfo"):
			return "core must not import internal/buildinfo (app passes the version in)"
		case std && imp == "os":
			return "core must not import os (file access goes through PrivFS/UserFS)"
		case std && imp == "os/exec":
			return "core must not import os/exec (processes go through ProcRunner)"
		case std && imp == "os/user":
			return "core must not import os/user (identity comes from port.Env/PeerCred)"
		case std && imp == "io/ioutil":
			return "core must not import io/ioutil (file access goes through PrivFS/UserFS)"
		case std && under(imp, "syscall"):
			return "core must not import syscall (system calls belong in platform adapters)"
		case std && under(imp, "net/http"):
			return "core must not import net/http (downloads go through port.Fetcher)"
		case !internal && under(imp, "golang.org/x/sys"):
			return "core must not import golang.org/x/sys (system calls belong in platform adapters)"
		case std && (imp == "io/fs" || imp == "embed" || imp == "path/filepath") &&
			(under(pkgDir, bundlePkg) || under(pkgDir, trustPkg)):
			return "core/bundle and core/trust must not import " + imp + " (bundles and keys are bytes, never paths)"
		case internal && under(target, "internal/port") && (under(pkgDir, bundlePkg) || under(pkgDir, trustPkg)):
			return "core/bundle and core/trust must not import internal/port (its file ports read by path)"
		case internal && !under(target, "internal/core") && !under(target, "internal/port"):
			return "core may import only internal/core and internal/port (other internal packages can reach os)"
		}

	case under(pkgDir, "internal/port"):
		switch {
		case internal && target != "internal/port":
			return "port and port/fake may import only the standard library and internal/port"
		case !internal && !std:
			return "port and port/fake must not import third-party modules"
		}

	case under(pkgDir, "internal/platform"):
		own := platformRoot(pkgDir)
		switch {
		case internal && under(target, "internal/app"):
			return "platform must not import internal/app"
		case internal && under(target, "internal/core"):
			return "platform must not import internal/core"
		case internal && under(target, "internal/platform") && (own == "" || !under(target, own)):
			return "platform must not import another platform package"
		}

	case under(pkgDir, "cmd"):
		if internal && !under(target, "internal/app") && !under(target, "internal/buildinfo") {
			return "cmd may import only internal/app/... and internal/buildinfo"
		}

	case under(pkgDir, "internal/buildinfo"):
		if internal && !under(target, "internal/buildinfo") {
			return "buildinfo must not import internal packages"
		}

	case under(pkgDir, "internal/tools/gencodes"):
		// The generator must keep building whatever a registry change
		// breaks elsewhere, so it depends on the registry alone.
		switch {
		case internal && target != "internal/core/codes":
			return "gencodes may import only the standard library and internal/core/codes"
		case !internal && !std:
			return "gencodes must not import third-party modules"
		}

	case under(pkgDir, "internal/tools/genschema"):
		// Only its direct imports are limited: the packages it renders
		// import other core packages, and those have to build too.
		switch {
		case internal && target != bundlePkg && target != statePkg && target != controlPkg && target != updatePkg:
			return "genschema may import only the standard library, internal/core/bundle, internal/core/control, internal/core/state and internal/core/update"
		case !internal && !std:
			return "genschema must not import third-party modules"
		}

	case under(pkgDir, "internal/tools/releasemanifest"):
		// It judges a manifest by the client's own code and nothing else.
		switch {
		case internal && target != trustPkg && target != updatePkg:
			return "releasemanifest may import only the standard library, internal/core/trust and internal/core/update"
		case !internal && !std:
			return "releasemanifest must not import third-party modules"
		}
	}

	// Rules for every package; a layer rule above takes precedence.
	switch {
	case internal && under(target, "internal/port/fake") &&
		!under(pkgDir, "internal/port/fake") && !under(pkgDir, "test/e2e"):
		return "only internal/port/fake and test/e2e may import internal/port/fake (fakes must not ship in the binary)"
	case internal && under(target, "internal/platform") &&
		!under(pkgDir, "internal/app") && !under(pkgDir, "internal/platform"):
		return "only internal/app may import platform packages"
	case internal && under(target, statePkg) && !under(pkgDir, statePkg) &&
		!slices.ContainsFunc(stateImporters, func(dir string) bool { return under(pkgDir, dir) }):
		return "only app/daemon, app/install, core/update, genschema and test/e2e may import core/state (others go through the control channel)"
	case isNetstack(imp) && !under(pkgDir, "test/e2e"):
		return "only tests and test/e2e may import the user-space network stack (it must not ship in the binary)"
	case internal && under(target, "internal/app") && !under(pkgDir, "cmd") && !allowedAppImport(pkgDir, target):
		return "only cmd and the importers AD-1 names may import " + target
	case isExec(imp) && !isProcRunnerFile(file) && !under(pkgDir, scanTool):
		return "only internal/platform/<os>/procrunner_<os>.go may import " + imp + " (processes go through ProcRunner)"
	case under(imp, "github.com/kardianos/service") && file != "internal/platform/darwin/service_darwin.go":
		// The AD-3 exception: kardianos runs launchctl itself, and only this
		// adapter may rely on that.
		return "only internal/platform/darwin/service_darwin.go may import " + imp + " (AD-3 exception for that adapter only)"
	}
	return ""
}

// isExec reports whether imp starts processes the way os/exec does:
// os/exec itself, or golang.org/x/sys/execabs, which re-exports it.
func isExec(imp string) bool {
	return imp == "os/exec" || imp == "golang.org/x/sys/execabs"
}

// knownOS lists the GOOS values, as go/build knows them.
var knownOS = []string{
	"aix", "android", "darwin", "dragonfly", "freebsd", "hurd", "illumos", "ios", "js",
	"linux", "nacl", "netbsd", "openbsd", "plan9", "solaris", "wasip1", "windows", "zos",
}

// isProcRunnerFile reports whether file is the ProcRunner adapter of a
// platform: internal/platform/<os>/procrunner_<os>.go, directly in the
// directory of its own os, where <os> is a GOOS value.
func isProcRunnerFile(file string) bool {
	parts := strings.Split(file, "/")
	return len(parts) == 4 && parts[0] == "internal" && parts[1] == "platform" &&
		slices.Contains(knownOS, parts[2]) && parts[3] == "procrunner_"+parts[2]+".go"
}

// platformRoot returns "internal/platform/<os>" for a directory inside it,
// or "" for internal/platform itself, which owns no platform package.
func platformRoot(pkgDir string) string {
	parts := strings.SplitN(pkgDir, "/", 4)
	if len(parts) < 3 {
		return ""
	}
	return strings.Join(parts[:3], "/")
}

// isStdlib reports whether imp looks like a standard-library path: its first
// element contains no dot.
func isStdlib(imp string) bool {
	first, _, _ := strings.Cut(imp, "/")
	return !strings.Contains(first, ".")
}

// allowedAppImport reports whether the package in dir may import the app
// package target: its own package or a subpackage of it, or an importer
// appImporters names.
func allowedAppImport(dir, target string) bool {
	parts := strings.SplitN(target, "/", 4)
	if len(parts) < 3 {
		return false
	}
	app := strings.Join(parts[:3], "/") // internal/app/<role>
	if under(dir, app) {
		return true
	}
	return slices.ContainsFunc(appImporters[app], func(d string) bool { return under(dir, d) })
}
