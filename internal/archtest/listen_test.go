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

	"github.com/blue126/remotecc-client/internal/core/paths"
)

const (
	xsysModule   = "golang.org/x/sys"
	uapiPkg      = "golang.zx2c4.com/wireguard/ipc"
	namedpipePkg = "golang.zx2c4.com/wireguard/ipc/namedpipe"
	httptestPkg  = "net/http/httptest"
)

// netListeners are the symbols of package net that open a listening socket
// or make a listener of a descriptor. The type net.Listener is not one.
var netListeners = []string{
	"FileListener", "FilePacketConn", "Listen", "ListenConfig", "ListenIP",
	"ListenMulticastUDP", "ListenPacket", "ListenTCP", "ListenUDP",
	"ListenUnix", "ListenUnixgram",
}

// listens reports whether the symbol name of package imp opens, or serves on,
// a listening socket or a named pipe.
func listens(imp, name string) bool {
	switch {
	case imp == "net":
		return slices.Contains(netListeners, name)
	case imp == "crypto/tls":
		return name == "Listen"
	case imp == "net/http":
		return name == "Server" || strings.HasPrefix(name, "Serve") || strings.HasPrefix(name, "ListenAndServe")
	case imp == httptestPkg:
		return strings.HasPrefix(name, "New") && strings.HasSuffix(name, "Server")
	case imp == uapiPkg:
		return name == "UAPIListen" || name == "UAPIOpen"
	case imp == namedpipePkg:
		return name == "Listen" || name == "ListenConfig"
	case imp == "syscall", under(imp, xsysModule):
		if imp == xsysModule+"/windows" && (strings.HasPrefix(name, "CreateNamedPipe") || name == "NtCreateNamedPipeFile") {
			return true
		}
		return name == "Listen" || name == "Bind"
	}
	return false
}

// hidesListeners reports whether a dot import of imp would hide the use of a
// symbol that listens. Its packages are also the ones that the platform may
// not import under another name.
func hidesListeners(imp string) bool {
	return slices.Contains([]string{"net", "crypto/tls", "net/http", httptestPkg, "syscall", uapiPkg, namedpipePkg}, imp) ||
		under(imp, xsysModule)
}

// platformDir holds the adapters, the only code that may open the control
// endpoint; windowsDir is the one that may serve a named pipe.
const (
	platformDir = "internal/platform"
	windowsDir  = platformDir + "/windows"
)

// unixListeners are the functions of package net that the platform may call
// to listen on a Unix socket, with the network spelled out as "unix".
var unixListeners = []string{"Listen", "ListenUnix"}

// allowedListens returns the selectors of file rel, a production file in
// the platform, that are allowed to listen: net.Listen and net.ListenUnix
// as the function of a call whose first argument is the literal "unix", and
// in the Windows adapters namedpipe.Listen as the function of a call.
func allowedListens(f *ast.File, rel string) map[*ast.SelectorExpr]bool {
	allowed := map[*ast.SelectorExpr]bool{}
	ast.Inspect(f, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		s, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		x, ok := s.X.(*ast.Ident)
		if !ok {
			return true
		}
		switch imp := importOf(f, x.Name); {
		case imp == "net" && slices.Contains(unixListeners, s.Sel.Name):
			if len(call.Args) > 0 {
				if lit, ok := call.Args[0].(*ast.BasicLit); ok && lit.Kind == token.STRING {
					if v, err := strconv.Unquote(lit.Value); err == nil && v == "unix" {
						allowed[s] = true
					}
				}
			}
		case imp == namedpipePkg && s.Sel.Name == "Listen" && under(rel, windowsDir):
			allowed[s] = true
		}
		return true
	})
	return allowed
}

// listenProblems scans the production files outside test/e2e for uses of
// what listens, whether called or not. Nothing outside the platform
// listens. In the platform only the calls of allowedListens may, and the
// Windows adapters may also name namedpipe.ListenConfig; the packages that
// hidesListeners knows may not be imported under another name there.
func listenProblems(root string) ([]string, error) {
	var problems []string
	fset := token.NewFileSet()
	err := walkGoFiles(root, func(p, rel string) error {
		if under(rel, "test/e2e") {
			return nil
		}
		platform := under(rel, platformDir)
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
			if spec.Name == nil || !hidesListeners(imp) {
				continue
			}
			switch {
			case spec.Name.Name == ".":
				report(spec, "dot import of "+imp)
			case platform && spec.Name.Name != "_":
				report(spec, "import alias of "+imp)
			}
		}
		var allowed map[*ast.SelectorExpr]bool
		if platform {
			allowed = allowedListens(f, rel)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			s, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			x, ok := s.X.(*ast.Ident)
			if !ok {
				return true
			}
			imp := importOf(f, x.Name)
			switch {
			case !listens(imp, s.Sel.Name), allowed[s]:
			case imp == namedpipePkg && s.Sel.Name == "ListenConfig" && under(rel, windowsDir):
			default:
				report(n, "uses "+imp+"."+s.Sel.Name)
			}
			return true
		})
		return nil
	})
	return problems, err
}

func TestOnlyPlatformListens(t *testing.T) {
	problems, err := listenProblems(repoRoot(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range problems {
		t.Error(p)
	}
}

// TestNetListenersAreKnown looks at the standard library for functions and
// types of package net that the list does not have.
func TestNetListenersAreKnown(t *testing.T) {
	cmd := exec.Command("go", "list", "-f", "{{.Dir}}", "net")
	cmd.Dir = repoRoot(t)
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	if !slices.IsSorted(netListeners) {
		t.Error("the list is not sorted")
	}
	var found []string
	note := func(name string) {
		listener := strings.HasPrefix(name, "Listen") && name != "Listener"
		if (listener || name == "FileListener" || name == "FilePacketConn") && !slices.Contains(found, name) {
			found = append(found, name)
		}
	}
	for _, f := range parseDir(t, strings.TrimSpace(string(out))) {
		for _, d := range f.Decls {
			switch d := d.(type) {
			case *ast.FuncDecl:
				if d.Recv == nil {
					note(d.Name.Name)
				}
			case *ast.GenDecl:
				for _, s := range d.Specs {
					if ts, ok := s.(*ast.TypeSpec); ok {
						note(ts.Name.Name)
					}
				}
			}
		}
	}
	slices.Sort(found)
	if !slices.Equal(found, netListeners) {
		t.Errorf("package net has %v", found)
	}
}

func TestListenCheckCatchesViolations(t *testing.T) {
	file := func(pkg, imp, code string) string {
		return "package " + pkg + "\n\nimport " + imp + "\n\n" + code + "\n"
	}
	const unixPkg = `"golang.org/x/sys/unix"`
	root := t.TempDir()
	writeFiles(t, root, map[string]string{
		"go.mod":                              "module example.com/m\n\ngo 1.27\n",
		"internal/core/control/call.go":       file("control", `"net"`, "func f() { _, _ = net.Listen(\"tcp\", \"\") }"),
		"internal/core/control/unix.go":       file("control", `"net"`, "func f() { _, _ = net.Listen(\"unix\", \"\") }"),
		"internal/core/control/value.go":      file("control", `"net"`, "var open = net.ListenUDP"),
		"internal/core/control/config.go":     file("control", `"net"`, "type c struct{ net.ListenConfig }"),
		"internal/core/control/alias.go":      file("control", `n "net"`, "var open = n.ListenPacket"),
		"internal/core/control/dot.go":        file("control", `. "net"`, "var open = Listen"),
		"internal/core/control/fd_windows.go": file("control", `"net"`, "var open = []any{net.FileListener, net.FilePacketConn}"),
		"internal/app/daemon/tls.go":          file("daemon", `"crypto/tls"`, "var open = tls.Listen"),
		"internal/app/daemon/http.go":         file("daemon", `"net/http"`, "var s http.Server"),
		"internal/app/daemon/serve.go":        file("daemon", `"net/http"`, "var s = http.Serve"),
		"internal/app/daemon/both.go":         file("daemon", `web "net/http"`, "var s = web.ListenAndServeTLS"),
		"internal/app/daemon/dottls.go":       file("daemon", `. "crypto/tls"`, "var c Config"),
		"internal/app/daemon/dotunix.go":      file("daemon", `. `+unixPkg, "var c = Getpid"),
		"internal/port/fake/sys.go":           "//go:build linux\n\n" + file("fake", `"syscall"`, "var open = syscall.Listen"),
		"internal/tools/x/unix.go":            file("main", unixPkg, "var open = unix.Listen"),
		"internal/tools/x/windows.go":         file("main", `w "golang.org/x/sys/windows"`, "var open = w.Listen"),
		"cmd/remotecc/call.go":                file("main", `"net"`, "var open = net.ListenUnix"),
		"internal/app/daemon/uapi.go":         file("daemon", `"`+uapiPkg+`"`, "var open = []any{ipc.UAPIListen, ipc.UAPIOpen}"),
		"internal/app/daemon/dotuapi.go":      file("daemon", `. "`+uapiPkg+`"`, "var open = UAPIOpen"),
		"internal/app/daemon/pipe_windows.go": file("daemon", `np "`+namedpipePkg+`"`, "var open = np.Listen\n\nvar c np.ListenConfig"),
		"internal/app/daemon/dotpipe.go":      file("daemon", `. "`+namedpipePkg+`"`, "var c ListenConfig"),
		"internal/app/daemon/httptest.go":     file("daemon", `"`+httptestPkg+`"`, "var open = []any{httptest.NewServer, httptest.NewTLSServer, httptest.NewUnstartedServer}"),
		"internal/app/daemon/dothttptest.go":  file("daemon", `. "`+httptestPkg+`"`, "var r ResponseRecorder"),
		"internal/tools/x/bind.go":            file("main", `"syscall"`, "var bind = syscall.Bind"),
		"internal/tools/x/bindunix.go":        file("main", unixPkg, "var bind = unix.Bind"),
		"internal/tools/x/pipe.go":            file("main", `"golang.org/x/sys/windows"`, "var open = []any{windows.Bind, windows.CreateNamedPipe, windows.CreateNamedPipeW, windows.NtCreateNamedPipeFile}"),
		// The platform listens on "unix" alone, and the Windows adapters
		// on a named pipe, by direct calls.
		"internal/platform/windows/pipe.go":    file("windows", `"`+namedpipePkg+`"`, "var open = namedpipe.Listen"),
		"internal/platform/windows/sys.go":     file("windows", `"golang.org/x/sys/windows"`, "var open = windows.CreateNamedPipe"),
		"internal/platform/darwin/open.go":     file("darwin", `"net"`, "var open = net.Listen"),
		"internal/platform/darwin/tcp.go":      file("darwin", `"net"`, "func f() { _, _ = net.Listen(\"tcp\", \"\") }"),
		"internal/platform/darwin/network.go":  file("darwin", `"net"`, "func f(network string) { _, _ = net.Listen(network, \"\") }"),
		"internal/platform/darwin/paren.go":    file("darwin", `"net"`, "func f() { _, _ = (net.Listen)(\"unix\", \"\") }"),
		"internal/platform/darwin/unixgram.go": file("darwin", `"net"`, "func f(a *net.UnixAddr) { _, _ = net.ListenUnixgram(\"unixgram\", a) }"),
		"internal/platform/linux/alias.go":     file("linux", `n "net"`, "func f() { _, _ = n.Listen(\"unix\", \"\") }"),
		"internal/platform/darwin/pipe.go":     file("darwin", `"`+namedpipePkg+`"`, "func f() { _, _ = namedpipe.Listen(\"\") }"),
		"internal/platform/darwin/pipecfg.go":  file("darwin", `"`+namedpipePkg+`"`, "var c namedpipe.ListenConfig"),
		"internal/platform/darwin/xunix.go":    file("darwin", `xunix "golang.org/x/sys/unix"`, "var e xunix.Errno"),
		"internal/platform/darwin/bind.go":     file("darwin", `"syscall"`, "func f(fd int, sa syscall.Sockaddr) error { return syscall.Bind(fd, sa) }"),
		// Allowed.
		"internal/platform/darwin/oklistenunix.go": file("darwin", `"net"`, "func f(a *net.UnixAddr) { _, _ = net.ListenUnix(\"unix\", a) }"),
		"internal/platform/linux/oklisten.go":      file("linux", `"net"`, "func f(p string) { _, _ = net.Listen(\"unix\", p) }"),
		"internal/platform/windows/okpipe.go":      file("windows", `"`+namedpipePkg+`"`, "func f(p string) { _, _ = namedpipe.Listen(p); _, _ = (&namedpipe.ListenConfig{}).Listen(p) }"),
		"internal/platform/linux/okblank.go":       file("linux", `_ "net"`, ""),
		"internal/platform/darwin/ok_test.go":      file("darwin", `"net"`, "var open = net.Listen"),
		"internal/app/daemon/okpipe.go":            file("daemon", `"`+namedpipePkg+`"`, "var dial = namedpipe.DialContext"),
		"internal/app/daemon/okuapi.go":            file("daemon", `"`+uapiPkg+`"`, "var l ipc.UAPIListener"),
		"internal/app/daemon/okhttptest.go":        file("daemon", `"`+httptestPkg+`"`, "var r = httptest.NewRecorder"),
		"internal/app/daemon/okwin.go":             file("daemon", `"golang.org/x/sys/windows"`, "var open = windows.ConnectNamedPipe"),
		"internal/app/daemon/okbind.go":            file("daemon", `"golang.zx2c4.com/wireguard/conn"`, "var b conn.Bind"),
		"test/e2e/fakehub/open.go":                 file("fakehub", `"net"`, "var open = net.Listen"),
		"internal/core/control/ok.go":              file("control", `"net"`, "func f(l net.Listener) (net.Conn, error) { return l.Accept() }\n\nvar d net.Dialer\n\nvar p = net.Pipe"),
		"internal/core/control/ok_test.go":         file("control", `"net"`, "var open = net.Listen"),
		"internal/core/control/other.go":           file("control", `"example.com/other/net"`, "var open = net.Listen"),
		"internal/core/control/field.go":           "package control\n\ntype l struct{ Listen func() }\n\nfunc g(x l) { x.Listen() }\n",
		"internal/app/daemon/ok.go":                file("daemon", `"net/http"`, "var c http.Client"),
		"internal/app/daemon/oktls.go":             file("daemon", `"crypto/tls"`, "var c tls.Config"),
		"internal/app/daemon/oksys.go":             file("daemon", `"syscall"`, "var e syscall.Errno"),
		"internal/app/daemon/okdot.go":             file("daemon", `. "strings"`, "var b Builder"),
		"internal/app/daemon/sysext.go":            file("daemon", `"golang.org/x/system"`, "var open = system.Listen"),
		"internal/app/daemon/ok_listener.go":       file("daemon", `"net"`, "type wrapped struct{ net.Listener }"),
	})
	want := []string{
		"cmd/remotecc/call.go:5: uses net.ListenUnix",
		"internal/app/daemon/both.go:5: uses net/http.ListenAndServeTLS",
		"internal/app/daemon/dothttptest.go:3: dot import of " + httptestPkg,
		"internal/app/daemon/dotpipe.go:3: dot import of " + namedpipePkg,
		"internal/app/daemon/dottls.go:3: dot import of crypto/tls",
		"internal/app/daemon/dotuapi.go:3: dot import of " + uapiPkg,
		"internal/app/daemon/dotunix.go:3: dot import of golang.org/x/sys/unix",
		"internal/app/daemon/http.go:5: uses net/http.Server",
		"internal/app/daemon/httptest.go:5: uses " + httptestPkg + ".NewServer",
		"internal/app/daemon/httptest.go:5: uses " + httptestPkg + ".NewTLSServer",
		"internal/app/daemon/httptest.go:5: uses " + httptestPkg + ".NewUnstartedServer",
		"internal/app/daemon/pipe_windows.go:5: uses " + namedpipePkg + ".Listen",
		"internal/app/daemon/pipe_windows.go:7: uses " + namedpipePkg + ".ListenConfig",
		"internal/app/daemon/serve.go:5: uses net/http.Serve",
		"internal/app/daemon/tls.go:5: uses crypto/tls.Listen",
		"internal/app/daemon/uapi.go:5: uses " + uapiPkg + ".UAPIListen",
		"internal/app/daemon/uapi.go:5: uses " + uapiPkg + ".UAPIOpen",
		"internal/core/control/alias.go:5: uses net.ListenPacket",
		"internal/core/control/call.go:5: uses net.Listen",
		"internal/core/control/config.go:5: uses net.ListenConfig",
		"internal/core/control/dot.go:3: dot import of net",
		"internal/core/control/fd_windows.go:5: uses net.FileListener",
		"internal/core/control/fd_windows.go:5: uses net.FilePacketConn",
		"internal/core/control/unix.go:5: uses net.Listen",
		"internal/core/control/value.go:5: uses net.ListenUDP",
		"internal/platform/darwin/bind.go:5: uses syscall.Bind",
		"internal/platform/darwin/network.go:5: uses net.Listen",
		"internal/platform/darwin/open.go:5: uses net.Listen",
		"internal/platform/darwin/paren.go:5: uses net.Listen",
		"internal/platform/darwin/pipe.go:5: uses " + namedpipePkg + ".Listen",
		"internal/platform/darwin/pipecfg.go:5: uses " + namedpipePkg + ".ListenConfig",
		"internal/platform/darwin/tcp.go:5: uses net.Listen",
		"internal/platform/darwin/unixgram.go:5: uses net.ListenUnixgram",
		"internal/platform/darwin/xunix.go:3: import alias of golang.org/x/sys/unix",
		"internal/platform/linux/alias.go:3: import alias of net",
		"internal/platform/windows/pipe.go:5: uses " + namedpipePkg + ".Listen",
		"internal/platform/windows/sys.go:5: uses golang.org/x/sys/windows.CreateNamedPipe",
		"internal/port/fake/sys.go:7: uses syscall.Listen",
		"internal/tools/x/bind.go:5: uses syscall.Bind",
		"internal/tools/x/bindunix.go:5: uses golang.org/x/sys/unix.Bind",
		"internal/tools/x/pipe.go:5: uses golang.org/x/sys/windows.Bind",
		"internal/tools/x/pipe.go:5: uses golang.org/x/sys/windows.CreateNamedPipe",
		"internal/tools/x/pipe.go:5: uses golang.org/x/sys/windows.CreateNamedPipeW",
		"internal/tools/x/pipe.go:5: uses golang.org/x/sys/windows.NtCreateNamedPipeFile",
		"internal/tools/x/unix.go:5: uses golang.org/x/sys/unix.Listen",
		"internal/tools/x/windows.go:5: uses golang.org/x/sys/windows.Listen",
	}
	got, err := listenProblems(root)
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Errorf("problems:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// ---- endpoint literals ----

// pathsPkg is the only package that may spell the control endpoint.
const pathsPkg = "internal/core/paths"

// endpointParts are parts of the endpoints that nothing else has any use
// for, in lower case.
var endpointParts = []string{
	"remotecc.sock",
	"/run/remotecc",
	"remotecc/run",
	"protectedprefix",
	`remotecc\control`,
}

// constantString returns the value of a string literal, or of literals
// joined by +.
func constantString(e ast.Expr) (string, bool) {
	switch e := e.(type) {
	case *ast.BasicLit:
		if e.Kind == token.STRING {
			s, err := strconv.Unquote(e.Value)
			return s, err == nil
		}
	case *ast.ParenExpr:
		return constantString(e.X)
	case *ast.BinaryExpr:
		x, okX := constantString(e.X)
		y, okY := constantString(e.Y)
		return x + y, e.Op == token.ADD && okX && okY
	}
	return "", false
}

// endpointProblems scans the production files outside core/paths for string
// literals that spell a control endpoint or a part of it.
func endpointProblems(root string) ([]string, error) {
	var problems []string
	fset := token.NewFileSet()
	err := walkGoFiles(root, func(p, rel string) error {
		if under(rel, pathsPkg) {
			return nil
		}
		f, err := parser.ParseFile(fset, p, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		ast.Inspect(f, func(n ast.Node) bool {
			if _, ok := n.(*ast.ImportSpec); ok {
				return false
			}
			e, ok := n.(ast.Expr)
			if !ok {
				return true
			}
			s, ok := constantString(e)
			if !ok {
				return true
			}
			low := strings.ToLower(s)
			if slices.ContainsFunc(endpointParts, func(part string) bool { return strings.Contains(low, part) }) {
				problems = append(problems, fmt.Sprintf("%s:%d: %q", rel, fset.Position(n.Pos()).Line, s))
			}
			return false // the parts are in the whole
		})
		return nil
	})
	return problems, err
}

func TestOnlyPathsSpellsTheEndpoint(t *testing.T) {
	root := repoRoot(t)
	problems, err := endpointProblems(root)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range problems {
		t.Error(p)
	}
	low := strings.ToLower(paths.ControlEndpoint())
	if !slices.ContainsFunc(endpointParts, func(part string) bool { return strings.Contains(low, part) }) {
		t.Errorf("the check does not know %q", low)
	}
	// The other endpoints are in a table of the same package.
	endpoints := 0
	for _, f := range parseDir(t, filepath.Join(root, filepath.FromSlash(pathsPkg))) {
		ast.Inspect(f, func(n ast.Node) bool {
			table, ok := n.(*ast.ValueSpec)
			if !ok || len(table.Names) != 1 || table.Names[0].Name != "controlEndpoints" {
				return true
			}
			ast.Inspect(table, func(n ast.Node) bool {
				if kv, ok := n.(*ast.KeyValueExpr); ok {
					s, ok := constantString(kv.Value)
					low := strings.ToLower(s)
					if !ok || !slices.ContainsFunc(endpointParts, func(part string) bool { return strings.Contains(low, part) }) {
						t.Errorf("the check does not know %q", s)
					}
					endpoints++
				}
				return true
			})
			return false
		})
	}
	if endpoints != 3 {
		t.Errorf("%d endpoints found, want 3", endpoints)
	}
}

func TestEndpointCheckCatchesViolations(t *testing.T) {
	root := t.TempDir()
	line := func(pkg, value string) string { return "package " + pkg + "\n\nvar s = " + value + "\n" }
	writeFiles(t, root, map[string]string{
		"go.mod":                              "module example.com/m\n\ngo 1.27\n",
		"internal/app/daemon/mac.go":          line("daemon", `"/Library/Application Support/remotecc/run/remotecc.sock"`),
		"internal/app/daemon/dir.go":          line("daemon", `"/Library/Application Support/remotecc/run"`),
		"internal/app/daemon/joined.go":       line("daemon", `"/run/" + ("remote" + "cc")`),
		"internal/platform/linux/a.go":        line("linux", `"/run/remotecc/remotecc.sock"`),
		"internal/platform/windows/a.go":      line("windows", "`\\\\.\\pipe\\ProtectedPrefix\\Administrators\\remotecc\\control`"),
		"internal/platform/windows/b.go":      line("windows", "`\\\\.\\PIPE\\remotecc\\Control`"),
		"test/e2e/a.go":                       line("e2e", `"remotecc.sock"`),
		"cmd/remotecc/a.go":                   line("main", "len(`/run/remotecc`)"),
		"internal/core/paths/ok.go":           line("paths", `"/run/remotecc/remotecc.sock"`),
		"internal/app/daemon/ok.go":           line("daemon", `"/Library/Application Support/remotecc/" + "versions"`),
		"internal/app/daemon/ok2.go":          "package daemon\n\n// s is not /run/remotecc/remotecc.sock.\nvar s2 = \"remotecc control\"\n",
		"internal/app/daemon/ok_import.go":    "package daemon\n\nimport _ \"example.com/run/remotecc\"\n",
		"internal/app/daemon/literal_test.go": line("daemon", `"/run/remotecc/remotecc.sock"`),
	})
	want := []string{
		`cmd/remotecc/a.go:3: "/run/remotecc"`,
		`internal/app/daemon/dir.go:3: "/Library/Application Support/remotecc/run"`,
		`internal/app/daemon/joined.go:3: "/run/remotecc"`,
		`internal/app/daemon/mac.go:3: "/Library/Application Support/remotecc/run/remotecc.sock"`,
		`internal/platform/linux/a.go:3: "/run/remotecc/remotecc.sock"`,
		`internal/platform/windows/a.go:3: "\\\\.\\pipe\\ProtectedPrefix\\Administrators\\remotecc\\control"`,
		`internal/platform/windows/b.go:3: "\\\\.\\PIPE\\remotecc\\Control"`,
		`test/e2e/a.go:3: "remotecc.sock"`,
	}
	got, err := endpointProblems(root)
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Errorf("problems:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}
