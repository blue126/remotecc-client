package archtest

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// repoRoot walks up from the test's working directory to the go.mod.
func repoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found above working directory")
		}
		dir = parent
	}
}

func TestRepositoryConformsToDependencyRules(t *testing.T) {
	root := repoRoot(t)
	mod, err := ModulePath(root)
	if err != nil {
		t.Fatal(err)
	}
	if mod != "github.com/blue126/remotecc-client" {
		t.Fatalf("module path = %q", mod)
	}
	rep, err := Check(root, mod)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range rep.Violations {
		t.Errorf("dependency violation: %s", v)
	}
	// Sanity: the scan covers every layer, including files for other GOOS
	// values, and skips the prototype module.
	for _, want := range []string{
		"cmd/remotecc/main.go",
		"internal/core/codes/codes.go",
		"internal/port/clock.go",
		"internal/port/fake/clock.go",
		"internal/platform/windows/doc.go",
		"internal/buildinfo/buildinfo.go",
		"internal/tools/gencodes/main.go",
		"internal/tools/genschema/main.go",
		"internal/tools/genvectors/main.go",
		"internal/tools/releasemanifest/main.go",
		"internal/core/tunnel/tunnel.go",
		"test/e2e/fakehub/hub.go",
	} {
		if !slices.Contains(rep.Files, want) {
			t.Errorf("scan did not include %s", want)
		}
	}
	for _, f := range rep.Files {
		if strings.HasPrefix(f, "prototype/") || strings.HasSuffix(f, "_test.go") {
			t.Errorf("scan included excluded file %s", f)
		}
	}
}

func writeFiles(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for name, content := range files {
		p := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestSyntheticViolationsAreReported(t *testing.T) {
	const mod = "example.com/m"
	root := t.TempDir()

	type want struct {
		file, imp, name, reason string
	}
	var wants []want
	files := map[string]string{"go.mod": "module " + mod + "\n\ngo 1.27\n"}
	bad := func(file, pkg, name, imp, reason string) {
		spec := `"` + imp + `"`
		if name != "" {
			spec = name + " " + spec
		}
		files[file] = "package " + pkg + "\n\nimport " + spec + "\n"
		wants = append(wants, want{file, imp, name, reason})
	}

	// core
	bad("internal/core/a/app.go", "a", "", mod+"/internal/app/daemon", "core must not import internal/app")
	bad("internal/core/a/plat.go", "a", "plat", mod+"/internal/platform/darwin", "core must not import internal/platform")
	bad("internal/core/a/fake.go", "a", ".", mod+"/internal/port/fake", "core must not import internal/port/fake")
	bad("internal/core/a/bi.go", "a", "", mod+"/internal/buildinfo", "core must not import internal/buildinfo")
	bad("internal/core/a/arch.go", "a", "", mod+"/internal/archtest", "core may import only internal/core and internal/port")
	bad("internal/core/a/os_windows.go", "a", "", "os", "core must not import os")
	bad("internal/core/a/exec_linux.go", "a", "run", "os/exec", "core must not import os/exec")
	bad("internal/core/a/ioutil.go", "a", "", "io/ioutil", "core must not import io/ioutil")
	bad("internal/core/a/syscall_windows.go", "a", "", "syscall", "core must not import syscall")
	bad("internal/core/a/user.go", "a", "", "os/user", "core must not import os/user")
	bad("internal/core/a/http.go", "a", "", "net/http", "core must not import net/http")
	bad("internal/core/a/xsys_darwin.go", "a", "", "golang.org/x/sys/unix", "core must not import golang.org/x/sys")
	bad("internal/core/bundle/fs.go", "bundle", "", "io/fs", "core/bundle and core/trust must not import io/fs")
	bad("internal/core/bundle/sub/embed.go", "sub", "_", "embed", "core/bundle and core/trust must not import embed")
	bad("internal/core/trust/path_windows.go", "trust", "fp", "path/filepath", "core/bundle and core/trust must not import path/filepath")
	bad("internal/core/bundle/port.go", "bundle", "", mod+"/internal/port", "core/bundle and core/trust must not import internal/port")
	bad("internal/core/trust/port.go", "trust", "p", mod+"/internal/port/sub", "core/bundle and core/trust must not import internal/port")
	// port and fake
	bad("internal/port/codes.go", "port", "", mod+"/internal/core/codes", "may import only the standard library and internal/port")
	bad("internal/port/sys_darwin.go", "port", "", "golang.org/x/sys/unix", "must not import third-party")
	bad("internal/port/fake/core_linux.go", "fake", "_", mod+"/internal/core/codes", "may import only the standard library and internal/port")
	bad("internal/port/fake/third.go", "fake", "", "github.com/other/lib", "must not import third-party")
	// platform
	bad("internal/platform/darwin/app.go", "darwin", "", mod+"/internal/app/daemon", "platform must not import internal/app")
	bad("internal/platform/linux/core.go", "linux", "", mod+"/internal/core/paths", "platform must not import internal/core")
	bad("internal/platform/windows/other_windows.go", "windows", "d", mod+"/internal/platform/darwin", "another platform package")
	bad("internal/platform/root.go", "platform", "", mod+"/internal/platform/linux", "another platform package")
	// fake and platform imports outside their allowed importers
	bad("internal/app/daemon/fake.go", "daemon", "", mod+"/internal/port/fake", "only internal/port/fake and test/e2e may import internal/port/fake")
	bad("test/e2e/plat.go", "e2e", "", mod+"/internal/platform/linux", "only internal/app may import platform packages")
	bad("internal/archtest/plat.go", "archtest", "", mod+"/internal/platform/darwin", "only internal/app may import platform packages")
	// cmd
	bad("cmd/remotecc/core.go", "main", "", mod+"/internal/core/codes", "cmd may import only")
	bad("cmd/remotecc/port.go", "main", "", mod+"/internal/port", "cmd may import only")
	// buildinfo
	bad("internal/buildinfo/codes.go", "buildinfo", "", mod+"/internal/core/codes", "buildinfo must not import internal packages")
	// gencodes
	bad("internal/tools/gencodes/cli.go", "main", "", mod+"/internal/app/cli", "gencodes may import only")
	bad("internal/tools/gencodes/third.go", "main", "", "github.com/other/lib", "gencodes must not import third-party")
	// genschema
	bad("internal/tools/genschema/codes.go", "main", "", mod+"/internal/core/codes", "genschema may import only")
	bad("internal/tools/genschema/third.go", "main", "", "github.com/other/lib", "genschema must not import third-party")
	bad("internal/tools/genschema/server.go", "main", "", mod+"/internal/core/control/sub", "genschema may import only")
	bad("internal/tools/genschema/update.go", "main", "", mod+"/internal/core/update/sub", "genschema may import only")
	bad("internal/tools/genschema/tunnel.go", "main", "", mod+"/internal/core/tunnel", "genschema may import only")
	// releasemanifest
	bad("internal/tools/releasemanifest/codes.go", "main", "", mod+"/internal/core/codes", "releasemanifest may import only")
	bad("internal/tools/releasemanifest/sub.go", "main", "", mod+"/internal/core/trust/sub", "releasemanifest may import only")
	bad("internal/tools/releasemanifest/third.go", "main", "", "github.com/other/lib", "releasemanifest must not import third-party")

	// core/state
	const stateReason = "may import core/state"
	bad("internal/app/cli/state.go", "cli", "", mod+"/internal/core/state", stateReason)
	bad("internal/app/tui/state_windows.go", "tui", "st", mod+"/internal/core/state", stateReason)
	bad("internal/app/daemonize/state.go", "daemonize", "", mod+"/internal/core/state", stateReason)
	bad("internal/core/control/state.go", "control", ".", mod+"/internal/core/state", stateReason)
	bad("internal/core/verify/state.go", "verify", "", mod+"/internal/core/state/sub", stateReason)
	bad("internal/tools/genvectors/state.go", "main", "_", mod+"/internal/core/state", stateReason)
	bad("internal/tools/gencodes/state.go", "main", "", mod+"/internal/core/state", "gencodes may import only")
	bad("internal/tools/genschema/state.go", "main", "", mod+"/internal/core/state/sub", "genschema may import only")
	bad("internal/platform/darwin/state.go", "darwin", "", mod+"/internal/core/state", "platform must not import internal/core")
	bad("cmd/remotecc/state.go", "main", "", mod+"/internal/core/state", "cmd may import only")

	// the user-space network stack
	const netstackReason = "only tests and test/e2e may import the user-space network stack"
	bad("internal/core/tunnel/net.go", "tunnel", "", "golang.zx2c4.com/wireguard/tun/netstack", netstackReason)
	bad("internal/core/tunnel/gv_windows.go", "tunnel", "gv", "gvisor.dev/gvisor/pkg/tcpip", netstackReason)
	bad("internal/app/daemon/net.go", "daemon", "_", "golang.zx2c4.com/wireguard/tun/netstack", netstackReason)
	bad("internal/platform/darwin/gv.go", "darwin", "", "gvisor.dev/gvisor/pkg/tcpip/stack", netstackReason)
	bad("cmd/remotecc/net.go", "main", ".", "golang.zx2c4.com/wireguard/tun/netstack", netstackReason)
	bad("test/other/net.go", "other", "", "golang.zx2c4.com/wireguard/tun/netstack", netstackReason)

	// os/exec outside the ProcRunner adapter of a platform
	const execReason = "only internal/platform/<os>/procrunner_<os>.go may import os/exec"
	bad("internal/platform/darwin/other_darwin.go", "darwin", "", "os/exec", execReason)
	bad("internal/platform/darwin/procrunner_linux.go", "darwin", "", "os/exec", execReason)
	bad("internal/platform/darwin/procrunner.go", "darwin", "", "os/exec", execReason)
	bad("internal/platform/darwin/sub/procrunner_darwin.go", "sub", "", "os/exec", execReason)
	bad("internal/platform/procrunner_platform.go", "platform", "", "os/exec", execReason)
	bad("internal/platform/darwin/netconfig_darwin.go", "darwin", "", "github.com/kardianos/service", "only internal/platform/darwin/service_darwin.go may import github.com/kardianos/service")
	bad("internal/app/daemon/svc.go", "daemon", "", "github.com/kardianos/service", "only internal/platform/darwin/service_darwin.go may import github.com/kardianos/service")
	bad("internal/app/daemon/x.go", "daemon", "", mod+"/internal/app/install", "only cmd and the importers AD-1 names may import internal/app/install")
	bad("internal/app/install/x.go", "install", "", mod+"/internal/app/cli", "only cmd and the importers AD-1 names may import internal/app/cli")
	bad("internal/tools/genvectors/x.go", "main", "", mod+"/internal/app/daemon", "only cmd and the importers AD-1 names may import internal/app/daemon")
	bad("internal/tools/checkbundle/x.go", "main", "", mod+"/internal/app/daemon", "only cmd and the importers AD-1 names may import internal/app/daemon")
	bad("internal/app/daemon/exec.go", "daemon", "", "os/exec", execReason)
	bad("internal/app/procrunner_app.go", "app", "", "os/exec", execReason)
	bad("internal/tools/genschema/exec.go", "main", "", "os/exec", execReason)
	bad("cmd/remotecc/exec.go", "main", "run", "os/exec", execReason)
	bad("test/e2e/exec.go", "e2e", "_", "os/exec", execReason)
	bad("internal/platform/util/procrunner_util.go", "util", "", "os/exec", execReason)
	bad("internal/platform/darwin/execabs_darwin.go", "darwin", "", "golang.org/x/sys/execabs", "only internal/platform/<os>/procrunner_<os>.go may import golang.org/x/sys/execabs")
	bad("internal/platform/util/procrunner_util_execabs.go", "util", "", "golang.org/x/sys/execabs", "may import golang.org/x/sys/execabs")
	bad("internal/app/cli/execabs.go", "cli", "", "golang.org/x/sys/execabs", "may import golang.org/x/sys/execabs")
	bad("test/e2e/execabs.go", "e2e", "ex", "golang.org/x/sys/execabs", "may import golang.org/x/sys/execabs")

	// Allowed imports and excluded locations: none of these may be reported.
	writeFiles(t, root, map[string]string{
		"internal/core/b/ok.go":                         "package b\n\nimport (\n\t\"fmt\"\n\t\"io/fs\"\n\t\"" + mod + "/internal/port\"\n\t\"" + mod + "/internal/core/codes\"\n\t\"golang.org/x/crypto/blake2b\"\n)\n",
		"internal/core/b/ok_test.go":                    "package b\n\nimport (\n\t\"os\"\n\t\"" + mod + "/internal/port/fake\"\n)\n",
		"internal/core/b/testdata/x.go":                 "package x\n\nimport \"os\"\n",
		"internal/port/ok.go":                           "package port\n\nimport (\n\t\"context\"\n\t\"net/netip\"\n)\n",
		"internal/port/fake/ok.go":                      "package fake\n\nimport (\n\t\"sync\"\n\t\"" + mod + "/internal/port\"\n)\n",
		"internal/platform/darwin/procrunner_darwin.go": "package darwin\n\nimport (\n\t\"os/exec\"\n\t\"syscall\"\n\t\"" + mod + "/internal/port\"\n)\n",
		"internal/platform/linux/procrunner_linux.go":   "package linux\n\nimport (\n\t\"os/exec\"\n\t\"golang.org/x/sys/execabs\"\n)\n",
		"internal/platform/darwin/exec_test.go":         "package darwin\n\nimport \"os/exec\"\n",
		"internal/app/cli/exec_test.go":                 "package cli\n\nimport \"os/exec\"\n",
		"internal/platform/darwin/ok.go":                "package darwin\n\nimport (\n\t\"" + mod + "/internal/port\"\n\t\"" + mod + "/internal/platform/darwin/sub\"\n)\n",
		"cmd/remotecc/ok.go":                            "package main\n\nimport (\n\t\"os\"\n\t\"" + mod + "/internal/app/cli\"\n\t\"" + mod + "/internal/buildinfo\"\n)\n",
		"internal/app/cli/ok.go":                        "package cli\n\nimport (\n\t\"" + mod + "/internal/core/codes\"\n\t\"" + mod + "/internal/platform/darwin\"\n)\n",
		"test/e2e/ok.go":                                "package e2e\n\nimport (\n\t\"" + mod + "/internal/port/fake\"\n\t\"" + mod + "/internal/core/codes\"\n)\n",
		"internal/core/tunnel/ok.go":                    "package tunnel\n\nimport (\n\t\"golang.zx2c4.com/wireguard/conn\"\n\t\"golang.zx2c4.com/wireguard/device\"\n\t\"golang.zx2c4.com/wireguard/tun\"\n\t\"gvisor.device.example.com/x\"\n)\n",
		"internal/core/tunnel/ok_test.go":               "package tunnel\n\nimport (\n\t\"golang.zx2c4.com/wireguard/tun/netstack\"\n\t\"gvisor.dev/gvisor/pkg/tcpip\"\n)\n",
		"test/e2e/fakehub/ok.go":                        "package fakehub\n\nimport (\n\t\"golang.zx2c4.com/wireguard/tun/netstack\"\n\t\"gvisor.dev/gvisor/pkg/tcpip\"\n)\n",
		"internal/tools/gencodes/ok.go":                 "package main\n\nimport (\n\t\"os\"\n\t\"" + mod + "/internal/core/codes\"\n)\n",
		"internal/tools/publicscan/ok.go":               "package main\n\nimport (\n\t\"os/exec\"\n\t\"" + mod + "/internal/publicscan\"\n)\n",
		"internal/tools/genschema/ok.go":                "package main\n\nimport (\n\t\"os\"\n\t\"" + mod + "/internal/core/bundle\"\n\t\"" + mod + "/internal/core/control\"\n\t\"" + mod + "/internal/core/state\"\n\t\"" + mod + "/internal/core/update\"\n)\n",
		"internal/tools/releasemanifest/ok.go":          "package main\n\nimport (\n\t\"os\"\n\t\"" + mod + "/internal/core/trust\"\n\t\"" + mod + "/internal/core/update\"\n)\n",
		"internal/app/daemon/state.go":                  "package daemon\n\nimport \"" + mod + "/internal/core/state\"\n",
		"internal/app/daemon/sub/st.go":                 "package sub\n\nimport \"" + mod + "/internal/core/state\"\n",
		"internal/app/install/state.go":                 "package install\n\nimport \"" + mod + "/internal/core/state\"\n",
		"internal/core/update/state.go":                 "package update\n\nimport \"" + mod + "/internal/core/state\"\n",
		"internal/core/state/sub/st.go":                 "package sub\n\nimport \"" + mod + "/internal/core/state\"\n",
		"internal/core/stateless/ok.go":                 "package stateless\n",
		"internal/app/cli/stateless.go":                 "package cli\n\nimport \"" + mod + "/internal/core/stateless\"\n",
		"internal/app/cli/state_test.go":                "package cli\n\nimport \"" + mod + "/internal/core/state\"\n",
		"test/e2e/state.go":                             "package e2e\n\nimport \"" + mod + "/internal/core/state\"\n",
		"prototype/main.go":                             "package main\n\nimport \"" + mod + "/internal/app/daemon\"\n",
		"internal/core/nested/go.mod":                   "module example.com/nested\n",
		"internal/core/nested/x.go":                     "package nested\n\nimport \"os\"\n",
		"_bmad/x.go":                                    "package x\n\nimport \"os\"\n",
	})
	writeFiles(t, root, files)

	rep, err := Check(root, mod)
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range wants {
		found := false
		for _, v := range rep.Violations {
			if v.File == w.file && v.Import == w.imp {
				found = true
				if v.Name != w.name {
					t.Errorf("%s: import name = %q, want %q", w.file, v.Name, w.name)
				}
				if !strings.Contains(v.Reason, w.reason) {
					t.Errorf("%s: reason = %q, want it to contain %q", w.file, v.Reason, w.reason)
				}
				if v.Package != filepath.ToSlash(filepath.Dir(w.file)) {
					t.Errorf("%s: package = %q", w.file, v.Package)
				}
			}
		}
		if !found {
			t.Errorf("violation not reported: %s imports %q (%s)", w.file, w.imp, w.reason)
		}
	}
	if len(rep.Violations) != len(wants) {
		for _, v := range rep.Violations {
			t.Logf("reported: %s", v)
		}
		t.Errorf("got %d violations, want %d", len(rep.Violations), len(wants))
	}
	for _, f := range rep.Files {
		if strings.HasPrefix(f, "prototype/") || strings.Contains(f, "testdata/") ||
			strings.HasPrefix(f, "internal/core/nested/") || strings.HasPrefix(f, "_bmad/") ||
			strings.HasSuffix(f, "_test.go") {
			t.Errorf("scan included excluded file %s", f)
		}
	}
}

// releaseRoots are the packages whose dependencies may reach the binary: the
// binary itself, and what later stories link into it.
var releaseRoots = []string{"./cmd/remotecc", "./internal/core/...", "./internal/app/..."}

// listDeps returns the packages that the roots depend on for a target.
func listDeps(t *testing.T, root, target string, roots ...string) []string {
	t.Helper()
	goos, goarch, _ := strings.Cut(target, "/")
	cmd := exec.Command("go", append([]string{"list", "-deps"}, roots...)...)
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "GOOS="+goos, "GOARCH="+goarch, "CGO_ENABLED=0")
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("%s: go list: %v\n%s", target, err, stderr.String())
	}
	return strings.Fields(string(out))
}

// forbiddenDeps returns the packages in deps that must not reach the binary.
func forbiddenDeps(module string, deps []string) []string {
	var out []string
	for _, d := range deps {
		if under(d, module+"/internal/tools") || under(d, module+"/internal/publicscan") || under(d, module+"/internal/port/fake") || under(d, module+"/test") || isNetstack(d) {
			out = append(out, d)
		}
	}
	return out
}

// TestBinaryDependsOnNoTool proves for every release target that the
// generators, and with them the signing code, the fakes and the user-space
// network stack stay out of the binary.
func TestBinaryDependsOnNoTool(t *testing.T) {
	root := repoRoot(t)
	mod, err := ModulePath(root)
	if err != nil {
		t.Fatal(err)
	}
	for _, target := range releaseTargets {
		deps := listDeps(t, root, target, releaseRoots...)
		for _, own := range []string{
			mod + "/cmd/remotecc", mod + "/internal/app/cli", mod + "/internal/app/daemon",
			mod + "/internal/core/tunnel", "golang.zx2c4.com/wireguard/device",
		} {
			if !slices.Contains(deps, own) {
				t.Errorf("%s: go list does not list %s", target, own)
			}
		}
		for _, d := range forbiddenDeps(mod, deps) {
			t.Errorf("%s: the binary could depend on %s", target, d)
		}
	}
	// The check sees the stack where it is used.
	if got := forbiddenDeps(mod, listDeps(t, root, "linux/amd64", "./test/e2e/fakehub")); !slices.Contains(got, netstackPkg) ||
		!slices.ContainsFunc(got, func(d string) bool { return under(d, gvisorModule) }) {
		t.Errorf("the dependencies of test/e2e/fakehub are not reported: %v", got)
	}
}

func TestForbiddenDeps(t *testing.T) {
	const mod = "example.com/m"
	allowed := []string{
		"os", mod + "/cmd/remotecc", mod + "/internal/port", mod + "/internal/core/tunnel", mod + "/internal/toolset",
		"golang.zx2c4.com/wireguard/tun", "golang.zx2c4.com/wireguard/tun/netstacks", "gvisor.device/x", "example.com/gvisor.dev",
	}
	forbidden := []string{
		mod + "/internal/tools/genvectors", mod + "/internal/publicscan", mod + "/internal/port/fake", mod + "/test/e2e/fakehub",
		"golang.zx2c4.com/wireguard/tun/netstack", "golang.zx2c4.com/wireguard/tun/netstack/sub",
		"gvisor.dev/gvisor/pkg/tcpip", "gvisor.dev/gvisor/pkg/tcpip/stack",
	}
	if got := forbiddenDeps(mod, slices.Concat(allowed, forbidden)); !slices.Equal(got, forbidden) {
		t.Errorf("forbiddenDeps = %v, want %v", got, forbidden)
	}
}

func TestViolationString(t *testing.T) {
	v := Violation{File: "internal/core/a/x.go", Package: "internal/core/a", Import: "os", Name: "o", Reason: "r"}
	got := v.String()
	for _, part := range []string{"internal/core/a/x.go", `o "os"`, "r"} {
		if !strings.Contains(got, part) {
			t.Errorf("String() = %q, missing %q", got, part)
		}
	}
}

func TestModulePath(t *testing.T) {
	root := t.TempDir()
	writeFiles(t, root, map[string]string{"go.mod": "// comment\nmodule \"example.com/q\"\n\ngo 1.27\n"})
	got, err := ModulePath(root)
	if err != nil || got != "example.com/q" {
		t.Fatalf("ModulePath = %q, %v", got, err)
	}
	trailing := t.TempDir()
	writeFiles(t, trailing, map[string]string{"go.mod": "module example.com/r // trailing comment\n\ngo 1.27\n"})
	if got, err := ModulePath(trailing); err != nil || got != "example.com/r" {
		t.Fatalf("ModulePath with trailing comment = %q, %v", got, err)
	}
	empty := t.TempDir()
	writeFiles(t, empty, map[string]string{"go.mod": "go 1.27\n"})
	if _, err := ModulePath(empty); err == nil {
		t.Fatal("ModulePath without module directive: want error")
	}
}
