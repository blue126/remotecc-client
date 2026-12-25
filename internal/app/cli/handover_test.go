package cli

import (
	"errors"
	"io/fs"
	"path"
	"runtime"
	"slices"
	"testing"

	"github.com/blue126/remotecc-client/internal/buildinfo"
	"github.com/blue126/remotecc-client/internal/core/paths"
	"github.com/blue126/remotecc-client/internal/port/fake"
)

// fxInst is the install directory of the tests of HandOver, and fxOnPath the
// copy on PATH that runs.
const (
	fxInst   = "/Library/Application Support/remotecc"
	fxOnPath = "/usr/local/bin/remotecc"
)

// execCall is one call of Exec.
type execCall struct {
	path      string
	argv, env []string
}

// handoverCase is a copy of the program beside an installation.
type handoverCase struct {
	fs *fake.PrivFS
	// version is the version of the copy, and self its path.
	version, self string
	selfErr       error
	calls         []execCall
}

// newHandoverCase returns a copy of version 1.0.0 beside an installation of
// installed at root.
func newHandoverCase(t *testing.T, root, installed string) *handoverCase {
	t.Helper()
	h := &handoverCase{fs: fake.NewPrivFS(), version: "1.0.0", self: fxOnPath}
	dir := path.Join(root, "versions", installed)
	h.must(t, h.fs.MkdirAll(dir, 0o755))
	h.must(t, h.fs.WriteFileAtomic(path.Join(dir, "remotecc"), []byte("program"), 0o755))
	h.must(t, h.fs.Symlink("versions/"+installed, path.Join(root, "current")))
	return h
}

func (h *handoverCase) must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// deps returns the dependencies of the copy, with an Exec that fails.
func (h *handoverCase) deps() Deps {
	return Deps{
		Version: h.version, PrivFS: h.fs, Roots: paths.Roots{Program: fxInst, Data: fxInst},
		Executable: func() (string, error) { return h.self, h.selfErr },
		Exec: func(path string, argv, env []string) error {
			h.calls = append(h.calls, execCall{path, argv, env})
			return errors.New("exec failed")
		},
	}
}

func needCurrent(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no current link")
	}
}

// R6: an older copy executes the program of current, for any command, with
// its arguments and environment; when that fails, it goes on by itself.
func TestHandOverFromAnOlderCopy(t *testing.T) {
	needCurrent(t)
	t.Setenv("SUDO_UID", "501")
	const program = fxInst + "/versions/1.2.0/remotecc"
	for name, args := range map[string][]string{
		"no arguments": nil,
		"version":      {"version"},
		"install":      {"install", "./device bundle.zip", "--user", "alice", "--json", ""},
		"unknown":      {"nope", "--verbose"},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHandoverCase(t, fxInst, "1.2.0")
			HandOver(args, h.deps())
			if len(h.calls) != 1 {
				t.Fatalf("executed %d programs, want 1", len(h.calls))
			}
			c := h.calls[0]
			if c.path != program || !slices.Equal(c.argv, append([]string{program}, args...)) {
				t.Errorf("executed %q %q", c.path, c.argv)
			}
			if !slices.Contains(c.env, "SUDO_UID=501") {
				t.Errorf("the environment lacks SUDO_UID: %q", c.env)
			}
			// That installed program does not hand over again, not even when
			// it reports an older version than its directory says.
			h.calls, h.self = nil, c.path
			HandOver(args, h.deps())
			if len(h.calls) != 0 {
				t.Errorf("the installed program executed %+v", h.calls)
			}
		})
	}
}

// R6: each of these runs itself, and nothing in the install directory
// changes.
func TestHandOverNot(t *testing.T) {
	needCurrent(t)
	const (
		current = fxInst + "/current"
		dir     = fxInst + "/versions/1.2.0"
	)
	relink := func(target string) func(*testing.T, *handoverCase) {
		return func(t *testing.T, h *handoverCase) {
			h.must(t, h.fs.Remove(current))
			h.must(t, h.fs.Symlink(target, current))
		}
	}
	for name, change := range map[string]func(*testing.T, *handoverCase){
		"same version":          func(_ *testing.T, h *handoverCase) { h.version = "1.2.0" },
		"same but for build":    func(_ *testing.T, h *handoverCase) { h.version = "1.2.0+b1" },
		"newer":                 func(_ *testing.T, h *handoverCase) { h.version = "1.10.0" },
		"no semantic version":   func(_ *testing.T, h *handoverCase) { h.version = "v1" },
		"development build":     func(_ *testing.T, h *handoverCase) { h.version = buildinfo.DevVersion },
		"older installed one":   func(_ *testing.T, h *handoverCase) { h.self = fxInst + "/versions/1.0.0/remotecc" },
		"own path is not known": func(_ *testing.T, h *handoverCase) { h.selfErr = errors.New("no path") },
		"not installed":         func(_ *testing.T, h *handoverCase) { h.fs = fake.NewPrivFS() },
		"no current":            func(t *testing.T, h *handoverCase) { h.must(t, h.fs.Remove(current)) },
		"current is a file": func(t *testing.T, h *handoverCase) {
			h.must(t, h.fs.Remove(current))
			h.must(t, h.fs.WriteFileAtomic(current, nil, 0o755))
		},
		"current points nowhere": relink("versions/1.3.0"),
		"current points outside": func(t *testing.T, h *handoverCase) {
			h.must(t, h.fs.MkdirAll("/opt/9.0.0", 0o755))
			h.must(t, h.fs.WriteFileAtomic("/opt/9.0.0/remotecc", nil, 0o755))
			relink("/opt/9.0.0")(t, h)
		},
		"current names no version": func(t *testing.T, h *handoverCase) {
			h.must(t, h.fs.MkdirAll(fxInst+"/versions/latest", 0o755))
			h.must(t, h.fs.WriteFileAtomic(fxInst+"/versions/latest/remotecc", nil, 0o755))
			relink("versions/latest")(t, h)
		},
		"install directory of the employee": func(t *testing.T, h *handoverCase) { h.must(t, h.fs.Chown(fxInst, 501, 20)) },
		"version directory anyone may write": func(t *testing.T, h *handoverCase) {
			h.must(t, h.fs.Chmod(dir, fs.ModeDir|0o777))
		},
		"program of the employee": func(t *testing.T, h *handoverCase) { h.must(t, h.fs.Chown(dir+"/remotecc", 501, 20)) },
		"no program":              func(t *testing.T, h *handoverCase) { h.must(t, h.fs.Remove(dir+"/remotecc")) },
	} {
		t.Run(name, func(t *testing.T) {
			h := newHandoverCase(t, fxInst, "1.2.0")
			change(t, h)
			before := len(h.fs.Writes())
			HandOver([]string{"version"}, h.deps())
			if len(h.calls) != 0 {
				t.Errorf("executed %+v", h.calls)
			}
			if len(h.fs.Writes()) != before {
				t.Error("something was written")
			}
		})
	}
}

// Systems without adapters, such as Linux and Windows today, never hand over.
func TestHandOverWithoutAdapters(t *testing.T) {
	HandOver([]string{"version"}, Deps{Version: "1.0.0"})
}
