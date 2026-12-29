package main

import (
	"archive/zip"
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// bad is an address that is not reserved for documentation, put together so
// that this file does not hold one.
var bad = strings.Join([]string{"10", "20", "30", "41"}, ".")

type repository struct {
	t   *testing.T
	dir string
}

func newRepository(t *testing.T) repository {
	t.Helper()
	r := repository{t, t.TempDir()}
	// No setting of the person who runs the test counts.
	for k, v := range map[string]string{
		"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.DevNull,
		"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.com", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.com",
	} {
		t.Setenv(k, v)
	}
	r.git("init", "-q", "-b", "main")
	return r
}

func (r repository) git(args ...string) string {
	r.t.Helper()
	cmd := exec.Command("git", append([]string{"-C", r.dir, "-c", "core.autocrlf=false"}, args...)...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		r.t.Fatalf("git %q: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

// commit writes files, "" removing one, and returns the new commit.
func (r repository) commit(message string, files map[string]string) string {
	r.t.Helper()
	for name, content := range files {
		p := filepath.Join(r.dir, filepath.FromSlash(name))
		if content == "" {
			if err := os.Remove(p); err != nil {
				r.t.Fatal(err)
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			r.t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			r.t.Fatal(err)
		}
	}
	r.git("add", "-A")
	r.git("commit", "-q", "--allow-empty", "-m", message)
	return r.git("rev-parse", "HEAD")
}

// scan runs the command and returns the exit code and both outputs.
func (r repository) scan(args ...string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	code := run(append([]string{"-C", r.dir}, args...), &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func (r repository) want(code int, found string, args ...string) {
	r.t.Helper()
	got, stdout, stderr := r.scan(args...)
	if got != code || found == "" && stdout != "" || !strings.Contains(stdout, found) {
		r.t.Errorf("%q: exit %d, want %d with %q\n%s%s", args, got, code, found, stdout, stderr)
	}
}

func (r repository) allowFile(content string) string {
	r.t.Helper()
	p := filepath.Join(r.t.TempDir(), "allow")
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		r.t.Fatal(err)
	}
	return p
}

func TestScan(t *testing.T) {
	r := newRepository(t)
	base := r.commit("one", map[string]string{"a.md": "hello", "sub/old.md": "address " + bad})
	r.want(exitFound, base[:12]+" sub/old.md:1: address "+bad, "main")
	r.want(exitClean, "", "main", "^main")
	r.commit("two", map[string]string{"a.md": "hello again"})
	r.want(exitClean, "", "main", "^"+base) // what is public already does not count

	// In between only, and at the second line.
	middle := r.commit("three", map[string]string{"sub/b.md": "x\nssh " + bad})
	r.commit("four", map[string]string{"sub/b.md": ""})
	r.want(exitFound, middle[:12]+" sub/b.md:2: address "+bad, "main", "^"+base)
	_, stdout, _ := r.scan("main", "^"+base)
	if n := strings.Count(stdout, "\n"); n != 1 {
		t.Errorf("%d problems, want 1:\n%s", n, stdout)
	}

	// The exact version passes, one with another byte does not.
	id := r.git("rev-parse", middle+":sub/b.md")
	allow := r.allowFile("# a comment\n\n" + id + " the reason\n")
	r.want(exitClean, "", "-allow", allow, "main", "^"+base)
	changed := r.commit("five", map[string]string{"sub/b.md": "y\nssh " + bad})
	r.want(exitFound, changed[:12]+" sub/b.md:2: address "+bad, "-allow", allow, "main", "^"+base)
}

// A merge can hold what none of its parents does.
func TestScanMerge(t *testing.T) {
	r := newRepository(t)
	base := r.commit("one", map[string]string{"a.md": "hello"})
	r.git("checkout", "-q", "-b", "side")
	r.commit("side", map[string]string{"b.md": "b"})
	r.git("checkout", "-q", "main")
	r.commit("main", map[string]string{"c.md": "c"})
	r.git("merge", "-q", "--no-commit", "side")
	merge := r.commit("merge", map[string]string{"d.md": bad})
	r.want(exitFound, merge[:12]+" d.md:1: address "+bad, "main", "^"+base)
}

func TestScanOther(t *testing.T) {
	var zipped bytes.Buffer
	w := zip.NewWriter(&zipped)
	f, err := w.Create("m.txt")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write([]byte(strings.Repeat("x", 100) + "\n" + bad)); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		message string
		files   map[string]string
		want    string
	}{
		"zip":                        {"m", map[string]string{"x.zip": zipped.String()}, "x.zip(m.txt):2: address " + bad},
		"binary":                     {"m", map[string]string{"x.bin": "\x00\x01"}, "x.bin:1: binary content cannot be scanned"},
		"message":                    {"m\n\nsee " + bad, nil, "the commit message:3: address " + bad},
		"path":                       {"m", map[string]string{"sub/oci-hub" + "-zhangsan": "x"}, "sub/oci-hub" + "-zhangsan(its path)"},
		"name with a space and more": {"m", map[string]string{"sub/ä b.md": bad}, "sub/ä b.md:1: address " + bad},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRepository(t)
			base := r.commit("one", map[string]string{"a.md": "hello"})
			r.commit(tc.message, tc.files)
			r.want(exitFound, tc.want, "main", "^"+base)
		})
	}

	// The same content at another path, where an exception does not hold.
	r := newRepository(t)
	website := "https:" + "//remotecc" + ".net/"
	base := r.commit("one", map[string]string{"README.md": website})
	r.want(exitClean, "", "main")
	r.commit("two", map[string]string{"README.md": website + "\n", "docs/a.md": website + "\n"})
	r.want(exitFound, "docs/a.md:1: host name", "main", "^"+base)
}

// TestScanFails has the check itself go wrong, which must not look like a
// clean result.
func TestScanFails(t *testing.T) {
	r := newRepository(t)
	r.commit("one", map[string]string{"a.md": "hello"})
	id := r.git("rev-parse", "HEAD:a.md")
	for name, args := range map[string][]string{
		"no revision":      {},
		"empty revision":   {"main", ""},
		"unknown revision": {"nothing"},
		"unknown base":     {"main", "^" + strings.Repeat("a", 40)},
		"an option":        {"main", "--max-count=0"},
		"unknown flag":     {"-force", "main"},
		"no allow file":    {"-allow", filepath.Join(r.dir, "none"), "main"},
		"short ID":         {"-allow", r.allowFile(id[:12] + " reason\n"), "main"},
		"no reason":        {"-allow", r.allowFile(id + "\n"), "main"},
	} {
		if code, stdout, stderr := r.scan(args...); code != exitFailed || stdout != "" || stderr == "" {
			t.Errorf("%s: exit %d, %q, %q", name, code, stdout, stderr)
		}
	}
	// An object is missing.
	r.want(exitClean, "", "main")
	if err := os.Chmod(filepath.Join(r.dir, ".git", "objects", id[:2], id[2:]), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(r.dir, ".git", "objects", id[:2], id[2:])); err != nil {
		t.Fatal(err)
	}
	r.want(exitFailed, "", "main")
	t.Setenv("PATH", "")
	r.want(exitFailed, "", "main")
}
