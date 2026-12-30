//go:build !windows

// Package releasekey tests scripts/check-release-key in throwaway git
// repositories.
package releasekey

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

const (
	script  = "scripts/check-release-key"
	keyFile = "internal/core/trust/releasekey.go"
	changes = "scripts/release-key-changes"
)

// Two keys in the form of the second line of a minisign public key file.
var (
	keyA = "RWS" + strings.Repeat("A", 53)
	keyB = "RWS" + strings.Repeat("B", 53)
)

func source(key string) string {
	return "package trust\n\n// embeddedReleaseKey is the key.\nconst embeddedReleaseKey = \"" + key + "\"\n\nvar set = parse(embeddedReleaseKey)\n"
}

// repo is a repository with the client in the subdirectory client, as in the
// monorepo, or at its root, as in the mirror.
type repo struct {
	t      *testing.T
	root   string
	client string // directory of the client
	prefix string // of the tags: "client/v" or "v"
}

func newRepo(t *testing.T, sub string) *repo {
	t.Helper()
	r := &repo{t: t, root: t.TempDir(), prefix: "v"}
	r.client = filepath.Join(r.root, sub)
	if sub != "" {
		r.prefix = sub + "/v"
	}
	r.git("init", "-q", "-b", "main")
	text, err := os.ReadFile(filepath.Join("../..", script))
	if err != nil {
		t.Fatal(err)
	}
	r.write(script, string(text))
	r.write("go.mod", "module example.com/m\n")
	return r
}

// env keeps the user's git configuration out.
func (r *repo) env() []string {
	return append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1",
		"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com")
}

func (r *repo) git(args ...string) string {
	r.t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir, cmd.Env = r.root, r.env()
	out, err := cmd.CombinedOutput()
	if err != nil {
		r.t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

// write writes a file of the client; an empty text removes it.
func (r *repo) write(name, text string) {
	r.t.Helper()
	p := filepath.Join(r.client, name)
	if text == "" {
		if err := os.RemoveAll(p); err != nil {
			r.t.Fatal(err)
		}
		return
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		r.t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(text), 0o755); err != nil {
		r.t.Fatal(err)
	}
}

// commit commits everything, tags it with the given versions and returns it.
func (r *repo) commit(versions ...string) string {
	r.t.Helper()
	r.git("add", "-A")
	r.git("commit", "-q", "--allow-empty", "-m", "x")
	for _, v := range versions {
		r.git("tag", r.prefix+v)
	}
	return r.git("rev-parse", "HEAD")
}

// check runs the script from dir and returns its output and result code, ""
// when it passes.
func (r *repo) check(dir string, env []string, args ...string) (out, code string) {
	r.t.Helper()
	cmd := exec.Command(filepath.Join(r.client, script), args...)
	var stdout, stderr bytes.Buffer
	cmd.Dir, cmd.Env, cmd.Stdout, cmd.Stderr = dir, append(r.env(), env...), &stdout, &stderr
	err := cmd.Run()
	if err == nil {
		return stdout.String(), ""
	}
	if cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != 1 {
		r.t.Fatalf("check-release-key %v: %v\n%s", args, err, stderr.String())
	}
	m := regexp.MustCompile(`(?m)^(RELEASE_KEY_[A-Z_]+): `).FindStringSubmatch(stderr.String())
	if m == nil {
		r.t.Fatalf("check-release-key %v: no result code:\n%s", args, stderr.String())
	}
	return stderr.String(), m[1]
}

func (r *repo) expect(code, text string, args ...string) {
	r.t.Helper()
	if out, got := r.check(r.client, nil, args...); got != code || !strings.Contains(out, text) {
		r.t.Errorf("check-release-key %v: %q, want %q with %q\n%s", args, got, code, text, out)
	}
}

func TestKeyComparison(t *testing.T) {
	const moved = "internal/other/key.go"
	for name, tc := range map[string]struct {
		old, new map[string]string // on top of each other
		code     string
		text     string
	}{
		"same key":  {map[string]string{keyFile: source(keyA)}, nil, "", "the same as in"},
		"other key": {map[string]string{keyFile: source(keyA)}, map[string]string{keyFile: source(keyB)}, "RELEASE_KEY_CHANGED", ""},
		"removed":   {map[string]string{keyFile: source(keyA)}, map[string]string{keyFile: ""}, "RELEASE_KEY_MISSING", ""},
		"emptied":   {map[string]string{keyFile: source(keyA)}, map[string]string{keyFile: source("")}, "RELEASE_KEY_MISSING", ""},
		"removed, still named": {map[string]string{keyFile: source(keyA)},
			map[string]string{keyFile: "package trust\n\n// embeddedReleaseKey was here.\n"}, "RELEASE_KEY_MISSING", ""},
		"moved and changed": {map[string]string{keyFile: source(keyA)},
			map[string]string{keyFile: "", moved: source(keyB)}, "RELEASE_KEY_CHANGED", ""},
		"moved": {map[string]string{keyFile: source(keyA)}, map[string]string{keyFile: "", moved: source(keyA)}, "", "the same as in"},
		// Only the value counts.
		"other comment": {map[string]string{keyFile: source(keyA)}, map[string]string{keyFile: source(keyA) + "// More.\n"}, "", "the same as in"},
		"first key":     {nil, map[string]string{keyFile: source(keyA)}, "", "the first one"},
		"never a key":   {nil, nil, "RELEASE_KEY_MISSING", ""},
		"named in a test only": {map[string]string{"a_test.go": source(keyB)},
			map[string]string{keyFile: source(keyA)}, "", "the first one"},
		"key in a test only": {map[string]string{keyFile: source(keyA)},
			map[string]string{keyFile: "", "a_test.go": source(keyA)}, "RELEASE_KEY_MISSING", ""},

		// The previous key cannot be told: not the same as none.
		"old one empty":         {map[string]string{keyFile: source("")}, map[string]string{keyFile: source(keyA)}, "RELEASE_KEY_UNREADABLE", ""},
		"old one a variable":    {map[string]string{keyFile: "package trust\n\nvar embeddedReleaseKey = \"" + keyA + "\"\n"}, map[string]string{keyFile: source(keyA)}, "RELEASE_KEY_UNREADABLE", ""},
		"old one in a group":    {map[string]string{keyFile: "package trust\n\nconst (\n\tembeddedReleaseKey = \"" + keyA + "\"\n)\n"}, map[string]string{keyFile: source(keyA)}, "RELEASE_KEY_UNREADABLE", ""},
		"old one over lines":    {map[string]string{keyFile: "package trust\n\nconst embeddedReleaseKey =\n\t\"" + keyA + "\"\n"}, map[string]string{keyFile: source(keyA)}, "RELEASE_KEY_UNREADABLE", ""},
		"old one only a use":    {map[string]string{keyFile: "package trust\n\nvar s = parse(embeddedReleaseKey)\n"}, map[string]string{keyFile: source(keyA)}, "RELEASE_KEY_UNREADABLE", ""},
		"old one malformed":     {map[string]string{keyFile: source(keyA[1:])}, map[string]string{keyFile: source(keyA)}, "RELEASE_KEY_UNREADABLE", ""},
		"old one in binary":     {map[string]string{keyFile: source(keyA) + "// \x00\n"}, map[string]string{keyFile: source(keyB)}, "RELEASE_KEY_CHANGED", ""},
		"two old ones":          {map[string]string{keyFile: source(keyA), moved: source(keyA)}, map[string]string{moved: ""}, "RELEASE_KEY_UNREADABLE", ""},
		"two new ones":          {map[string]string{keyFile: source(keyA)}, map[string]string{moved: source(keyA)}, "RELEASE_KEY_UNREADABLE", ""},
		"two new ones, a group": {map[string]string{keyFile: source(keyA)}, map[string]string{moved: "package other\n\nconst (\n\tembeddedReleaseKey = \"" + keyB + "\"\n)\n"}, "RELEASE_KEY_UNREADABLE", ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for _, sub := range []string{"client", ""} {
				r := newRepo(t, sub)
				for f, text := range tc.old {
					r.write(f, text)
				}
				r.commit("1.0.0")
				for f, text := range tc.new {
					r.write(f, text)
				}
				r.commit()
				r.expect(tc.code, tc.text, "1.1.0")
			}
		})
	}
}

// The commit given is checked, not HEAD, and from any directory.
func TestRevisionAndDirectory(t *testing.T) {
	r := newRepo(t, "client")
	r.write(keyFile, source(keyA))
	r.commit("1.0.0")
	same := r.commit()
	r.write(keyFile, source(keyB))
	changed := r.commit()
	r.write(keyFile, "")
	r.commit()
	for _, dir := range []string{r.root, r.client, t.TempDir()} {
		for rev, want := range map[string]string{same: "", changed: "RELEASE_KEY_CHANGED", "HEAD": "RELEASE_KEY_MISSING", "": "RELEASE_KEY_MISSING"} {
			args := []string{"1.1.0"}
			if rev != "" {
				args = append(args, rev)
			}
			if out, got := r.check(dir, nil, args...); got != want {
				t.Errorf("%v in %s: %q, want %q\n%s", args, dir, got, want, out)
			}
		}
	}
	// Files that are not committed do not count.
	r.write(keyFile, source(keyA))
	r.expect("RELEASE_KEY_MISSING", "", "1.1.0")
}

func TestPreviousRelease(t *testing.T) {
	for _, sub := range []string{"client", ""} {
		r := newRepo(t, sub)
		r.write(keyFile, source(keyB))
		r.commit("1.8.0", "1.11.0-rc.1", "1.10.1-rc.1", "1.10", "01.10.5")
		r.git("tag", "other/v1.10.7")
		r.git("tag", "x"+r.prefix+"1.10.8")
		if sub == "" {
			r.git("tag", "client/v1.10.9")
		} else {
			r.git("tag", "v1.10.9")
		}
		r.write(keyFile, source(keyA))
		r.commit("1.9.0")
		r.commit("1.10.0")
		r.commit("2.0.0")
		r.expect("", "the same as in "+r.prefix+"1.10.0\n", "1.11.0")
		r.expect("", "the same as in "+r.prefix+"1.9.0\n", "1.10.0", r.prefix+"1.10.0")
		r.expect("RELEASE_KEY_CHANGED", r.prefix+"1.8.0\n", "1.9.0")
	}
}

// A changed key passes only when the commit to be released has the line of
// exactly this version, the old key and the new one (R9.15, R9.16).
func TestRegisteredChange(t *testing.T) {
	keyC := "RWS" + strings.Repeat("C", 53)
	const refused = "RELEASE_KEY_CHANGED"
	good := "1.1.0 " + keyA + " " + keyB
	real, err := os.ReadFile(filepath.Join("../..", changes))
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct{ text, code string }{
		"registered":             {good + "\n", ""},
		"in the real file":       {string(real) + good + "\n", ""},
		"among others":           {"# x\n\n1.0.0 " + keyC + " " + keyA + "\n" + good + "\n1.2.0 " + keyB + " " + keyC + "\n", ""},
		"no line feed":           {good, ""},
		"no file":                {"", refused},
		"the real file":          {string(real), refused},
		"other version":          {"1.2.0 " + keyA + " " + keyB + "\n", refused},
		"longer version":         {"11.1.0 " + keyA + " " + keyB + "\n", refused},
		"version as a pattern":   {"1x1.0 " + keyA + " " + keyB + "\n", refused},
		"other old key":          {"1.1.0 " + keyC + " " + keyB + "\n", refused},
		"other new key":          {"1.1.0 " + keyA + " " + keyC + "\n", refused},
		"the wrong way round":    {"1.1.0 " + keyB + " " + keyA + "\n", refused},
		"a comment":              {"# " + good + "\n", refused},
		"more on the line":       {good + " # the owner agreed\n", refused},
		"space before":           {" " + good + "\n", refused},
		"two spaces":             {"1.1.0  " + keyA + " " + keyB + "\n", refused},
		"CRLF":                   {good + "\r\n", refused},
		"the three on two lines": {"1.1.0 " + keyA + "\n" + keyB + "\n", refused},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for _, sub := range []string{"client", ""} {
				r := newRepo(t, sub)
				r.write(keyFile, source(keyA))
				r.commit("1.0.0")
				r.write(keyFile, source(keyB))
				r.write(changes, tc.text)
				r.commit()
				want := "CHANGED since " + r.prefix + "1.0.0, as registered for 1.1.0: " + keyA + " -> " + keyB
				if tc.code != "" {
					want = "has no line '" + good + "'"
				}
				r.expect(tc.code, want, "1.1.0")
			}
		})
	}
}

// The line counts in the commit that is checked, not in the files or in another
// commit, and only for the change itself: the next version has the same key as
// the one before it.
func TestRegisteredChangeOfTheCommit(t *testing.T) {
	r := newRepo(t, "client")
	r.write(keyFile, source(keyA))
	r.commit("1.0.0")
	r.write(keyFile, source(keyB))
	without := r.commit()
	r.write(changes, "1.1.0 "+keyA+" "+keyB+"\n")
	r.expect("RELEASE_KEY_CHANGED", "", "1.1.0") // not committed
	r.git("add", "-A")
	r.expect("RELEASE_KEY_CHANGED", "", "1.1.0")
	with := r.commit()
	r.expect("", "as registered", "1.1.0", with)
	r.expect("RELEASE_KEY_CHANGED", "", "1.1.0", without)

	r.git("tag", r.prefix+"1.1.0", with)
	r.write(changes, "")
	r.commit()
	r.expect("", "the same as in client/v1.1.0", "1.2.0")
	// Continued after its tag was made.
	r.expect("", "as registered", "1.1.0", with)
	// The way back is another change.
	r.write(keyFile, source(keyA))
	r.write(changes, "1.1.0 "+keyA+" "+keyB+"\n")
	r.commit()
	r.expect("RELEASE_KEY_CHANGED", "", "1.2.0")
}

// A release that is continued after its tag was made is not compared with
// itself.
func TestContinuedRelease(t *testing.T) {
	r := newRepo(t, "client")
	r.write(keyFile, source(keyA))
	r.commit("1.0.0")
	r.write(keyFile, source(keyB))
	tagged := r.commit("1.1.0")
	r.expect("RELEASE_KEY_CHANGED", "client/v1.0.0", "1.1.0", tagged)
}

func TestNoPreviousRelease(t *testing.T) {
	r := newRepo(t, "client")
	r.write(keyFile, source(keyA))
	r.commit()
	r.expect("RELEASE_KEY_NO_PREVIOUS", "", "1.1.0")
	r.commit("1.1.0", "1.2.0", "1.0.0-rc.1")
	r.expect("RELEASE_KEY_NO_PREVIOUS", "", "1.1.0")

	// The highest lower tag is no commit; the next one is not taken instead.
	r.commit("0.9.0")
	r.git("tag", "client/v1.0.0", "HEAD^{tree}")
	r.expect("RELEASE_KEY_NO_PREVIOUS", "client/v1.0.0", "1.1.0")
	// Without a key in the new version that is what counts.
	r.write(keyFile, "")
	r.commit()
	r.expect("RELEASE_KEY_MISSING", "", "1.1.0")
}

func TestGitGrepFails(t *testing.T) {
	setup := func() *repo {
		r := newRepo(t, "client")
		r.write(keyFile, source(keyA))
		r.commit("1.0.0")
		r.write(keyFile, source(keyB))
		r.commit()
		return r
	}

	// The old file cannot be read: git grep says so on stderr only.
	r := setup()
	blob := r.git("rev-parse", "client/v1.0.0:client/"+keyFile)
	if err := os.Remove(filepath.Join(r.root, ".git/objects", blob[:2], blob[2:])); err != nil {
		t.Fatal(err)
	}
	r.expect("RELEASE_KEY_UNREADABLE", "client/v1.0.0", "1.1.0")

	// git grep fails outright, for the old version only.
	r = setup()
	git, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	bin := t.TempDir()
	old := r.git("rev-parse", "client/v1.0.0")
	stub := "#!/bin/sh\ncase \"$*\" in *\" grep \"*" + old + "*) exit 128 ;; esac\nexec '" + git + "' \"$@\"\n"
	if err := os.WriteFile(filepath.Join(bin, "git"), []byte(stub), 0o755); err != nil {
		t.Fatal(err)
	}
	if out, code := r.check(r.client, []string{"PATH=" + bin + ":" + os.Getenv("PATH")}, "1.1.0"); code != "RELEASE_KEY_UNREADABLE" {
		t.Errorf("git grep exits 128: %q\n%s", code, out)
	}
}

func TestArguments(t *testing.T) {
	r := newRepo(t, "client")
	r.write(keyFile, source(keyA))
	r.commit("1.0.0")
	for _, args := range [][]string{{}, {"v1.1.0"}, {"1.1"}, {"1.1.0-rc.1"}, {"01.1.0"}, {"1.1.0", "nope"}, {"1.1.0", "--all"}, {"1.1.0", "HEAD", "x"}} {
		r.expect("RELEASE_KEY_BAD_ARGUMENT", "", args...)
	}
}

// TestRealSource: the script reads the declaration as it is written in this
// repository, with a test key in the place of the value.
func TestRealSource(t *testing.T) {
	src, err := os.ReadFile(filepath.Join("../..", keyFile))
	if err != nil {
		t.Fatal(err)
	}
	line := regexp.MustCompile(`(?m)^const embeddedReleaseKey = ".*"$`)
	if n := len(line.FindAll(src, -1)); n != 1 {
		t.Fatalf("%s has %d declarations", keyFile, n)
	}
	with := func(key string) string {
		return line.ReplaceAllString(string(src), `const embeddedReleaseKey = "`+key+`"`)
	}
	r := newRepo(t, "client")
	r.commit("1.0.0")
	r.write(keyFile, with(keyA))
	r.commit("1.1.0")
	r.expect("", "the first one", "1.1.0")
	r.expect("", "the same as in client/v1.1.0", "1.2.0")
	r.write(keyFile, with(keyB))
	r.commit()
	r.expect("RELEASE_KEY_CHANGED", "", "1.2.0")
}
