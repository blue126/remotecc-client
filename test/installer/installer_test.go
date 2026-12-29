//go:build darwin

// Package installer tests install.sh as "make installer" writes it, with
// stand-ins for the commands that download and that change the system.
package installer

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/blue126/remotecc-client/internal/core/paths"
	"github.com/blue126/remotecc-client/internal/core/trust"
	"github.com/blue126/remotecc-client/internal/core/update"
	"github.com/blue126/remotecc-client/test/e2e/fakerelease"
)

// machine is where the script runs: bin comes first in PATH, log has what
// the stand-ins were called with, and root is where sudo puts files instead
// of /. dist has the files of the release.
type machine struct {
	t                            *testing.T
	script, bin, log, root, dist string
}

// The release manifest and its signature, as assets.
const (
	manifestAsset  = "remotecc-release.json"
	signatureAsset = manifestAsset + ".minisig"
)

var signer = fakerelease.NewSigner(1, 1)

// newMachine renders the script for version 1.2.3 and two programs, with a
// signed manifest of the one for arm64.
func newMachine(t *testing.T) *machine {
	t.Helper()
	dir := t.TempDir()
	dist, bin := filepath.Join(dir, "dist"), filepath.Join(dir, "bin")
	for _, d := range []string{dist, bin} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, arch := range []string{"amd64", "arm64"} {
		write(t, filepath.Join(dist, "remotecc_darwin_"+arch), "program "+arch)
	}
	now := time.Now()
	manifest := fakerelease.Release{Version: "1.2.3", Issued: now.Add(-time.Hour), Expires: now.Add(time.Hour),
		OS: "darwin", Arch: "arm64", Program: []byte("program arm64")}.Manifest()
	write(t, filepath.Join(dist, manifestAsset), string(manifest))
	write(t, filepath.Join(dist, signatureAsset), string(signer.Sign(manifest)))
	if out, err := exec.Command("make", "-C", "../..", "installer", "VERSION=1.2.3", "DIST="+dist).CombinedOutput(); err != nil {
		t.Fatalf("make installer: %v\n%s", err, out)
	}
	m := &machine{t: t, script: filepath.Join(dist, "install.sh"), bin: bin, log: filepath.Join(dir, "log"),
		root: filepath.Join(dir, "root"), dist: dist}
	m.stub("uname", `case $1 in -s) echo Darwin ;; -m) echo arm64 ;; esac`)
	m.stub("sysctl", `echo 1`)
	m.stub("id", `echo 501`)
	// The last argument is the URL, the one after -o the file.
	m.stub("curl", `while [ $# -gt 1 ]; do [ "$1" = -o ] && out=$2; shift; done
echo "curl $1" >> "$LOG"; cp "`+dist+`/${1##*/}" "$out"`)
	// It logs an install without the path in the temporary directory; that to
	// $PLACE_FAILS fails.
	m.stub("sudo", `case $1 in install) echo "sudo install $2 $3 ${4##*/} $5" ;; *) echo "sudo $*" ;; esac >> "$LOG"
case $1 in mkdir) mkdir -p "`+m.root+`$3" ;; install) [ "$5" != "${PLACE_FAILS:-}" ] || exit 1; install -m "$3" "$4" "`+m.root+`$5" ;; /usr/local/bin/remotecc) cat; echo '{"code":"INSTALLED"}'; exit "${INSTALL_EXIT:-0}" ;; esac`)
	return m
}

func write(t *testing.T, path, text string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(text), 0o755); err != nil {
		t.Fatal(err)
	}
}

func (m *machine) stub(name, body string) {
	m.t.Helper()
	write(m.t, filepath.Join(m.bin, name), "#!/bin/sh\n"+body+"\n")
}

// run pipes the script to sh, as the command of the README does.
func (m *machine) run(script []byte, env []string, args ...string) (stdout, stderr string, code int) {
	m.t.Helper()
	cmd := exec.Command("/bin/sh", append([]string{"-s", "--"}, args...)...)
	var o, e bytes.Buffer
	cmd.Stdin, cmd.Stdout, cmd.Stderr = bytes.NewReader(script), &o, &e
	cmd.Env = append([]string{"PATH=" + m.bin + ":/usr/bin:/bin", "LOG=" + m.log, "TMPDIR=" + m.t.TempDir()}, env...)
	err := cmd.Run()
	if _, exited := err.(*exec.ExitError); err != nil && !exited {
		m.t.Fatal(err)
	}
	return o.String(), e.String(), cmd.ProcessState.ExitCode()
}

func (m *machine) text() []byte {
	m.t.Helper()
	b, err := os.ReadFile(m.script)
	if err != nil {
		m.t.Fatal(err)
	}
	return b
}

func (m *machine) calls() string {
	b, _ := os.ReadFile(m.log)
	return string(b)
}

func (m *machine) file(path string) []byte {
	m.t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		m.t.Fatal(err)
	}
	return b
}

// What the script has placed is what install looks for and accepts: the
// names, the directory and the content. A program with one byte changed is
// refused.
func TestInstallAcceptsPlacedFiles(t *testing.T) {
	m := newMachine(t)
	if _, stderr, code := m.run(m.text(), nil); code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	key, err := trust.ParsePublicKey(signer.Public())
	if err != nil {
		t.Fatal(err)
	}
	keys, err := trust.NewReleaseKeys(key)
	if err != nil {
		t.Fatal(err)
	}
	program := m.root + "/usr/local/bin/remotecc"
	verify := func() error {
		manifest, signature := paths.ReleaseFiles(program)
		_, err := update.VerifyProgram(keys, m.file(manifest.Path), m.file(signature.Path), "1.2.3", "darwin", "arm64",
			func(int64) ([]byte, error) { return m.file(program), nil })
		return err
	}
	if err := verify(); err != nil {
		t.Errorf("refused: %v", err)
	}
	write(t, program, "Program arm64")
	if err := verify(); err == nil {
		t.Error("a changed program was accepted")
	}
}

// The program for the chip is downloaded from the release of the script,
// placed, and run with the arguments; stdout is that of install alone.
func TestInstall(t *testing.T) {
	for _, tc := range []struct{ name, uname, arm64, arch string }{
		{"Apple silicon", "arm64", "1", "arm64"},
		{"Intel", "x86_64", "", "amd64"},
		{"Rosetta", "x86_64", "1", "arm64"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := newMachine(t)
			m.stub("uname", `case $1 in -s) echo Darwin ;; -m) echo `+tc.uname+` ;; esac`)
			if tc.arm64 == "" {
				m.stub("sysctl", `exit 1`)
			}
			stdout, stderr, code := m.run(m.text(), nil, "--json", "/tmp/a b.zip")
			if code != 0 || stdout != `{"code":"INSTALLED"}`+"\n" {
				t.Errorf("exit %d, stdout %q, stderr %q", code, stdout, stderr)
			}
			const from, to = "https://github.com/blue126/remotecc-client/releases/download/v1.2.3/", "/usr/local/bin/"
			want := strings.Join([]string{
				"curl " + from + "remotecc_darwin_" + tc.arch,
				"curl " + from + manifestAsset,
				"curl " + from + signatureAsset,
				"sudo mkdir -p /usr/local/bin",
				"sudo install -m 0644 " + manifestAsset + " " + to + manifestAsset,
				"sudo install -m 0644 " + signatureAsset + " " + to + signatureAsset,
				"sudo install -m 0755 remotecc " + to + "remotecc",
				"sudo /usr/local/bin/remotecc install --json /tmp/a b.zip",
			}, "\n") + "\n"
			if got := m.calls(); got != want {
				t.Errorf("calls\n%swant\n%s", got, want)
			}
			for placed, asset := range map[string]string{"remotecc": "remotecc_darwin_" + tc.arch, manifestAsset: manifestAsset, signatureAsset: signatureAsset} {
				if got, want := m.file(m.root+to+placed), m.file(filepath.Join(m.dist, asset)); !bytes.Equal(got, want) {
					t.Errorf("%s is %q, want %q", placed, got, want)
				}
			}
		})
	}
}

// Each of the three files is needed before anything is changed.
func TestDownloadIncomplete(t *testing.T) {
	for _, asset := range []string{"remotecc_darwin_arm64", manifestAsset, signatureAsset} {
		m := newMachine(t)
		if err := os.Remove(filepath.Join(m.dist, asset)); err != nil {
			t.Fatal(err)
		}
		stdout, stderr, code := m.run(m.text(), nil)
		if code == 0 || stdout != "" || strings.Contains(m.calls(), "sudo") ||
			!strings.Contains(stderr, "the download of "+asset+" failed; nothing was changed") || !strings.Contains(stderr, "run the command again") {
			t.Errorf("%s: exit %d, stdout %q, stderr %q, calls %q", asset, code, stdout, stderr, m.calls())
		}
	}
}

// The exit code is that of install.
func TestInstallFails(t *testing.T) {
	m := newMachine(t)
	if _, _, code := m.run(m.text(), []string{"INSTALL_EXIT=7"}); code != 7 {
		t.Errorf("exit %d", code)
	}
}

// When one of the three files cannot be placed, install does not run.
func TestPlacingFails(t *testing.T) {
	for _, name := range []string{manifestAsset, signatureAsset, "remotecc"} {
		m := newMachine(t)
		to := "/usr/local/bin/" + name
		stdout, _, code := m.run(m.text(), []string{"PLACE_FAILS=" + to})
		calls := strings.Split(strings.TrimSpace(m.calls()), "\n")
		if last := calls[len(calls)-1]; code == 0 || stdout != "" || !strings.HasPrefix(last, "sudo install ") || !strings.HasSuffix(last, " "+to) {
			t.Errorf("%s: exit %d, stdout %q, calls %q", name, code, stdout, calls)
		}
	}
}

// Nothing is changed with sudo when the program is not the one of the
// release, one of the three files does not arrive, or the script is not for this machine or user,
// or was cut short.
func TestNothingChanged(t *testing.T) {
	for name, tc := range map[string]struct {
		stub, body, want string
		cut              bool
	}{
		"other program": {"curl", `while [ $# -gt 1 ]; do [ "$1" = -o ] && out=$2; shift; done; echo other > "$out"`, "does not match its SHA-256", false},
		"no download":   {"curl", `exit 22`, "the download of remotecc_darwin_arm64 failed", false},
		"root":          {"id", `echo 0`, "without sudo", false},
		"Linux":         {"uname", `echo Linux`, "macOS only", false},
		"cut short":     {"id", `echo 501`, "", true},
	} {
		t.Run(name, func(t *testing.T) {
			m := newMachine(t)
			m.stub(tc.stub, tc.body)
			script := m.text()
			if tc.cut {
				script = script[:bytes.LastIndex(script, []byte("</dev/null"))]
			}
			_, stderr, code := m.run(script, nil)
			if code == 0 || !strings.Contains(stderr, tc.want) || strings.Contains(m.calls(), "sudo") {
				t.Errorf("exit %d, stderr %q, calls %q", code, stderr, m.calls())
			}
		})
	}
}
