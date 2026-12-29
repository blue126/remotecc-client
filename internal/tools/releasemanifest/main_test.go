package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/blue126/remotecc-client/internal/core/trust"
	"github.com/blue126/remotecc-client/internal/core/update"
	"github.com/blue126/remotecc-client/test/e2e/fakerelease"
)

var (
	issued   = time.Date(2026, 12, 29, 10, 0, 0, 999, time.FixedZone("AEDT", 11*3600))
	names    = []string{"remotecc_darwin_amd64", "remotecc_darwin_arm64", "remotecc_linux_amd64", "remotecc_linux_arm64", "remotecc_windows_amd64.exe", "remotecc_windows_arm64.exe"}
	signer   = fakerelease.NewSigner(1, 1)
	stranger = fakerelease.NewSigner(1, 2)
)

func keysOf(t *testing.T, s fakerelease.Signer) trust.ReleaseKeys {
	t.Helper()
	k, err := trust.ParsePublicKey(s.Public())
	if err != nil {
		t.Fatal(err)
	}
	set, err := trust.NewReleaseKeys(k)
	if err != nil {
		t.Fatal(err)
	}
	return set
}

func write(t *testing.T, dir, name string, data []byte) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// programs writes one program per name; each holds its own name.
func programs(t *testing.T, dir string, names ...string) []string {
	t.Helper()
	var paths []string
	for _, n := range names {
		paths = append(paths, write(t, dir, n, []byte(n)))
	}
	return paths
}

// tool runs the command as main does and returns the exit code and output.
func tool(t *testing.T, now time.Time, args ...string) (int, []byte, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := run(args, keysOf(t, signer), now, &stdout, &stderr)
	return code, stdout.Bytes(), stderr.String()
}

// signed makes the manifest of paths and its signature, and returns their files.
func signed(t *testing.T, dir string, s fakerelease.Signer, paths []string) (manifest, signature string, data []byte) {
	t.Helper()
	code, data, msg := tool(t, issued, append([]string{"make", "1.2.3"}, paths...)...)
	if code != exitOK {
		t.Fatalf("make: %d %s", code, msg)
	}
	return write(t, dir, "m", data), write(t, dir, "s", s.Sign(data)), data
}

func TestMake(t *testing.T) {
	dir := t.TempDir()
	_, _, data := signed(t, dir, signer, programs(t, dir, names...))
	r, err := update.OpenRelease(keysOf(t, signer), data, signer.Sign(data))
	if err != nil {
		t.Fatal(err)
	}
	if r.Version != "1.2.3" || !r.IssuedAt.Equal(issued.Truncate(time.Second)) || r.ExpiresAt.Sub(r.IssuedAt) != 180*24*time.Hour {
		t.Errorf("release = %+v", r)
	}
	if len(r.Artifacts) != len(names) {
		t.Fatalf("%d artifacts", len(r.Artifacts))
	}
	for i, a := range r.Artifacts {
		name := "remotecc_" + a.OS + "_" + a.Arch
		if a.OS == "windows" {
			name += ".exe"
		}
		sum := sha256.Sum256([]byte(name))
		if name != names[i] || a.SHA256 != hex.EncodeToString(sum[:]) || a.Size != len(name) {
			t.Errorf("artifact %d = %+v", i, a)
		}
	}
	// The form of the sample in releases.md.
	const head = "{\n  \"schema_version\": 1,\n  \"version\": \"1.2.3\",\n  \"issued_at\": \"2026-12-28T23:00:00Z\",\n  \"expires_at\": \"2027-06-26T23:00:00Z\",\n  \"artifacts\": [\n    {\n      \"os\": \"darwin\",\n"
	if !strings.HasPrefix(string(data), head) || !strings.HasSuffix(string(data), "    }\n  ]\n}\n") {
		t.Errorf("manifest = %s", data)
	}
}

func TestMakeRefuses(t *testing.T) {
	dir, other := t.TempDir(), t.TempDir()
	good := programs(t, dir, names[0])[0]
	for name, args := range map[string][]string{
		"version":           {"1.2", good},
		"v prefix":          {"v1.2.3", good},
		"pre-release":       {"1.2.3-rc.1", good},
		"build metadata":    {"1.2.3+1", good},
		"other file":        {"1.2.3", good, write(t, dir, "install.sh", []byte("x"))},
		"windows, no .exe":  {"1.2.3", write(t, dir, "remotecc_windows_amd64", []byte("x"))},
		"linux with .exe":   {"1.2.3", write(t, dir, "remotecc_linux_amd64.exe", []byte("x"))},
		"empty":             {"1.2.3", write(t, dir, "remotecc_linux_arm64", nil)},
		"missing":           {"1.2.3", filepath.Join(dir, "remotecc_linux_amd64")},
		"the same platform": {"1.2.3", good, programs(t, other, names[0])[0]},
	} {
		if code, out, msg := tool(t, issued, append([]string{"make"}, args...)...); code != exitRefused || len(out) != 0 || msg == "" {
			t.Errorf("%s: %d %q %q", name, code, out, msg)
		}
	}
}

func TestVerify(t *testing.T) {
	dir := t.TempDir()
	paths := programs(t, dir, names...)
	m, s, data := signed(t, dir, signer, paths)
	otherSignature := write(t, dir, "other", stranger.Sign(data))
	garbage := []byte("{}")
	badContent, badContentSignature := write(t, dir, "bad", garbage), write(t, dir, "bad.sig", signer.Sign(garbage))
	changed := programs(t, t.TempDir(), names[0])[0]
	if err := os.WriteFile(changed, []byte("remotecc_darwin_amd6X"), 0o600); err != nil {
		t.Fatal(err)
	}
	last := issued.Truncate(time.Second).Add(validity)

	for name, tc := range map[string]struct {
		now  time.Time
		args []string
		want int
	}{
		"without programs":      {issued, []string{"1.2.3", m, s}, exitOK},
		"with programs":         {issued, append([]string{"1.2.3", m, s}, paths...), exitOK},
		"last moment":           {last, []string{"1.2.3", m, s}, exitOK},
		"expired":               {last.Add(time.Second), []string{"1.2.3", m, s}, exitExpired},
		"expired and different": {last.Add(time.Second), []string{"1.2.3", m, s, changed}, exitRefused},
		"another version":       {issued, []string{"1.2.4", m, s}, exitRefused},
		"another key":           {issued, []string{"1.2.3", m, otherSignature}, exitRefused},
		"no signature":          {issued, []string{"1.2.3", m, filepath.Join(dir, "none")}, exitRefused},
		"no manifest":           {issued, []string{"1.2.3", filepath.Join(dir, "none"), s}, exitRefused},
		"bad content":           {issued, []string{"1.2.3", badContent, badContentSignature}, exitRefused},
		"a program is missing":  {issued, append([]string{"1.2.3", m, s}, paths[1:]...), exitRefused},
		"a program changed":     {issued, append([]string{"1.2.3", m, s, changed}, paths[1:]...), exitRefused},
	} {
		code, out, msg := tool(t, tc.now, append([]string{"verify"}, tc.args...)...)
		if code != tc.want || len(out) != 0 || (msg == "") != (tc.want == exitOK) {
			t.Errorf("%s: %d %q %q, want %d", name, code, out, msg, tc.want)
		}
	}
}

func TestRenew(t *testing.T) {
	dir := t.TempDir()
	m, s, old := signed(t, dir, signer, programs(t, dir, names...))
	now := issued.Add(validity + 24*time.Hour) // long expired
	code, renewed, msg := tool(t, now, "renew", "1.2.3", m, s)
	if code != exitOK {
		t.Fatalf("%d %s", code, msg)
	}
	want := strings.NewReplacer("2026-12-28T23:00:00Z", "2027-06-27T23:00:00Z", "2027-06-26T23:00:00Z", "2027-12-24T23:00:00Z").Replace(string(old))
	if string(renewed) != want {
		t.Errorf("renewed = %s", renewed)
	}
	for name, args := range map[string][]string{
		"another version": {"1.2.4", m, s},
		"another key":     {"1.2.3", m, write(t, dir, "other", stranger.Sign(old))},
	} {
		if code, out, msg := tool(t, now, append([]string{"renew"}, args...)...); code != exitRefused || len(out) != 0 || msg == "" {
			t.Errorf("%s: %d %q %q", name, code, out, msg)
		}
	}
}

func TestUsage(t *testing.T) {
	for _, args := range [][]string{nil, {"sign"}, {"make", "1.2.3"}, {"verify", "1.2.3", "m"}, {"renew", "1.2.3", "m"}, {"renew", "1.2.3", "m", "s", "x"}} {
		if code, out, msg := tool(t, issued, args...); code != exitUsage || len(out) != 0 || msg != usage {
			t.Errorf("%q: %d %q %q", args, code, out, msg)
		}
	}
}
