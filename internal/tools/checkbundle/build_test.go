package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

const (
	module     = "github.com/blue126/remotecc-client"
	vectorRoot = "docs/contracts/testdata/bundle-v3"
)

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
			t.Fatal("no go.mod above the test")
		}
		dir = parent
	}
}

// keyLines returns the second line of every key file in a key set file.
func keyLines(t *testing.T, file string) []string {
	t.Helper()
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	var out []string
	for i := 1; i < len(lines); i += 2 {
		out = append(out, lines[i])
	}
	return out
}

// buildTool builds checkbundle the way the Makefile does, with the given
// version and injected keys ("" for none).
func buildTool(t *testing.T, root, out, version, keys string) string {
	t.Helper()
	ldflags := "-X " + module + "/internal/buildinfo.Version=" + version
	if keys != "" {
		ldflags += " -X '" + module + "/internal/buildinfo.DevBundleKeys=" + keys + "'"
	}
	exe := filepath.Join(out, "checkbundle"+runtimeExe())
	goroot := runtime.GOROOT()
	if goroot == "" {
		t.Skip("GOROOT unknown (test binary built with -trimpath)")
	}
	// The toolchain running the tests, not whichever go is first on PATH.
	cmd := exec.Command(filepath.Join(goroot, "bin", "go"+runtimeExe()), "build", "-trimpath", "-ldflags", ldflags, "-o", exe, "./internal/tools/checkbundle")
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if msg, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, msg)
	}
	return exe
}

func runtimeExe() string {
	if runtime.GOOS == "windows" {
		return ".exe"
	}
	return ""
}

// unzip returns the members of a vector's zip.
func unzip(t *testing.T, data []byte) map[string][]byte {
	t.Helper()
	r, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string][]byte{}
	for _, f := range r.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(rc)
		rc.Close()
		if err != nil {
			t.Fatal(err)
		}
		out[f.Name] = b
	}
	return out
}

// declare writes a check directory for a vector with an expected.json that
// restates the vector's manifest, as an issuer would declare it, then lets
// edit change the declaration. It returns the directory and the manifest's
// string values.
func declare(t *testing.T, root, vector string, edit func(map[string]any)) (string, []string) {
	t.Helper()
	dir := t.TempDir()
	var zipData []byte
	for _, name := range []string{zipFile, digestFile} {
		data, err := os.ReadFile(filepath.Join(root, vectorRoot, vector, name))
		if err != nil {
			t.Fatal(err)
		}
		if name == zipFile {
			zipData = data
		}
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	files := unzip(t, zipData)
	var manifest map[string]any
	if err := json.Unmarshal(files["manifest.json"], &manifest); err != nil {
		t.Fatal(err)
	}
	expected := map[string]any{}
	for _, name := range []string{
		"device_id", "vm_hostname", "ssh_user", "ssh_alias", "ssh_gateway", "mosh_ports", "wireguard_address",
		"tunnel_name", "wireguard_public_key", "client_wireguard_public_key", "desktop_url",
		"tls_certificate_sha256", "endpoints", "issued_at", "mtu",
	} {
		if v, ok := manifest[name]; ok {
			expected[name] = v
		}
	}
	sum := func(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }
	expected["client_key_sha256"] = sum(files["client-key"])
	expected["known_hosts_sha256"] = sum(files["known_hosts"])
	expected["wg_key_sha256"] = sum(files["wg.key"])
	if edit != nil {
		edit(expected)
	}
	data, err := json.MarshalIndent(expected, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, expectedFile), data, 0o600); err != nil {
		t.Fatal(err)
	}

	var values []string
	var collect func(any)
	collect = func(v any) {
		switch v := v.(type) {
		case string:
			values = append(values, v)
		case []any:
			for _, e := range v {
				collect(e)
			}
		case map[string]any:
			for _, e := range v {
				collect(e)
			}
		}
	}
	// access_mode is "mosh", part of the field name mosh_ports.
	delete(manifest, "access_mode")
	collect(manifest)
	collect(expected)
	for _, f := range files {
		values = append(values, strings.TrimSpace(string(f)))
	}
	return dir, values
}

func runTool(t *testing.T, exe, dir string) (string, int) {
	t.Helper()
	cmd := exec.Command(exe, dir)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	code := 0
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		code = exit.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	return out.String(), code
}

// TestBuiltTools builds checkbundle with and without injected keys, as a
// development and as a release build, and runs the acceptance matrix on the
// contract's positive vectors.
func TestBuiltTools(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the tool five times")
	}
	root := repoRoot(t)
	bundleKeys := strings.Join(keyLines(t, filepath.Join(root, vectorRoot, "bundle-keyset.pub")), ",")
	if bundleKeys == "" {
		t.Fatal("no test keys")
	}
	build := func(name, version, keys string) string {
		out := filepath.Join(t.TempDir(), name)
		if err := os.Mkdir(out, 0o700); err != nil {
			t.Fatal(err)
		}
		return buildTool(t, root, out, version, keys)
	}
	devInjected := build("dev-injected", "0.0.0-dev", bundleKeys)
	releaseInjected := build("release-injected", "1.2.3", bundleKeys)
	devPlain := build("dev-plain", "0.0.0-dev", "")
	devMalformed := build("dev-malformed", "0.0.0-dev", "not-a-key")
	devDuplicate := build("dev-duplicate", "0.0.0-dev", bundleKeys+","+bundleKeys)

	noLeak := func(name, out string, values []string) {
		t.Helper()
		for _, v := range values {
			if v != "" && strings.Contains(out, v) {
				t.Errorf("%s: the output shows a value of the bundle or declaration", name)
			}
		}
		for _, k := range strings.Split(bundleKeys, ",") {
			if strings.Contains(out, k) {
				t.Errorf("%s: the output shows a key", name)
			}
		}
	}

	for _, vector := range []string{"ok-base", "ok-no-mtu", "ok-permission-bits-only", "ok-untrusted-comment"} {
		dir, values := declare(t, root, vector, nil)
		out, code := runTool(t, devInjected, dir)
		if code != exitMatch || !strings.HasPrefix(out, "result: OK\n") || strings.Contains(out, "不一致") ||
			strings.Count(out, ": 一致\n") != 18 || !strings.HasSuffix(out, "summary: 全部一致\n") {
			t.Errorf("%s, dev with keys: exit %d\n%s", vector, code, out)
		}
		noLeak(vector, out, values)

		for name, exe := range map[string]string{"release with keys": releaseInjected, "dev without keys": devPlain} {
			out, code := runTool(t, exe, dir)
			if code != exitRejected || out != "result: BUNDLE_SIGNATURE_INVALID\nlayer: signature\nwhere: manifest.json.minisig\n" {
				t.Errorf("%s, %s: exit %d\n%s", vector, name, code, out)
			}
		}
		for name, exe := range map[string]string{"malformed keys": devMalformed, "duplicate key id": devDuplicate} {
			out, code := runTool(t, exe, dir)
			if code != exitBadInjected || strings.Contains(out, "result:") || !strings.Contains(out, "DEV_BUNDLE_KEYS") {
				t.Errorf("%s, %s: exit %d\n%s", vector, name, code, out)
			}
			noLeak(name, out, values)
		}
	}

	// A declaration that differs names the fields, not the values.
	dir, values := declare(t, root, "ok-base", func(m map[string]any) {
		m["device_id"] = "other"
		m["endpoints"] = []any{map[string]any{"name": "x", "host": "198.51.100.99"}}
		m["mtu"] = 1500
		m["wg_key_sha256"] = strings.Repeat("0", 64)
	})
	out, code := runTool(t, devInjected, dir)
	for _, f := range []string{"device_id", "endpoints", "mtu", "wg_key_sha256"} {
		if !strings.Contains(out, "field "+f+": 不一致\n") {
			t.Errorf("mismatch: %s not reported:\n%s", f, out)
		}
	}
	if code != exitMismatch || strings.Count(out, ": 不一致\n") != 4 || !strings.Contains(out, "summary: 4 个字段不一致\n") {
		t.Errorf("mismatch: exit %d\n%s", code, out)
	}
	noLeak("mismatch", out, append(values, "other", "198.51.100.99"))

	// Omitting mtu declares the default, which ok-no-mtu has and ok-base
	// does not.
	for vector, want := range map[string]string{"ok-no-mtu": ": 一致", "ok-base": ": 不一致"} {
		dir, _ := declare(t, root, vector, func(m map[string]any) { delete(m, "mtu") })
		if out, _ := runTool(t, devInjected, dir); !strings.Contains(out, "field mtu"+want+"\n") {
			t.Errorf("%s without mtu:\n%s", vector, out)
		}
	}

	// A rejected bundle reports its layer even with good keys.
	dir, _ = declare(t, root, "ok-base", nil)
	zipData, err := os.ReadFile(filepath.Join(root, vectorRoot, "signature-manifest-changed", zipFile))
	if err != nil {
		t.Fatal(err)
	}
	digest, err := os.ReadFile(filepath.Join(root, vectorRoot, "signature-manifest-changed", digestFile))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, zipFile), zipData, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, digestFile), digest, 0o600); err != nil {
		t.Fatal(err)
	}
	if out, code := runTool(t, devInjected, dir); code != exitRejected || !strings.HasPrefix(out, "result: BUNDLE_SIGNATURE_INVALID\n") {
		t.Errorf("changed manifest: exit %d\n%s", code, out)
	}
}
