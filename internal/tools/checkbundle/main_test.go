package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/blue126/remotecc-client/internal/buildinfo"
)

// TestDeclarationRules checks expected.json handling in process: a complete
// declaration passes, and every malformed one is input error 3 that names
// fields only.
func TestDeclarationRules(t *testing.T) {
	root := repoRoot(t)
	oldVersion, oldKeys := buildinfo.Version, buildinfo.DevBundleKeys
	t.Cleanup(func() { buildinfo.Version, buildinfo.DevBundleKeys = oldVersion, oldKeys })
	buildinfo.Version = buildinfo.DevVersion
	buildinfo.DevBundleKeys = strings.Join(keyLines(t, filepath.Join(root, vectorRoot, "bundle-keyset.pub")), ",")

	dir, values := declare(t, root, "ok-base", nil)
	read := func(name string) []byte {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	zipData, digest, good := read(zipFile), read(digestFile), read(expectedFile)
	var base map[string]any
	if err := json.Unmarshal(good, &base); err != nil {
		t.Fatal(err)
	}
	with := func(edit func(map[string]any)) []byte {
		m := map[string]any{}
		for k, v := range base {
			m[k] = v
		}
		edit(m)
		data, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}

	var out, errOut bytes.Buffer
	if code := check(zipData, digest, good, &out, &errOut); code != exitMatch {
		t.Fatalf("complete declaration: %d\n%s%s", code, out.String(), errOut.String())
	}

	secret := "do-not-print-me"
	for name, tc := range map[string]struct {
		expected []byte
		want     string
	}{
		"not JSON":          {[]byte("{"), "not valid JSON"},
		"array":             {[]byte("[]"), "not a JSON object"},
		"null":              {[]byte("null"), "contains null"},
		"missing field":     {with(func(m map[string]any) { delete(m, "tunnel_name") }), "missing field tunnel_name"},
		"null field":        {with(func(m map[string]any) { m["device_id"] = nil }), "contains null"},
		"number for string": {with(func(m map[string]any) { m["ssh_user"] = 1 }), "field ssh_user has the wrong type"},
		"fractional mtu":    {with(func(m map[string]any) { m["mtu"] = 1280.5 }), "field mtu has the wrong type"},
		"unknown field":     {with(func(m map[string]any) { m[secret] = secret }), "1 undefined field(s)"},
		"endpoint extra": {with(func(m map[string]any) {
			m["endpoints"] = []any{map[string]any{"name": "a", "host": "a.example", secret: secret}}
		}), "endpoint item with a key other than name and host"},
		"endpoint upper-case key": {with(func(m map[string]any) {
			m["endpoints"] = []any{map[string]any{"NAME": "a", "host": "a.example"}}
		}), "endpoint item with a key other than name and host"},
		"endpoint without host": {with(func(m map[string]any) {
			m["endpoints"] = []any{map[string]any{"name": "a"}}
		}), "without both name and host"},
		"null endpoint":   {with(func(m map[string]any) { m["endpoints"] = []any{nil} }), "contains null"},
		"duplicate key":   {append(bytes.TrimSuffix(good, []byte("}")), []byte(`,"ssh_user":"x"}`)...), "duplicate key"},
		"raw private key": {with(func(m map[string]any) { m["wg_key"] = secret }), "1 undefined field(s)"},
	} {
		out.Reset()
		errOut.Reset()
		code := check(zipData, digest, tc.expected, &out, &errOut)
		if code != exitInput || !strings.Contains(errOut.String(), tc.want) {
			t.Errorf("%s: exit %d, stderr %q", name, code, errOut.String())
		}
		for _, v := range append(values, secret) {
			if strings.Contains(out.String()+errOut.String(), v) {
				t.Errorf("%s: the output shows a value", name)
			}
		}
	}
}
