package publicscan

import (
	"archive/zip"
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"strings"
	"testing"
	"time"
)

func zipOf(t *testing.T, members map[string]string) []byte {
	t.Helper()
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	for name, content := range members {
		f, err := w.Create(name) // DEFLATE
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestAddressScanner(t *testing.T) {
	const bad4 = "10.20.30.40"
	for name, tc := range map[string]struct{ file, text, want string }{
		"plain address":        {"a.md", "x\nuse " + bad4 + " here", "a.md:2: " + bad4},
		"address at line end":  {"a.md", "gateway " + bad4 + ".", "a.md:1: " + bad4},
		"address and port":     {"a.md", bad4 + ":8443", "a.md:1: " + bad4},
		"address in range":     {"a.md", "192.0.2.1-" + bad4, "a.md:1: " + bad4},
		"second address":       {"a.md", "192.0.2.1 " + bad4, "a.md:1: " + bad4},
		"leading zeros":        {"a.md", "192.000.002.001", "a.md:1: 192.000.002.001"},
		"near miss range":      {"a.md", "198.51.101.1", "a.md:1: 198.51.101.1"},
		"url host":             {"a.md", "https://notexample.com/", "a.md:1: notexample.com"},
		"url single label":     {"a.md", "https://hub/", "a.md:1: hub"},
		"url after user":       {"a.md", "ssh://u@hub.other.zone:22/", "a.md:1: hub.other.zone"},
		"json host":            {"a.json", `"host": "notexample.com"`, "a.json:1: notexample.com"},
		"json escaped host":    {"a.json", `"host": "hub\u002ezone"`, "a.json:1: hub.zone"},
		"json endpoint":        {"a.json", `"wireguard_endpoint": "hub.zone:51824"`, "a.json:1: hub.zone"},
		"running text domain":  {"a.md", "contact hub.corp-name.com now", "a.md:1: hub.corp-name.com"},
		"reserved as prefix":   {"a.md", "example.com.evil.net", "a.md:1: example.com.evil.net"},
		"other metadata uri":   {"a.json", `"https://json-schema.org/other"`, "a.json:1: json-schema.org"},
		"other repository":     {"a.md", "https://github.com/blue126/other/releases/x", "a.md:1: github.com"},
		"similar repository":   {"a.md", "https://github.com/blue126/remotecc-client.evil/releases/x", "a.md:1: github.com"},
		"repository itself":    {"a.md", "https://github.com/blue126/remotecc-client", "a.md:1: github.com"},
		"releases over http":   {"a.md", "http://github.com/blue126/remotecc-client/releases/x", "a.md:1: github.com"},
		"address after prefix": {"a.md", "https://github.com/blue126/remotecc-client/releases/" + bad4, "a.md:1: " + bad4},
		"host beside prefix":   {"a.md", "https://github.com/blue126/remotecc-client/releases/x https://hub/", "a.md:1: hub"},
		"releases url":         {"a.md", "`https://github.com/blue126/remotecc-client/releases/latest/download/<asset>`", ""},
		"binary":               {"a.bin", "a\x00b", "a.bin:1: binary content cannot be scanned"},
		"reserved addresses":   {"a.md", "192.0.2.1 198.51.100.255/32 203.0.113.0/24", ""},
		"reserved domains":     {"a.md", "https://hub.example.com:1/ example.net a.example http://b.test", ""},
		"upper-case reserved":  {"a.json", `"host": "Hub.Example.com"`, ""},
		"version numbers":      {"a.md", "v0.59.0 1.27.3 0.0.0-dev SemVer 2.0.0 v1.2.3.4", ""},
		"file names":           {"a.md", "manifest.json.minisig bundle-v3.md wg.key device-bundle.zip unicode.IsSpace", ""},
		"schema uri":           {"a.json", `"$schema": "https://json-schema.org/draft/2020-12/schema"`, ""},
		"placeholder url":      {"a.md", "`https://<ssh_gateway>:8443/`", ""},
		"schema pattern":       {"a.json", `"pattern": "^https://(?:25[0-5])(?:\\.x){3}:8443/$"`, ""},
		"hostname without dot": {"a.json", `"vm_hostname": "oci-hub-demo"`, ""},
	} {
		got := strings.Join(ContractAddresses(tc.file, []byte(tc.text)), "\n")
		if tc.want == "" && got != "" || tc.want != "" && !strings.Contains(got, tc.want) {
			t.Errorf("%s: problems = %q, want %q", name, got, tc.want)
		}
	}

	// Inside compressed members the raw bytes do not show the address.
	filler := strings.Repeat("filler line\n", 20000) // past the bundle size limits
	for member, content := range map[string]string{
		"manifest.json": filler + `{"host": "` + bad4 + `"}`,
		"known_hosts":   "hub ssh-ed25519 AAAA\n",
	} {
		data := zipOf(t, map[string]string{member: content})
		if bytes.Contains(data, []byte(bad4)) {
			t.Fatal("the synthetic member is not compressed")
		}
		got := ContractAddresses("v/device-bundle.zip", data)
		line := strings.Count(strings.TrimSuffix(content, "\n"), "\n") + 1
		prefix := fmt.Sprintf("v/device-bundle.zip(%s):%d: ", member, line)
		if len(got) != 1 || !strings.HasPrefix(got[0], prefix) {
			t.Errorf("%s: problems = %v, want one at %s", member, got, prefix)
		}
	}
	if got := ContractAddresses("v/broken.zip", []byte("PK\x03\x04junk")); len(got) == 0 {
		t.Error("an unreadable zip passes the scan")
	}
}

func TestPrivateKeyScanner(t *testing.T) {
	header := func(kind string) string { return "-----BEGIN " + kind + "-----\n" }
	openssh := string(pem.EncodeToMemory(&pem.Block{
		Type: "OPENSSH PRIVATE KEY", Bytes: []byte("openssh-key-v1\x00" + strings.Repeat("synthetic", 50)),
	}))
	b64 := base64.StdEncoding.EncodeToString
	tail := bytes.Repeat([]byte{7}, 152)
	encrypted := b64(append([]byte("EdScB2"), tail...))
	plain := b64(append([]byte("Ed\x00\x00B2"), tail...))
	publicLine := b64(append([]byte("Ed12345678"), make([]byte, ed25519.PublicKeySize)...))
	const vec = "docs/contracts/testdata/bundle-v3/ok-base/device-bundle.zip"

	for name, tc := range map[string]struct {
		file    string
		members map[string]string // zip members, or
		text    string            // file content
		found   bool
	}{
		"minisign encrypted":      {"a/key", nil, encrypted + "\n", true},
		"minisign unencrypted":    {"a/key", nil, plain + "\n", true},
		"minisign comment":        {"a/key", nil, "untrusted comment: minisign " + "encrypted secret key\n", true},
		"minisign in zip":         {vec, map[string]string{"manifest.json.minisig": encrypted}, "", true},
		"minisign in client-key":  {vec, map[string]string{"client-key": encrypted}, "", true},
		"pem in file":             {"a/key.pem", nil, header("RSA " + "PRIVATE KEY"), true},
		"pkcs8 in file":           {"a/key.pem", nil, header("PRIVATE" + " KEY"), true},
		"openssh in file":         {"a/id", nil, openssh, true},
		"openssh in wg.key":       {vec, map[string]string{"wg.key": openssh}, "", true},
		"openssh in manifest":     {vec, map[string]string{"manifest.json": openssh}, "", true},
		"pkcs8 in client-key":     {vec, map[string]string{"client-key": header("PRIVATE" + " KEY")}, "", true},
		"two keys in client-key":  {vec, map[string]string{"client-key": openssh + openssh}, "", true},
		"malformed key first":     {vec, map[string]string{"client-key": header("RSA "+"PRIVATE KEY") + "!\n" + openssh}, "", true},
		"malformed openssh first": {vec, map[string]string{"client-key": header("OPENSSH "+"PRIVATE KEY") + "!\n" + openssh}, "", true},
		"client-key elsewhere":    {"a/device-bundle.zip", map[string]string{"client-key": openssh}, "", true},
		"client-key, loose file":  {"docs/contracts/testdata/bundle-v3/ok-base/client-key", nil, openssh, true},
		"client-key of a vector":  {vec, map[string]string{"client-key": openssh}, "", false},
		"padded client-key":       {vec, map[string]string{"client-key": openssh + "\n\n\n"}, "", false},
		"wg.key of a vector":      {vec, map[string]string{"wg.key": b64(make([]byte, 32)) + "\n"}, "", false},
		"public key":              {"a/key.pub", nil, "untrusted comment: minisign public key 0\n" + publicLine + "\n", false},
		"signature comment":       {"a/x.minisig", nil, "untrusted comment: signature from minisign secret key\n", false},
		"public pem":              {"a/cert.pem", nil, header("CERTIFICATE"), false},
	} {
		data := []byte(tc.text)
		if tc.members != nil {
			data = zipOf(t, tc.members)
		}
		if got := PrivateKeys(tc.file, data); (len(got) > 0) != tc.found {
			t.Errorf("%s: problems = %v, want found = %v", name, got, tc.found)
		}
	}

	// The archive comment is part of no member.
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	if _, err := w.Create("a.txt"); err != nil {
		t.Fatal(err)
	}
	if err := w.SetComment(openssh); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if got := PrivateKeys(vec, b.Bytes()); len(got) != 1 || !strings.HasPrefix(got[0], vec+":") || !strings.HasSuffix(got[0], ": PEM private key") {
		t.Errorf("archive comment: problems = %v", got)
	}
}

// TestFile has one example of each kind of content. The values would
// be reported in this file as well, so each has a ~ in it, which is taken out.
func TestFile(t *testing.T) {
	const bad4 = "10.20.30.40"
	plain := func(s string) string { return strings.ReplaceAll(s, "~", "") }
	hex := strings.Repeat("0a1b2c3d", 4)
	uuid := "0a1b2c3d-0a1b-0a1b-0a1b-0a1b2c3d4e5f"
	key := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	const vec = "docs/contracts/testdata/bundle-v3/ok-base/device-bundle.zip"
	for name, tc := range map[string]struct {
		file, text string
		want       string // "" when nothing is found
	}{
		"address":              {"a.md", "x\nssh " + bad4, "a.md:2: address " + bad4},
		"address in code":      {"a.go", "package a\n\nvar x = `\n" + bad4 + "`\n", "a.go:4: address " + bad4},
		"after an escape":      {"a.go", "package a\n\nvar _ = \"x\\n" + bad4 + " y\"\n", "a.go:3: address " + bad4},
		"IPv6 after an escape": {"a.json", `"x\t2a01:4f8:~:1"`, "a.json:1: address 2a01:4f8:~:1"},
		"key after an escape":  {"a.go", "package a\n\nvar _ = \"\\nPrivateKey~ = " + key + "\"\n", "a.go:3: WireGuard private key"},
		"token after a tab":    {"a.json", `"x\tghp~_` + hex + `"`, "a.json:1: GitHub token"},
		"address of a test":    {"a.md", "10.9.~9.9", "address 10.9.~9.9"},
		"the same, its file":   {"internal/app/install/legacy_test.go", "10.9.~9.9", ""},
		"IPv6 address":         {"a.md", "at [2a01:4f8:~:1]:443", "a.md:1: address 2a01:4f8:~:1"},
		"full IPv6 address":    {"a.md", "2a01:~4f8:1:2:3:4:5:6", "address 2a01:~4f8:1:2:3:4:5:6"},
		"no IPv6 address":      {"a.md", "2001:db8::1 ::1 :: 12:30:45 aa:bb:cc:dd:ee:ff e::x std::vector", ""},
		"documentation":        {"a.md", "192.0.2.1 https://hub.example.com:8443/ me@example.com", ""},
		"loopback":             {"a.md", "http://127.0.0.1:8080/", ""},
		"URL host":             {"a.yml", "url: https:/~/semaphore/api", "host name semaphore"},
		"host in text":         {"a.md", "ask vm.intra.~lan", "host name vm.intra.~lan"},
		"host in upper case":   {"a.md", "VM.Intra.~Lan", "host name vm.intra.~lan"},
		"selector in code":     {"a.go", "package a\n\nvar _ = c.~net\n", ""},
		"host in a string":     {"a.go", "package a\n\nvar _ = c.~net + \"\\\"\" + \"hub.intra.~net\"\n", "a.go:3: host name hub.intra.~net"},
		"host in a comment":    {"a.go", "package a\n\n/* one\r\ntwo hub.intra.~net */ var _ = c.~net\n", "a.go:4: host name hub.intra.~net"},
		"host in broken code":  {"a.go", "package a\n\nvar _ = \"\n hub.intra.~net\n", "a.go:4: host name hub.intra.~net"},
		"public host":          {"a.go", "package a\n\nimport _ \"golang.org/x/sys\"\n", ""},
		"below a public host":  {"a.md", "gist.github.~com", "host name gist.github.~com"},
		"the website":          {"README.md", "https:/~/remotecc.~net/", ""},
		"the website, a test":  {"a.md", "https:/~/admin.remotecc.~net/", "host name admin.remotecc.~net"},
		"mail address":         {"a.md", "write to a.person~@mail.intra.~net", "mail address a.person~@mail.intra.~net"},
		"module version":       {"a.md", "golang.org/x/net@v0.64.0 action@0a1b2c3", ""},
		"employee ID":          {"a.md", "ssh oci-hub~-zhangsan", "employee ID in oci-hub~-zhangsan"},
		"employee ID, longer":  {"a.md", "ssh oci-hub~-demo-2", "employee ID in oci-hub~-demo-2"},
		"example employee":     {"a.md", "oci-hub-demo oci-hub-<employee ID> oci-hub: oci-hub-", ""},
		"GitHub token":         {"a.md", "ghp~_" + hex, "a.md:1: GitHub token"},
		"GitHub token, new":    {"a.md", "github~_pat_" + hex, "GitHub token"},
		"Bitwarden token":      {"a.env", "X=0." + uuid + "." + hex + ":abc=", "Bitwarden access token"},
		"Cloudflare token":     {"a.md", "cfut~_" + hex, "Cloudflare token"},
		"Proxmox token":        {"a.md", "PVEAPI~Token=a@pam!b=" + uuid, "Proxmox token"},
		"Anthropic key":        {"a.md", "sk~-ant-" + hex, "OpenAI or Anthropic key"},
		"AWS key":              {"a.md", "AKIA~ABCDEFGHIJKLMNOP", "AWS access key"},
		"Google key":           {"a.md", "AIza" + hex + "abc", "Google API key"},
		"Slack token":          {"a.md", "xoxb~-1234567890-abc", "Slack token"},
		"JSON web token":       {"a.md", "eyJ" + hex + ".eyJ" + hex + "." + hex, "JSON web token"},
		"bearer token":         {"a.md", "Authorization: ~Bearer " + hex, "bearer token"},
		"word with sk":         {"a.md", "task-list-of-the-whole-project-for-today", ""},
		"WireGuard key":        {"a.conf", "[Interface]\nPrivateKey~ = " + key, "a.conf:2: WireGuard private key"},
		"WireGuard public key": {"a.conf", "[Peer]\nPublicKey = " + key, ""},
		"WireGuard key file":   {"x/wg.key", key + "\n", "WireGuard private key"},
		"PEM key":              {"a.md", "-----BEGIN ~PRIVATE KEY-----", "PEM private key"},
		"binary":               {"a.bin", "a\x00b", "binary content"},
		"other encoding":       {"a.txt", "caf\xe9", "binary content"},
		"zip that is none":     {"a.zip", "text", "a.zip: "},
		"path":                 {"docs/oci-hub~-zhangsan.md", "", "docs/oci-hub~-zhangsan.md(its path):1: employee ID"},
	} {
		got := strings.Join(File(plain(tc.file), []byte(plain(tc.text))), "\n")
		tc.want = plain(tc.want)
		if tc.want == "" && got != "" || tc.want != "" && !strings.Contains(got, tc.want) {
			t.Errorf("%s: problems = %q, want %q", name, got, tc.want)
		}
	}
	if got := File("a.md", []byte(plain("ghp~_"+hex))); len(got) != 1 || strings.Contains(got[0], hex) {
		t.Errorf("the token is repeated: %q", got)
	}

	for name, tc := range map[string]struct {
		file    string
		members map[string]string
		want    string
	}{
		"address":           {"a/b.zip", map[string]string{"m.txt": "x\n" + bad4}, "a/b.zip(m.txt):2: address " + bad4},
		"member name":       {"a/b.zip", map[string]string{"oci-hub~-zhangsan": ""}, "employee ID in oci-hub~-zhangsan"},
		"nested":            {"a/b.zip", map[string]string{"c": string(zipOf(t, nil)) + "PK\x03\x04"}, "binary content"},
		"nested by name":    {"a/b.zip", map[string]string{"c.zip": "x"}, "nested zip"},
		"binary member":     {"a/b.zip", map[string]string{"c": "\x00"}, "a/b.zip(c):1: binary content"},
		"key file":          {"a/b.zip", map[string]string{"wg.key": key}, "a/b.zip(wg.key):1: WireGuard private key"},
		"key file, vector":  {vec, map[string]string{"wg.key": key}, ""},
		"another extension": {"a/b.dat", map[string]string{"m.txt": bad4}, "a/b.dat(m.txt):1: address " + bad4},
	} {
		members := map[string]string{}
		for member, content := range tc.members {
			members[plain(member)] = content
		}
		got := strings.Join(File(tc.file, zipOf(t, members)), "\n")
		tc.want = plain(tc.want)
		if tc.want == "" && got != "" || tc.want != "" && !strings.Contains(got, tc.want) {
			t.Errorf("zip, %s: problems = %q, want %q", name, got, tc.want)
		}
	}

	// What a zip has outside its members.
	comment := func(set func(*zip.Writer, *zip.FileHeader)) []byte {
		var b bytes.Buffer
		w, h := zip.NewWriter(&b), &zip.FileHeader{Name: "a.txt"}
		set(w, h)
		if _, err := w.CreateHeader(h); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		return b.Bytes()
	}
	clean := comment(func(*zip.Writer, *zip.FileHeader) {})
	for name, tc := range map[string]struct {
		data []byte
		want string
	}{
		"nothing":           {clean, ""},
		"time":              {comment(func(_ *zip.Writer, h *zip.FileHeader) { h.Modified = time.Unix(1e9, 0) }), ""},
		"archive comment":   {comment(func(w *zip.Writer, _ *zip.FileHeader) { _ = w.SetComment("at " + bad4) }), "address " + bad4},
		"comment of member": {comment(func(_ *zip.Writer, h *zip.FileHeader) { h.Comment = "at " + bad4 }), "address " + bad4},
		"extra field":       {comment(func(_ *zip.Writer, h *zip.FileHeader) { h.Extra = []byte("\x99\x99\x02\x00ab") }), "outside its members"},
		"data before":       {append([]byte(bad4), clean...), "outside its members"},
		"data after":        {append(bytes.Clone(clean), bad4...), "zip"},
	} {
		got := strings.Join(File("a/b.zip", tc.data), "\n")
		if tc.want == "" && got != "" || !strings.Contains(got, tc.want) {
			t.Errorf("zip with %s: %q, want %q", name, got, tc.want)
		}
	}

	if got := File("a.md", bytes.Repeat([]byte("x"), Limit+1)); len(got) != 1 || !strings.Contains(got[0], "scan limit") {
		t.Errorf("a file beyond the limit: %q", got)
	}
	if got := CommitMessage([]byte(plain("Fix\n\nCo-Authored-By: Claude <noreply@anthropic.~com>\n"))); len(got) != 0 {
		t.Errorf("commit message: %q", got)
	}
	if got := CommitMessage([]byte("Fix " + bad4)); len(got) != 1 {
		t.Errorf("commit message with an address: %q", got)
	}
}

// TestExceptions keeps the list exact: every entry has a reason and names its
// files, and holds values that a rule would report, not patterns.
func TestExceptions(t *testing.T) {
	seen := map[string]bool{}
	for _, e := range exceptions {
		if len(e.reason) < 10 || len(e.files) == 0 || len(e.values) == 0 {
			t.Errorf("incomplete entry %+v", e)
		}
		for _, f := range e.files {
			if f == "" && len(e.files) != 1 || strings.ContainsAny(f, "*?") {
				t.Errorf("%s: files %q", e.reason, e.files)
			}
			for _, v := range e.values {
				if strings.ContainsAny(v, "*?/ ") || seen[f+" "+v] {
					t.Errorf("%s: %q is no exact value, or is there twice", e.reason, v)
				}
				seen[f+" "+v] = true
			}
		}
	}
}
