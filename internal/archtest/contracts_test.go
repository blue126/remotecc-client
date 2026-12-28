package archtest

import (
	"archive/zip"
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"
)

// contractsDir holds the published contracts and the test vectors.
const contractsDir = "docs/contracts"

// scanLimit bounds what the scanners read from one file or zip member. It is
// unrelated to the bundle size limits, so oversize vectors are read whole.
const scanLimit = 16 << 20

// part is a file, or a member of a zip file, to scan.
type part struct {
	file   string // slash-separated path relative to the repository root
	member string // zip member name, "" for the file itself
	data   []byte
}

func (p part) String() string {
	if p.member == "" {
		return p.file
	}
	return p.file + "(" + p.member + ")"
}

// expand returns the file itself and, for a zip, every entry decompressed.
func expand(file string, data []byte) ([]part, error) {
	if !strings.HasSuffix(file, ".zip") && !bytes.HasPrefix(data, []byte("PK\x03\x04")) {
		return []part{{file: file, data: data}}, nil
	}
	r, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	var out []part
	for _, f := range r.File {
		rc, err := f.Open()
		if err != nil {
			return nil, fmt.Errorf("%s(%s): %w", file, f.Name, err)
		}
		content, err := io.ReadAll(io.LimitReader(rc, scanLimit+1))
		rc.Close()
		if err != nil {
			return nil, fmt.Errorf("%s(%s): %w", file, f.Name, err)
		}
		if len(content) > scanLimit {
			return nil, fmt.Errorf("%s(%s): larger than the scan limit", file, f.Name)
		}
		if bytes.HasPrefix(content, []byte("PK\x03\x04")) {
			return nil, fmt.Errorf("%s(%s): nested zip cannot be scanned", file, f.Name)
		}
		out = append(out, part{file, f.Name, content})
	}
	return out, nil
}

// ---- address scan ----

var (
	reservedNets = []netip.Prefix{
		netip.MustParsePrefix("192.0.2.0/24"),
		netip.MustParsePrefix("198.51.100.0/24"),
		netip.MustParsePrefix("203.0.113.0/24"),
	}
	reservedDomains = []string{"example.com", "example.net", "example", "test"}

	// metadataURIs identify a schema dialect and are not addresses.
	metadataURIs = []string{"https://json-schema.org/draft/2020-12/schema"}

	// releasesURL is where the release assets are (docs/contracts/releases.md).
	// Only this exact prefix is exempt; what follows it is still scanned.
	releasesURL = "https://github.com/blue126/remotecc-client/releases/"

	// redirectText are the hosts that releases.md lets a download be
	// redirected to, in exactly its words.
	redirectText = "`github.com` or a subdomain of `githubusercontent.com`"

	dottedToken = regexp.MustCompile(`[0-9A-Za-z_]+(?:\.[0-9A-Za-z_]+)+`)
	urlHost     = regexp.MustCompile(`[A-Za-z][A-Za-z0-9+.-]*://(?:[^\s/@"'<>]*@)?([A-Za-z0-9._-]+)`)
	hostToken   = regexp.MustCompile(`[0-9A-Za-z_-]+(?:\.[0-9A-Za-z_-]+)+`)
	hostField   = regexp.MustCompile(`"(?:host|hostname|server|gateway|ssh_gateway|endpoint|wireguard_endpoint)"\s*:\s*("(?:[^"\\]|\\.)*")`)

	// hostTLDs make a dotted word in running text a host name. Other dotted
	// words are file names, versions or identifiers.
	hostTLDs = regexp.MustCompile(`(?i)\.(com|net|org|io|cn|dev|app|cloud|co|info|biz|me|us|uk|eu|de|jp|sg|hk|tw|ai|xyz|tech|site|online|top|vip|edu|gov|internal|local|lan|corp|home|arpa)$`)
)

// reservedHost reports whether host is a documentation-reserved IPv4 address
// or domain. Domains are compared by whole labels.
func reservedHost(host string) bool {
	if a, err := netip.ParseAddr(host); err == nil {
		for _, n := range reservedNets {
			if n.Contains(a) {
				return true
			}
		}
		return false
	}
	host = strings.ToLower(host)
	for _, d := range reservedDomains {
		if host == d || strings.HasSuffix(host, "."+d) {
			return true
		}
	}
	return false
}

// isIPv4Shaped reports whether tok is four decimal numbers up to 255.
func isIPv4Shaped(tok string) bool {
	parts := strings.Split(tok, ".")
	if len(parts) != 4 {
		return false
	}
	for _, p := range parts {
		if n, err := strconv.Atoi(p); err != nil || n < 0 || n > 255 {
			return false
		}
	}
	return true
}

// addressProblems lists the non-reserved addresses in p as "where:line: what".
func addressProblems(p part) []string {
	if !utf8.Valid(p.data) || bytes.IndexByte(p.data, 0) >= 0 {
		return []string{fmt.Sprintf("%s:1: binary content cannot be scanned", p)}
	}
	var out []string
	knownHosts := path.Base(p.member) == "known_hosts"
	for i, line := range strings.Split(string(p.data), "\n") {
		seen := map[string]bool{}
		report := func(host string) {
			if host != "" && !seen[host] && !reservedHost(host) {
				seen[host] = true
				out = append(out, fmt.Sprintf("%s:%d: %s", p, i+1, host))
			}
		}
		text := line
		for _, uri := range metadataURIs {
			text = strings.ReplaceAll(text, `"`+uri+`"`, `""`)
		}
		text = strings.ReplaceAll(text, releasesURL, " ")
		text = strings.ReplaceAll(text, redirectText, " ")
		for _, tok := range dottedToken.FindAllString(text, -1) {
			if isIPv4Shaped(tok) {
				report(tok)
			}
		}
		for _, m := range urlHost.FindAllStringSubmatch(text, -1) {
			report(strings.TrimRight(m[1], "."))
		}
		for _, tok := range hostToken.FindAllString(text, -1) {
			if hostTLDs.MatchString(tok) {
				report(tok)
			}
		}
		for _, m := range hostField.FindAllStringSubmatch(text, -1) {
			var host string
			if json.Unmarshal([]byte(m[1]), &host) != nil {
				host = m[1]
			}
			report(regexp.MustCompile(`:\d+$`).ReplaceAllString(host, ""))
		}
		if fields := strings.Fields(text); knownHosts && len(fields) > 0 {
			report(fields[0])
		}
	}
	return out
}

func scanAddresses(file string, data []byte) []string {
	parts, err := expand(file, data)
	if err != nil {
		return []string{err.Error()}
	}
	var out []string
	for _, p := range parts {
		out = append(out, addressProblems(p)...)
	}
	return out
}

// ---- private key scan ----

var (
	pemPrivateHeader = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`)
	// minisignSecret is the base64 of a minisign secret key: "Ed", a key
	// derivation ("Sc" or two zero bytes), "B2" and at least 100 more bytes.
	minisignSecret = regexp.MustCompile(`RW(?:RTY0Iy|QAAEIy)[A-Za-z0-9+/]{130,}`)
	// minisignSecretComment is the first line of a minisign secret key file.
	minisignSecretComment = regexp.MustCompile(`(?m)^untrusted comment: (?:minisign|rsign) (?:encrypted |unencrypted )?secret key`)

	vectorZip = regexp.MustCompile(`^docs/contracts/testdata/bundle-v3/[a-z0-9-]+/device-bundle\.zip$`)
)

// allowedDeviceKey reports whether p is the throwaway ssh key of a test
// vector: the vector path, the member name and the encoding must all match.
// The only other private member, wg.key, is bare base64 without any header.
func allowedDeviceKey(p part) bool {
	if !vectorZip.MatchString(p.file) || p.member != "client-key" {
		return false
	}
	// pem.Decode skips a malformed block, so count the headers as well.
	const kind = "OPENSSH PRIVATE KEY"
	if len(pemPrivateHeader.FindAll(p.data, -1)) != 1 || !bytes.HasPrefix(p.data, []byte("-----BEGIN "+kind+"-----\n")) {
		return false
	}
	block, rest := pem.Decode(p.data)
	return block != nil && block.Type == kind && len(block.Headers) == 0 &&
		bytes.HasPrefix(block.Bytes, []byte("openssh-key-v1\x00")) &&
		len(bytes.Trim(rest, "\n")) == 0
}

func privateKeyProblems(p part) []string {
	var out []string
	if minisignSecret.Match(p.data) || minisignSecretComment.Match(p.data) {
		out = append(out, fmt.Sprintf("%s: minisign secret key", p))
	}
	if pemPrivateHeader.Match(p.data) && !allowedDeviceKey(p) {
		out = append(out, fmt.Sprintf("%s: PEM private key", p))
	}
	return out
}

func scanPrivateKeys(file string, data []byte) []string {
	parts, err := expand(file, data)
	if err != nil {
		return []string{err.Error()}
	}
	var out []string
	if len(parts) == 0 || parts[0].member != "" {
		// A zip can also hold a key in comments, entry names and around its
		// entries. Compressed members do not show here.
		out = privateKeyProblems(part{file: file, data: data})
	}
	for _, p := range parts {
		out = append(out, privateKeyProblems(p)...)
	}
	return out
}

// ---- repository ----

// repositoryFiles lists the tracked files and, so that a file is scanned
// before it is first committed, the untracked ones that are not ignored.
func repositoryFiles(t *testing.T, root string) []string {
	t.Helper()
	cmd := exec.Command("git", "ls-files", "-z", "--cached", "--others", "--exclude-standard")
	cmd.Dir = root
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("git ls-files: %v (the scan needs a git checkout)", err)
	}
	var files []string
	for _, f := range strings.Split(string(out), "\x00") {
		if f == "" {
			continue
		}
		// A deleted file is still in the index; a link has no content here.
		if st, err := os.Lstat(filepath.Join(root, filepath.FromSlash(f))); err == nil && st.Mode().IsRegular() {
			files = append(files, f)
		}
	}
	return files
}

func readForScan(t *testing.T, root, file string) []byte {
	t.Helper()
	f, err := os.Open(filepath.Join(root, filepath.FromSlash(file)))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, scanLimit+1))
	if err != nil {
		t.Fatal(err)
	}
	if len(data) > scanLimit {
		t.Fatalf("%s is larger than the scan limit", file)
	}
	return data
}

func TestContractsUseReservedAddressesOnly(t *testing.T) {
	root := repoRoot(t)
	scanned := map[string]bool{}
	for _, f := range repositoryFiles(t, root) {
		if !under(f, contractsDir) {
			continue
		}
		scanned[f] = true
		for _, p := range scanAddresses(f, readForScan(t, root, f)) {
			t.Errorf("not a documentation-reserved address: %s", p)
		}
	}
	for _, want := range []string{
		contractsDir + "/bundle-v3.md", contractsDir + "/signing.md", contractsDir + "/bundle-v3.schema.json",
		contractsDir + "/releases.md", contractsDir + "/release-v1.schema.json", contractsDir + "/testdata/release-v1/remotecc-release.json",
		contractsDir + "/testdata/bundle-v3/vectors.json",
		contractsDir + "/testdata/bundle-v3/zip-total-too-large/device-bundle.zip",
	} {
		if !scanned[want] {
			t.Errorf("the scan did not include %s", want)
		}
	}
}

func TestRepositoryHoldsNoPrivateKeys(t *testing.T) {
	root := repoRoot(t)
	files := repositoryFiles(t, root)
	if len(files) < 50 {
		t.Fatalf("git lists only %d files", len(files))
	}
	for _, f := range files {
		for _, p := range scanPrivateKeys(f, readForScan(t, root, f)) {
			t.Errorf("private key in the repository: %s", p)
		}
	}
}

// ---- the scanners themselves ----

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
		got := strings.Join(scanAddresses(tc.file, []byte(tc.text)), "\n")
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
		got := scanAddresses("v/device-bundle.zip", data)
		line := strings.Count(strings.TrimSuffix(content, "\n"), "\n") + 1
		prefix := fmt.Sprintf("v/device-bundle.zip(%s):%d: ", member, line)
		if len(got) != 1 || !strings.HasPrefix(got[0], prefix) {
			t.Errorf("%s: problems = %v, want one at %s", member, got, prefix)
		}
	}
	if got := scanAddresses("v/broken.zip", []byte("PK\x03\x04junk")); len(got) == 0 {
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
	const vec = contractsDir + "/testdata/bundle-v3/ok-base/device-bundle.zip"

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
		"client-key, loose file":  {contractsDir + "/testdata/bundle-v3/ok-base/client-key", nil, openssh, true},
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
		if got := scanPrivateKeys(tc.file, data); (len(got) > 0) != tc.found {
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
	if got := scanPrivateKeys(vec, b.Bytes()); len(got) != 1 || got[0] != vec+": PEM private key" {
		t.Errorf("archive comment: problems = %v", got)
	}
}
