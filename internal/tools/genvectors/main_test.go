package main

import (
	"archive/zip"
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/blake2b"
	"golang.org/x/crypto/ssh"

	"github.com/blue126/remotecc-client/internal/core/bundle"
	"github.com/blue126/remotecc-client/internal/core/codes"
	"github.com/blue126/remotecc-client/internal/tools/schemacheck"
)

// These checks restate the contract so that every vector's construction can
// be verified. They are written from the specification, not from the
// generator, and they are not a bundle parser: each one covers what the
// vectors need.

func repoPath(t *testing.T, rel string) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	root, err := findRoot(wd)
	if err != nil {
		t.Fatal(err)
	}
	return filepath.Join(root, filepath.FromSlash(rel))
}

func read(t *testing.T, rel string) []byte {
	t.Helper()
	data, err := os.ReadFile(repoPath(t, rel))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// tree is a vector directory on disk.
type tree string

func (d tree) read(t *testing.T, rel string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(string(d), filepath.FromSlash(rel)))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// eachTree runs check on the committed vectors and on freshly generated
// ones, so that a generator defect shows before the vectors are refreshed.
func eachTree(t *testing.T, check func(t *testing.T, d tree)) {
	t.Run("committed", func(t *testing.T) { check(t, tree(repoPath(t, vectorDir))) })
	t.Run("generated", func(t *testing.T) {
		outs, err := generate()
		if err != nil {
			t.Fatal(err)
		}
		dir := filepath.Join(t.TempDir(), "v")
		if err := write(dir, outs); err != nil {
			t.Fatal(err)
		}
		check(t, tree(dir))
	})
}

func loadIndex(t *testing.T, d tree) index {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(d.read(t, "vectors.json")))
	dec.DisallowUnknownFields()
	var idx index
	if err := dec.Decode(&idx); err != nil {
		t.Fatal(err)
	}
	return idx
}

// ---- keys and signatures ----

type keySet map[[8]byte]ed25519.PublicKey

func parseKeyLine(line string) (id [8]byte, pub ed25519.PublicKey, err error) {
	raw, err := base64.StdEncoding.Strict().DecodeString(line)
	if err != nil || len(raw) != 2+8+32 || string(raw[:2]) != "Ed" {
		return id, nil, fmt.Errorf("bad public key line %q: %v", line, err)
	}
	copy(id[:], raw[2:10])
	return id, ed25519.PublicKey(raw[10:]), nil
}

func parseKeySet(data []byte) (keySet, error) {
	lines := strings.Split(string(data), "\n")
	if len(lines)%2 != 1 || lines[len(lines)-1] != "" {
		return nil, errors.New("key set is not a sequence of two-line files")
	}
	set := keySet{}
	for i := 0; i+1 < len(lines); i += 2 {
		if !strings.HasPrefix(lines[i], "untrusted comment: ") {
			return nil, fmt.Errorf("line %d is not an untrusted comment", i+1)
		}
		id, pub, err := parseKeyLine(lines[i+1])
		if err != nil {
			return nil, err
		}
		// Displayed key id: little-endian bytes as one upper-case hex number.
		if want := fmt.Sprintf("%016X", binary.LittleEndian.Uint64(id[:])); !strings.HasSuffix(lines[i], " "+want) {
			return nil, fmt.Errorf("line %d does not show key id %s", i+1, want)
		}
		if _, dup := set[id]; dup {
			return nil, errors.New("duplicate key id")
		}
		set[id] = pub
	}
	return set, nil
}

type parsedSig struct {
	untrusted, trusted string
	alg                string
	id                 [8]byte
	sig, global        []byte
}

func parseSig(data []byte) (parsedSig, error) {
	var p parsedSig
	if bytes.ContainsRune(data, '\r') {
		return p, errors.New("signature file holds a carriage return")
	}
	lines := strings.Split(string(data), "\n")
	if len(lines) != 5 || lines[4] != "" {
		return p, errors.New("signature file is not exactly 4 LF-terminated lines")
	}
	var ok1, ok2 bool
	p.untrusted, ok1 = strings.CutPrefix(lines[0], "untrusted comment: ")
	p.trusted, ok2 = strings.CutPrefix(lines[2], "trusted comment: ")
	raw, err1 := base64.StdEncoding.Strict().DecodeString(lines[1])
	global, err2 := base64.StdEncoding.Strict().DecodeString(lines[3])
	if !ok1 || !ok2 || err1 != nil || err2 != nil || len(raw) != 2+8+64 || len(global) != 64 {
		return p, errors.New("malformed signature file")
	}
	p.alg = string(raw[:2])
	copy(p.id[:], raw[2:10])
	p.sig, p.global = raw[10:], global
	return p, nil
}

func (p parsedSig) mainOK(pub ed25519.PublicKey, manifest []byte) bool {
	h := blake2b.Sum512(manifest)
	return ed25519.Verify(pub, h[:], p.sig)
}

func (p parsedSig) globalOK(pub ed25519.PublicKey, trusted string) bool {
	return ed25519.Verify(pub, append(bytes.Clone(p.sig), trusted...), p.global)
}

// ---- layers ----

func checkOuter(zipped, digest []byte) error {
	if !regexp.MustCompile(`^[0-9a-f]{64}\n$`).Match(digest) || len(digest) != 65 {
		return errors.New("digest file is not 64 lower-case hex digits and LF")
	}
	if h := sha256.Sum256(zipped); hex.EncodeToString(h[:]) != string(digest[:64]) {
		return errors.New("digest mismatch")
	}
	if len(zipped) > 160*1024 {
		return errors.New("zip is too large")
	}
	return nil
}

type member struct {
	name string
	mode uint32 // Unix mode, 0 for a creator other than Unix or macOS
	unix bool
	size int
	data []byte
}

// readMembers reads every raw entry to EOF in archive order.
func readMembers(zipped []byte) ([]member, error) {
	r, err := zip.NewReader(bytes.NewReader(zipped), int64(len(zipped)))
	if err != nil {
		return nil, err
	}
	var list []member
	for _, f := range r.File {
		if f.Method != zip.Store && f.Method != zip.Deflate || f.Flags&1 != 0 {
			return nil, fmt.Errorf("%s: method %d, flags %#x", f.Name, f.Method, f.Flags)
		}
		rc, err := f.Open()
		if err != nil {
			return nil, err
		}
		data, err := io.ReadAll(rc)
		rc.Close()
		if err != nil {
			return nil, err
		}
		m := member{name: f.Name, size: len(data), data: data, unix: f.CreatorVersion>>8 == 3 || f.CreatorVersion>>8 == 19}
		if m.unix {
			m.mode = f.ExternalAttrs >> 16
		} else if f.ExternalAttrs&0x10 != 0 {
			m.mode = 0o040000
		}
		list = append(list, m)
	}
	return list, nil
}

func checkZip(list []member) error {
	if len(list) != 5 {
		return fmt.Errorf("%d entries", len(list))
	}
	want := []string{"client-key", "known_hosts", "manifest.json", "manifest.json.minisig", "wg.key"}
	var names []string
	total := 0
	for _, m := range list {
		names = append(names, m.name)
		if typ := m.mode & 0o170000; typ != 0 && typ != 0o100000 {
			return fmt.Errorf("%s is not a regular file", m.name)
		}
		if m.size > 64*1024 {
			return fmt.Errorf("%s is %d bytes", m.name, m.size)
		}
		total += m.size
	}
	slices.Sort(names)
	if !slices.Equal(names, want) {
		return fmt.Errorf("names %v", names)
	}
	if total > 128*1024 {
		return fmt.Errorf("total %d bytes", total)
	}
	return nil
}

func checkSignature(set keySet, manifest, sigFile []byte) error {
	p, err := parseSig(sigFile)
	if err != nil {
		return err
	}
	pub, ok := set[p.id]
	switch {
	case p.alg != "ED":
		return fmt.Errorf("algorithm %q", p.alg)
	case !ok:
		return errors.New("unknown key id")
	case !p.mainOK(pub, manifest):
		return errors.New("main signature")
	case !p.globalOK(pub, p.trusted):
		return errors.New("global signature")
	}
	return nil
}

// duplicateKey returns the first key that occurs twice in one object.
func duplicateKey(raw []byte) (string, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var dup string
	var walk func() error
	walk = func() error {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		delim, ok := tok.(json.Delim)
		if !ok {
			return nil
		}
		seen := map[string]bool{}
		for dec.More() {
			if delim == '{' {
				k, err := dec.Token()
				if err != nil {
					return err
				}
				if seen[k.(string)] && dup == "" {
					dup = k.(string)
				}
				seen[k.(string)] = true
			}
			if err := walk(); err != nil {
				return err
			}
		}
		_, err = dec.Token()
		return err
	}
	if err := walk(); err != nil {
		return "", err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return "", errors.New("data after the object")
	}
	return dup, nil
}

// versionText returns the raw text of the top-level schema_version.
func versionText(raw []byte) string {
	var top map[string]json.RawMessage
	if json.Unmarshal(raw, &top) != nil {
		return ""
	}
	return string(top["schema_version"])
}

func checkRawJSON(raw []byte) (codes.Code, error) {
	if !utf8.Valid(raw) || regexp.MustCompile(`(?i)\\ud[89a-f]`).Match(raw) || !bytes.HasPrefix(bytes.TrimLeft(raw, " \t\r\n"), []byte("{")) {
		return codes.ManifestInvalid, errors.New("not a UTF-8 object without surrogate escapes")
	}
	dup, err := duplicateKey(raw)
	if err != nil {
		return codes.ManifestInvalid, err
	}
	if dup != "" {
		return codes.ManifestInvalid, fmt.Errorf("duplicate key %q", dup)
	}
	v := versionText(raw)
	if !regexp.MustCompile(`^-?(0|[1-9][0-9]*)$`).MatchString(v) {
		return codes.ManifestInvalid, fmt.Errorf("schema_version %q", v)
	}
	if v != "3" {
		return codes.ManifestUnsupported, fmt.Errorf("schema_version %s", v)
	}
	return codes.OK, nil
}

// contentFailures names the layer 6 rules, among those the vectors use, that
// the bundle breaks.
func contentFailures(t *testing.T, raw []byte, files map[string][]byte) []string {
	t.Helper()
	var m bundle.ManifestV3
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	var out []string
	check := func(name string, ok bool) {
		if !ok {
			out = append(out, name)
		}
	}
	digest := func(name string) string {
		h := sha256.Sum256(files[name])
		return hex.EncodeToString(h[:])
	}
	check("sha256 client-key", m.FilesSHA256.ClientKey == digest("client-key"))
	check("sha256 known_hosts", m.FilesSHA256.KnownHosts == digest("known_hosts"))
	check("sha256 wg.key", m.FilesSHA256.WGKey == digest("wg.key"))

	check("known_hosts", knownHostsOK(files["known_hosts"], m.SSHGateway))
	block, rest := pem.Decode(files["client-key"])
	clientOK := block != nil && len(rest) == 0 && bytes.HasPrefix(files["client-key"], []byte("-----BEGIN ")) &&
		bytes.HasSuffix(files["client-key"], []byte("-----\n")) && !bytes.ContainsRune(files["client-key"], '\r')
	if clientOK {
		key, err := ssh.ParseRawPrivateKey(files["client-key"])
		_, isEd := key.(*ed25519.PrivateKey)
		clientOK = err == nil && isEd
	}
	check("client-key", clientOK)
	pub, err := wgPublic(files["wg.key"])
	check("wg.key", err == nil)

	check("wg public key", pub == m.ClientWireGuardPublicKey)
	_, err = time.Parse("2006-01-02T15:04:05Z", m.IssuedAt)
	check("issued_at", err == nil)
	names := map[string]bool{}
	for _, e := range m.Endpoints {
		names[e.Name] = true
	}
	check("endpoint names", len(names) == len(m.Endpoints))
	check("desktop_url", m.DesktopURL == "https://"+m.SSHGateway+":8443/")
	h := sha256.Sum256([]byte("oci-hub:" + m.DeviceID))
	check("tunnel_name", m.TunnelName == "wh-"+hex.EncodeToString(h[:])[:8])
	check("ssh_alias", m.SSHAlias == "oci-hub-"+m.DeviceID)
	check("device address", m.WireGuardAddress != m.SSHGateway+"/32")
	return out
}

func knownHostsOK(data []byte, gateway string) bool {
	line, ok := strings.CutSuffix(string(data), "\n")
	parts := strings.Split(line, " ")
	if !ok || strings.ContainsAny(line, "\r\n") || len(parts) != 3 || parts[0] != gateway || parts[1] != "ssh-ed25519" {
		return false
	}
	blob, err := base64.StdEncoding.Strict().DecodeString(parts[2])
	return err == nil && len(blob) == 51 && string(blob[:19]) == "\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20"
}

func wgPublic(file []byte) (string, error) {
	if len(file) != 45 || file[44] != '\n' {
		return "", errors.New("wg.key is not 44 characters and LF")
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(string(file[:44]))
	if err != nil {
		return "", err
	}
	k, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(k.PublicKey().Bytes()), nil
}

// ---- loaded vectors ----

type loaded struct {
	vector
	zip, digest []byte
	members     []member
	files       map[string][]byte
	sig         parsedSig
	bundleKeys  keySet
	releaseKeys keySet
	schema      []byte
}

func (l *loaded) manifest() []byte { return l.files["manifest.json"] }

// signerKey is the public key of the key that made the signature, when the
// vector publishes it.
func (l *loaded) signerKey(t *testing.T) (id [8]byte, pub ed25519.PublicKey) {
	t.Helper()
	id, pub, err := parseKeyLine(l.Params["signer_public_key"])
	if err != nil {
		t.Fatal(err)
	}
	return id, pub
}

func load(t *testing.T, d tree, idx index, v vector) *loaded {
	t.Helper()
	l := &loaded{vector: v, files: map[string][]byte{}}
	l.zip = d.read(t, v.Name+"/device-bundle.zip")
	l.digest = d.read(t, v.Name+"/device-bundle.sha256")
	l.schema = read(t, "docs/contracts/bundle-v3.schema.json")
	var err error
	if l.bundleKeys, err = parseKeySet(d.read(t, idx.BundleKeySet)); err != nil {
		t.Fatal(err)
	}
	if l.releaseKeys, err = parseKeySet(d.read(t, idx.ReleaseKeySet)); err != nil {
		t.Fatal(err)
	}
	if l.members, err = readMembers(l.zip); err != nil {
		t.Fatal(err)
	}
	for _, m := range l.members {
		l.files[m.name] = m.data
	}
	if data, ok := l.files["manifest.json.minisig"]; ok {
		if l.sig, err = parseSig(data); err != nil {
			t.Fatal(err)
		}
	}
	return l
}

// layerError runs one layer.
func (l *loaded) layerError(t *testing.T, layer int) error {
	t.Helper()
	switch layer {
	case layerOuterDigest:
		return checkOuter(l.zip, l.digest)
	case layerZip:
		return checkZip(l.members)
	case layerSignature:
		return checkSignature(l.bundleKeys, l.manifest(), l.files["manifest.json.minisig"])
	case layerRawJSON:
		_, err := checkRawJSON(l.manifest())
		return err
	case layerSchema:
		return schemacheck.Validate(l.schema, l.manifest())
	case layerContent:
		if f := contentFailures(t, l.manifest(), l.files); len(f) > 0 {
			return errors.New(strings.Join(f, ", "))
		}
	}
	return nil
}

// names are the raw entry names in archive order.
func (l *loaded) names() []string {
	var out []string
	for _, m := range l.members {
		out = append(out, m.name)
	}
	return out
}

func (l *loaded) member(name string) member {
	for _, m := range l.members {
		if m.name == name {
			return m
		}
	}
	return member{}
}

func (l *loaded) decoded(t *testing.T) bundle.ManifestV3 {
	t.Helper()
	var m bundle.ManifestV3
	if err := json.Unmarshal(l.manifest(), &m); err != nil {
		t.Fatal(err)
	}
	return m
}

// want is the expectation for one vector, written from the specification's
// vector list. defect makes an observation about the specific defect.
type want struct {
	code   codes.Code
	layer  int
	defect func(t *testing.T, l *loaded) bool
}

func schemaFails(path, keyword, rawText string) func(*testing.T, *loaded) bool {
	return func(t *testing.T, l *loaded) bool {
		var e *schemacheck.Error
		return errors.As(schemacheck.Validate(l.schema, l.manifest()), &e) &&
			e.Path == path && e.Keyword == keyword && strings.Contains(string(l.manifest()), rawText)
	}
}

func contentFails(names ...string) func(*testing.T, *loaded) bool {
	return func(t *testing.T, l *loaded) bool {
		got := contentFailures(t, l.manifest(), l.files)
		if !slices.Equal(got, names) {
			t.Errorf("broken content rules = %v, want %v", got, names)
		}
		return true
	}
}

var standardNames = []string{"manifest.json", "manifest.json.minisig", "client-key", "known_hosts", "wg.key"}

var wants = map[string]want{
	"ok-base": {codes.OK, 0, func(t *testing.T, l *loaded) bool { return l.decoded(t).MTU != nil }},
	"ok-untrusted-comment": {codes.OK, 0, func(t *testing.T, l *loaded) bool {
		return l.sig.untrusted != "signature from minisign secret key" && !strings.Contains(l.sig.untrusted, fmt.Sprintf("%016X", binary.LittleEndian.Uint64(l.sig.id[:])))
	}},
	"ok-no-mtu": {codes.OK, 0, func(t *testing.T, l *loaded) bool {
		return l.decoded(t).MTU == nil && !bytes.Contains(l.manifest(), []byte(`"mtu"`))
	}},
	"ok-permission-bits-only": {codes.OK, 0, func(t *testing.T, l *loaded) bool {
		for _, m := range l.members {
			if !m.unix || m.mode != 0o600 {
				return false
			}
		}
		return true
	}},

	"outer-digest-mismatch": {codes.BundleInvalid, layerOuterDigest, func(t *testing.T, l *loaded) bool {
		h := sha256.Sum256(l.zip)
		return len(l.digest) == 65 && regexp.MustCompile(`^[0-9a-f]{64}\n$`).Match(l.digest) && hex.EncodeToString(h[:]) != string(l.digest[:64])
	}},
	"outer-digest-crlf": {codes.BundleInvalid, layerOuterDigest, func(t *testing.T, l *loaded) bool {
		h := sha256.Sum256(l.zip)
		return string(l.digest) == hex.EncodeToString(h[:])+"\r\n"
	}},

	"zip-extra-file": {codes.BundleInvalid, layerZip, func(t *testing.T, l *loaded) bool {
		return slices.Equal(l.names(), append(slices.Clone(standardNames), "README.md"))
	}},
	"zip-missing-signature": {codes.BundleInvalid, layerZip, func(t *testing.T, l *loaded) bool {
		return slices.Equal(l.names(), []string{"manifest.json", "client-key", "known_hosts", "wg.key"})
	}},
	"zip-duplicate-entry": {codes.BundleInvalid, layerZip, func(t *testing.T, l *loaded) bool {
		return slices.Equal(l.names(), []string{"manifest.json", "manifest.json.minisig", "wg.key", "known_hosts", "wg.key"})
	}},
	"zip-duplicate-entry-extra": {codes.BundleInvalid, layerZip, func(t *testing.T, l *loaded) bool {
		return slices.Equal(l.names(), append(slices.Clone(standardNames), "wg.key"))
	}},
	"zip-symlink": {codes.BundleInvalid, layerZip, func(t *testing.T, l *loaded) bool {
		m := l.member("client-key")
		return slices.Equal(l.names(), standardNames) && m.unix && m.mode&0o170000 == 0o120000
	}},
	"zip-file-too-large": {codes.BundleInvalid, layerZip, func(t *testing.T, l *loaded) bool {
		over, total := 0, 0
		for _, m := range l.members {
			total += m.size
			if m.size > 64*1024 {
				over++
			}
		}
		return over == 1 && l.member("manifest.json").size == 64*1024+1 && total <= 128*1024
	}},
	"zip-total-too-large": {codes.BundleInvalid, layerZip, func(t *testing.T, l *loaded) bool {
		total := 0
		for _, m := range l.members {
			total += m.size
			if m.size > 64*1024 {
				return false
			}
		}
		return total > 128*1024 && l.member("manifest.json").size == 64*1024 && l.member("manifest.json.minisig").size == 64*1024
	}},

	"signature-manifest-changed": {codes.BundleSignatureInvalid, layerSignature, func(t *testing.T, l *loaded) bool {
		at, err1 := strconv.Atoi(l.Params["changed_offset"])
		orig, err2 := hex.DecodeString(l.Params["original_byte_hex"])
		if err1 != nil || err2 != nil || len(orig) != 1 || at >= len(l.manifest()) {
			return false
		}
		restored := bytes.Clone(l.manifest())
		restored[at] = orig[0]
		pub := l.bundleKeys[l.sig.id]
		return !bytes.Equal(restored, l.manifest()) && !l.sig.mainOK(pub, l.manifest()) &&
			l.sig.mainOK(pub, restored) && l.sig.globalOK(pub, l.sig.trusted)
	}},
	"signature-legacy-algorithm": {codes.BundleSignatureInvalid, layerSignature, func(t *testing.T, l *loaded) bool {
		pub := l.bundleKeys[l.sig.id]
		return l.sig.alg == "Ed" && ed25519.Verify(pub, l.manifest(), l.sig.sig) && l.sig.globalOK(pub, l.sig.trusted)
	}},
	"signature-unknown-key-id": {codes.BundleSignatureInvalid, layerSignature, func(t *testing.T, l *loaded) bool {
		id, pub := l.signerKey(t)
		_, inBundle := l.bundleKeys[l.sig.id]
		_, inRelease := l.releaseKeys[l.sig.id]
		return l.sig.alg == "ED" && id == l.sig.id && !inBundle && !inRelease &&
			l.sig.mainOK(pub, l.manifest()) && l.sig.globalOK(pub, l.sig.trusted)
	}},
	"signature-key-id-of-another-key": {codes.BundleSignatureInvalid, layerSignature, func(t *testing.T, l *loaded) bool {
		id, pub := l.signerKey(t)
		known, inBundle := l.bundleKeys[l.sig.id]
		return l.sig.alg == "ED" && inBundle && id != l.sig.id && !l.sig.mainOK(known, l.manifest()) &&
			l.sig.mainOK(pub, l.manifest()) && l.sig.globalOK(pub, l.sig.trusted)
	}},
	"signature-release-key": {codes.BundleSignatureInvalid, layerSignature, func(t *testing.T, l *loaded) bool {
		pub, inRelease := l.releaseKeys[l.sig.id]
		_, inBundle := l.bundleKeys[l.sig.id]
		return l.sig.alg == "ED" && inRelease && !inBundle && l.sig.mainOK(pub, l.manifest()) && l.sig.globalOK(pub, l.sig.trusted)
	}},
	"signature-trusted-comment-changed": {codes.BundleSignatureInvalid, layerSignature, func(t *testing.T, l *loaded) bool {
		pub := l.bundleKeys[l.sig.id]
		return l.sig.mainOK(pub, l.manifest()) && !l.sig.globalOK(pub, l.sig.trusted) &&
			l.sig.globalOK(pub, l.Params["original_trusted_comment"])
	}},

	"manifest-v2": {codes.ManifestUnsupported, layerRawJSON, func(t *testing.T, l *loaded) bool {
		var top map[string]json.RawMessage
		if err := json.Unmarshal(l.manifest(), &top); err != nil {
			t.Fatal(err)
		}
		var names []string
		for n := range top {
			names = append(names, n)
		}
		// v2 is v3 without the new fields and with wireguard_endpoint.
		var want []string
		for i := range reflect.TypeFor[bundle.ManifestV3]().NumField() {
			n, _, _ := strings.Cut(reflect.TypeFor[bundle.ManifestV3]().Field(i).Tag.Get("json"), ",")
			if !slices.Contains([]string{"endpoints", "issued_at", "files_sha256", "mtu"}, n) {
				want = append(want, n)
			}
		}
		want = append(want, "wireguard_endpoint")
		slices.Sort(names)
		slices.Sort(want)
		return versionText(l.manifest()) == "2" && slices.Equal(names, want)
	}},
	"manifest-version-4": {codes.ManifestUnsupported, layerRawJSON, func(t *testing.T, l *loaded) bool {
		v3 := bytes.Replace(l.manifest(), []byte(`"schema_version": 4`), []byte(`"schema_version": 3`), 1)
		return versionText(l.manifest()) == "4" && schemacheck.Validate(l.schema, v3) == nil
	}},
	"manifest-duplicate-version-key": {codes.ManifestInvalid, layerRawJSON, func(t *testing.T, l *loaded) bool {
		dup, err := duplicateKey(l.manifest())
		at3, at2 := bytes.Index(l.manifest(), []byte(`"schema_version": 3`)), bytes.Index(l.manifest(), []byte(`"schema_version": 2`))
		return err == nil && dup == "schema_version" && at3 >= 0 && at2 > at3
	}},

	"schema-wireguard-endpoint":     {codes.ManifestInvalid, layerSchema, schemaFails("$/wireguard_endpoint", "additionalProperties", `"wireguard_endpoint"`)},
	"schema-endpoint-unknown-field": {codes.ManifestInvalid, layerSchema, schemaFails("$/endpoints/0/port", "additionalProperties", `"port": 51824`)},
	"schema-endpoints-empty":        {codes.ManifestInvalid, layerSchema, schemaFails("$/endpoints", "minItems", `"endpoints": []`)},
	"schema-host-with-port":         {codes.ManifestInvalid, layerSchema, schemaFails("$/endpoints/0/host", "pattern", `"host": "hub.example.com:51824"`)},
	"schema-host-upper-case":        {codes.ManifestInvalid, layerSchema, schemaFails("$/endpoints/0/host", "pattern", `"host": "Hub.example.com"`)},
	"schema-mtu-fraction":           {codes.ManifestInvalid, layerSchema, schemaFails("$/mtu", "type", `"mtu": 1280.0`)},

	"content-known-hosts-two-lines": {codes.BundleInvalid, layerContent, func(t *testing.T, l *loaded) bool {
		lines := strings.SplitAfter(string(l.files["known_hosts"]), "\n")
		return contentFails("known_hosts")(t, l) && len(lines) == 3 &&
			knownHostsOK([]byte(lines[0]), "192.0.2.10") && knownHostsOK([]byte(lines[1]), "192.0.2.10")
	}},
	"content-issued-at-not-a-date": {codes.ManifestInvalid, layerContent, func(t *testing.T, l *loaded) bool {
		return contentFails("issued_at")(t, l) && l.decoded(t).IssuedAt == "2026-02-30T00:00:00Z"
	}},
	"content-endpoint-name-duplicate": {codes.ManifestInvalid, layerContent, func(t *testing.T, l *loaded) bool {
		e := l.decoded(t).Endpoints
		return contentFails("endpoint names")(t, l) && e[0].Name == e[1].Name &&
			bytes.Contains(l.manifest(), []byte(`"主线路"`)) && bytes.Contains(l.manifest(), []byte(`"\u4e3b线路"`))
	}},
	"content-desktop-url":               {codes.ManifestInvalid, layerContent, contentFails("desktop_url")},
	"content-tunnel-name":               {codes.ManifestInvalid, layerContent, contentFails("tunnel_name")},
	"content-device-address-is-gateway": {codes.ManifestInvalid, layerContent, contentFails("device address")},
	"content-wg-key-mismatch":           {codes.ManifestInvalid, layerContent, contentFails("wg public key")},
	"content-replaced-client-key":       {codes.BundleInvalid, layerContent, contentFails("sha256 client-key")},
	"content-replaced-known-hosts":      {codes.BundleInvalid, layerContent, contentFails("sha256 known_hosts")},
	// The derived key differs too: the digest check must come first.
	"content-replaced-wg-key": {codes.BundleInvalid, layerContent, contentFails("sha256 wg.key", "wg public key")},
}

// onlyZipDefect names the layer 2 vectors whose only defect is in the zip
// structure: a receiver without that check would accept them.
var onlyZipDefect = []string{
	"zip-extra-file", "zip-duplicate-entry-extra", "zip-symlink", "zip-file-too-large", "zip-total-too-large",
}

func TestVectorsMatchTheirAnnotations(t *testing.T) { eachTree(t, checkVectors) }

func checkVectors(t *testing.T, d tree) {
	idx := loadIndex(t, d)
	if !strings.Contains(idx.Notice, "Test only") {
		t.Errorf("notice = %q", idx.Notice)
	}
	seen := map[string]bool{}
	for _, v := range idx.Vectors {
		if seen[v.Name] {
			t.Errorf("vector %s is listed twice", v.Name)
		}
		seen[v.Name] = true
		w, ok := wants[v.Name]
		if !ok {
			t.Errorf("vector %s is not in the specification's list", v.Name)
			continue
		}
		t.Run(v.Name, func(t *testing.T) {
			if v.Code != w.code || v.Layer != w.layer || v.LayerName != layerNames[w.layer] || v.Description == "" {
				t.Errorf("annotated %s at layer %d %q, want %s at layer %d", v.Code, v.Layer, v.LayerName, w.code, w.layer)
			}
			l := load(t, d, idx, v)
			last := w.layer
			if w.layer == layerNone {
				last = layerContent + 1
			}
			for layer := layerOuterDigest; layer < last; layer++ {
				if err := l.layerError(t, layer); err != nil {
					t.Errorf("layer %d fails before the annotated layer: %v", layer, err)
				}
			}
			if w.layer != layerNone && l.layerError(t, w.layer) == nil {
				t.Errorf("layer %d passes", w.layer)
			}
			if w.layer == layerRawJSON {
				if code, _ := checkRawJSON(l.manifest()); code != w.code {
					t.Errorf("layer 4 gives %s, want %s", code, w.code)
				}
			}
			if w.layer == layerOuterDigest {
				// The digest file is the only defect.
				for layer := layerZip; layer <= layerContent; layer++ {
					if err := l.layerError(t, layer); err != nil {
						t.Errorf("layer %d: %v", layer, err)
					}
				}
			}
			if slices.Contains(onlyZipDefect, v.Name) {
				for layer := layerSignature; layer <= layerContent; layer++ {
					if err := l.layerError(t, layer); err != nil {
						t.Errorf("layer %d: %v", layer, err)
					}
				}
			}
			if key, err := base64.StdEncoding.DecodeString(strings.TrimSuffix(string(l.files["wg.key"]), "\n")); err != nil ||
				len(key) != 32 || key[0]&7 != 0 || key[31]&0xc0 != 0x40 {
				t.Error("wg.key is not a clamped X25519 key")
			}
			r, err := zip.NewReader(bytes.NewReader(l.zip), int64(len(l.zip)))
			if err != nil {
				t.Fatal(err)
			}
			for _, f := range r.File {
				if f.Method != zip.Deflate {
					t.Errorf("%s is not compressed with DEFLATE", f.Name)
				}
			}
			if !w.defect(t, l) {
				t.Error("the annotated property is not observable in the vector")
			}
			if w.code == codes.OK {
				input := append(bytes.Clone(l.sig.sig), l.sig.trusted...)
				if v.GlobalInputHex != hex.EncodeToString(input) {
					t.Errorf("global_signature_input_hex = %s, want %x", v.GlobalInputHex, input)
				}
			} else if v.GlobalInputHex != "" {
				t.Error("a negative vector records a global signature input")
			}
		})
	}
	for name := range wants {
		if !seen[name] {
			t.Errorf("vector %s is missing", name)
		}
	}
}

// TestVectorDirectoryHoldsExactlyTheIndexedFiles catches stale files.
func TestVectorDirectoryHoldsExactlyTheIndexedFiles(t *testing.T) { eachTree(t, checkFileList) }

func checkFileList(t *testing.T, d tree) {
	idx := loadIndex(t, d)
	want := []string{"README.md", "vectors.json", idx.BundleKeySet, idx.ReleaseKeySet}
	for _, v := range idx.Vectors {
		want = append(want, v.Name+"/device-bundle.sha256", v.Name+"/device-bundle.zip")
	}
	var got []string
	root := string(d)
	err := filepath.WalkDir(root, func(p string, e os.DirEntry, err error) error {
		if err != nil || e.IsDir() || e.Name() == ".DS_Store" {
			return err
		}
		rel, err := filepath.Rel(root, p)
		got = append(got, filepath.ToSlash(rel))
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(want)
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Errorf("files = %v\nwant %v", got, want)
	}
	if string(d.read(t, "README.md")) != readme || !strings.Contains(readme, "Test only") {
		t.Error("README.md is not the generator's, or does not say the vectors are for tests only")
	}
}

func TestKeySetsAreDisjoint(t *testing.T) { eachTree(t, checkKeySets) }

func checkKeySets(t *testing.T, d tree) {
	idx := loadIndex(t, d)
	bundleKeys, err := parseKeySet(d.read(t, idx.BundleKeySet))
	if err != nil {
		t.Fatal(err)
	}
	releaseKeys, err := parseKeySet(d.read(t, idx.ReleaseKeySet))
	if err != nil {
		t.Fatal(err)
	}
	if len(bundleKeys) != 2 || len(releaseKeys) != 1 {
		t.Errorf("%d bundle keys and %d release keys, want 2 and 1", len(bundleKeys), len(releaseKeys))
	}
	for id, pub := range releaseKeys {
		for id2, pub2 := range bundleKeys {
			if id == id2 || bytes.Equal(pub, pub2) {
				t.Error("a key is in both sets")
			}
		}
	}
}

// structure is what two generator runs must have in common: the file set and
// the annotations without random values.
func structure(t *testing.T, outs []output) ([]string, index) {
	t.Helper()
	var files []string
	var idx index
	for _, o := range outs {
		files = append(files, o.Path)
		if path.Base(o.Path) == "vectors.json" {
			if err := json.Unmarshal(o.Data, &idx); err != nil {
				t.Fatal(err)
			}
		}
	}
	slices.Sort(files)
	for i := range idx.Vectors {
		idx.Vectors[i].GlobalInputHex = ""
		for k := range idx.Vectors[i].Params {
			idx.Vectors[i].Params[k] = ""
		}
	}
	return files, idx
}

func TestTwoRunsHaveTheSameStructureAndDifferentKeys(t *testing.T) {
	first, err := generate()
	if err != nil {
		t.Fatal(err)
	}
	second, err := generate()
	if err != nil {
		t.Fatal(err)
	}
	files1, idx1 := structure(t, first)
	files2, idx2 := structure(t, second)
	if !slices.Equal(files1, files2) || !reflect.DeepEqual(idx1, idx2) {
		t.Error("two runs differ in structure")
	}
	// And the same as the committed set.
	committed, err := json.Marshal(loadIndex(t, tree(repoPath(t, vectorDir))))
	if err != nil {
		t.Fatal(err)
	}
	if _, idx := structure(t, []output{{Path: "vectors.json", Data: committed}}); !reflect.DeepEqual(idx, idx1) {
		t.Error("the committed vectors differ from the generator; run \"make vectors\" and commit the result")
	}
	for i, o := range first {
		random := strings.HasSuffix(o.Path, ".pub") || strings.HasSuffix(o.Path, ".zip")
		if same := bytes.Equal(o.Data, second[i].Data); random && same {
			t.Errorf("%s is the same in two runs", o.Path)
		}
	}
}

func TestWriteReplacesTheDirectory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "testdata", "v")
	if err := write(dir, []output{{Path: "a/old", Data: []byte("x")}}); err != nil {
		t.Fatal(err)
	}
	if err := write(dir, []output{{Path: "b/new", Data: []byte("y")}}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "a")); !os.IsNotExist(err) {
		t.Errorf("stale file survived: %v", err)
	}
	if data, err := os.ReadFile(filepath.Join(dir, "b", "new")); err != nil || string(data) != "y" {
		t.Errorf("new file = %q, %v", data, err)
	}
	if list, _ := os.ReadDir(filepath.Dir(dir)); len(list) != 1 {
		t.Errorf("temporary directories left behind: %v", list)
	}
}

// TestSigningDocumentSample verifies the worked example in signing.md.
func TestSigningDocumentSample(t *testing.T) {
	blocks := map[string]string{}
	re := regexp.MustCompile("(?s)<!-- sample:([a-z-]+) -->\n```text\n(.*?)```\n")
	for _, m := range re.FindAllStringSubmatch(string(read(t, "docs/contracts/signing.md")), -1) {
		blocks[m[1]] = m[2]
	}
	set, err := parseKeySet([]byte(blocks["public-key"]))
	if err != nil {
		t.Fatal(err)
	}
	message := strings.TrimSuffix(blocks["message"], "\n")
	if err := checkSignature(set, []byte(message), []byte(blocks["signature"])); err != nil {
		t.Errorf("sample signature: %v", err)
	}
	p, err := parseSig([]byte(blocks["signature"]))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(blocks["global-input"]); got != hex.EncodeToString(append(bytes.Clone(p.sig), p.trusted...)) {
		t.Errorf("sample global input = %s", got)
	}
}

func TestKeyIDDisplay(t *testing.T) {
	s := signer{id: [8]byte{0xEF, 0xCD, 0xAB, 0x89, 0x67, 0x45, 0x23, 0x01}}
	if s.keyID() != "0123456789ABCDEF" {
		t.Errorf("keyID = %s", s.keyID())
	}
}
