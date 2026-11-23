package bundle

import (
	"archive/zip"
	"bytes"
	"compress/flate"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/blake2b"
	"golang.org/x/crypto/ssh"

	"github.com/blue126/remotecc-client/internal/core/codes"
	"github.com/blue126/remotecc-client/internal/core/trust"
)

// ---- published vectors ----

const vectorDir = "../../../docs/contracts/testdata/bundle-v3"

type vector struct {
	Name  string     `json:"name"`
	Code  codes.Code `json:"code"`
	Layer Layer      `json:"layer"`

	zip, digest []byte
}

func readFile(t testing.TB, elem ...string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(elem...))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func vectors(t testing.TB) []vector {
	t.Helper()
	var idx struct{ Vectors []vector }
	if err := json.Unmarshal(readFile(t, vectorDir, "vectors.json"), &idx); err != nil {
		t.Fatal(err)
	}
	if len(idx.Vectors) != 38 {
		t.Fatalf("%d vectors, want 38", len(idx.Vectors))
	}
	for i := range idx.Vectors {
		v := &idx.Vectors[i]
		v.zip = readFile(t, vectorDir, v.Name, OuterZipName)
		v.digest = readFile(t, vectorDir, v.Name, OuterDigestName)
	}
	return idx.Vectors
}

func vectorNamed(t testing.TB, name string) vector {
	t.Helper()
	for _, v := range vectors(t) {
		if v.Name == name {
			return v
		}
	}
	t.Fatalf("no vector %s", name)
	return vector{}
}

// vectorKeys reads a published key set: two-line key files one after
// another.
func vectorKeys(t testing.TB, file string) trust.BundleKeys {
	t.Helper()
	lines := strings.SplitAfter(string(readFile(t, vectorDir, file)), "\n")
	var keys []trust.PublicKey
	for i := 0; i+1 < len(lines); i += 2 {
		k, err := trust.ParsePublicKey([]byte(lines[i] + lines[i+1]))
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, k)
	}
	set, err := trust.NewBundleKeys(keys...)
	if err != nil || len(keys) == 0 {
		t.Fatalf("%s: %d keys, %v", file, len(keys), err)
	}
	return set
}

// ---- signing ----

type signer struct {
	id   [8]byte
	priv ed25519.PrivateKey
}

// newSigner derives a throwaway signing key from n.
func newSigner(n byte) signer {
	return signer{[8]byte{n, 1}, ed25519.NewKeyFromSeed(bytes.Repeat([]byte{n}, ed25519.SeedSize))}
}

var signerA, signerB = newSigner(1), newSigner(2)

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

// sign writes a signature file that names key id.
func (s signer) sign(message []byte, id [8]byte, trusted string) []byte {
	digest := blake2b.Sum512(message)
	sig := ed25519.Sign(s.priv, digest[:])
	global := ed25519.Sign(s.priv, append(bytes.Clone(sig), trusted...))
	return []byte("untrusted comment: t\n" + b64(slices.Concat([]byte("ED"), id[:], sig)) + "\n" +
		"trusted comment: " + trusted + "\n" + b64(global) + "\n")
}

func keySet(t testing.TB, signers ...signer) trust.BundleKeys {
	t.Helper()
	var keys []trust.PublicKey
	for _, s := range signers {
		raw := slices.Concat([]byte("Ed"), s.id[:], s.priv.Public().(ed25519.PublicKey))
		k, err := trust.ParsePublicKey([]byte("untrusted comment: t\n" + b64(raw) + "\n"))
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, k)
	}
	set, err := trust.NewBundleKeys(keys...)
	if err != nil {
		t.Fatal(err)
	}
	return set
}

// ---- bundles under construction ----

// entry is one raw zip entry. The headers say what the fields say, whether
// or not it is true of the data.
type entry struct {
	name       string
	data       []byte
	method     uint16
	descriptor bool
	flags      uint16
	creator    uint16
	attrs      uint32
	crc        *uint32
	size       *uint64
}

func plain(name string, data []byte) entry {
	return entry{name: name, data: data, method: zip.Deflate, creator: creatorUnix, attrs: 0o100600 << 16}
}

func zipOf(t testing.TB, list []entry, comment string) []byte {
	t.Helper()
	var out bytes.Buffer
	w := zip.NewWriter(&out)
	for _, e := range list {
		body := e.data
		if e.method == zip.Deflate {
			var b bytes.Buffer
			fw, err := flate.NewWriter(&b, flate.BestCompression)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := fw.Write(e.data); err != nil {
				t.Fatal(err)
			}
			if err := fw.Close(); err != nil {
				t.Fatal(err)
			}
			body = b.Bytes()
		}
		h := &zip.FileHeader{
			Name: e.name, Method: e.method, Flags: e.flags, CreatorVersion: e.creator << 8, ExternalAttrs: e.attrs,
			CRC32: crc32.ChecksumIEEE(e.data), CompressedSize64: uint64(len(body)), UncompressedSize64: uint64(len(e.data)),
		}
		if e.descriptor {
			h.Flags |= 1 << 3
		}
		if e.crc != nil {
			h.CRC32 = *e.crc
		}
		if e.size != nil {
			h.UncompressedSize64 = *e.size
		}
		f, err := w.CreateRaw(h)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write(body); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.SetComment(comment); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

// draft is a bundle under construction. The edits run in field order; nil
// ones are skipped.
type draft struct {
	m     ManifestV3
	files map[string][]byte
	// keepDigests leaves files_sha256 as it is in m.
	keepDigests bool
	editRaw     func(raw string) string
	sign        func(raw []byte) []byte
	editEntries func(list []entry) []entry
	comment     string
	editZip     func(data []byte) []byte
	editDigest  func(line string) string
}

const (
	testGateway = "192.0.2.10"
	testDevice  = "demo"
)

// baseWG and baseSSH are the throwaway private keys of the base bundle.
var (
	baseWG  = bytes.Repeat([]byte{0x48}, 32)
	baseSSH = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x5a}, ed25519.SeedSize))
)

func wgPublicOf(t testing.TB, raw []byte) string {
	t.Helper()
	k, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		t.Fatal(err)
	}
	return b64(k.PublicKey().Bytes())
}

func sshKeyFile(t testing.TB, key any, passphrase string) []byte {
	t.Helper()
	var block *pem.Block
	var err error
	if passphrase == "" {
		block, err = ssh.MarshalPrivateKey(key, "")
	} else {
		block, err = ssh.MarshalPrivateKeyWithPassphrase(key, "", []byte(passphrase))
	}
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(block)
}

// hostKeyBlob is an SSH public key blob.
func hostKeyBlob(kind string, pub []byte) []byte {
	var b []byte
	for _, f := range [][]byte{[]byte(kind), pub} {
		b = append(binary.BigEndian.AppendUint32(b, uint32(len(f))), f...)
	}
	return b
}

func knownHostsLine(host string) string {
	return host + " ssh-ed25519 " + b64(hostKeyBlob("ssh-ed25519", bytes.Repeat([]byte{7}, 32))) + "\n"
}

func newDraft(t testing.TB) *draft {
	t.Helper()
	mtu := 1420
	return &draft{
		m: ManifestV3{
			SchemaVersion: SchemaVersion, ToolVersion: "3.0.0", Profile: "oci-hub", DeviceID: testDevice,
			VMHostname: "oci-hub-vm1", SSHUser: "employee", SSHAlias: SSHAliasPrefix + testDevice,
			SSHGateway: testGateway, AccessMode: "mosh", MoshPorts: "60000:61000",
			WireGuardAddress: "198.51.100.20/32", TunnelName: TunnelName(testDevice),
			WireGuardPublicKey:       b64(bytes.Repeat([]byte{9}, 32)),
			ClientWireGuardPublicKey: wgPublicOf(t, baseWG),
			DesktopURL:               "https://" + testGateway + ":8443/",
			TLSCertificateSHA256:     strings.Repeat("0a", 32),
			Endpoints:                []Endpoint{{"主线路", "hub.example.com"}, {"备用线路", "203.0.113.30"}},
			IssuedAt:                 "2026-11-20T08:00:00Z",
			MTU:                      &mtu,
		},
		files: map[string][]byte{
			FileClientKey:  sshKeyFile(t, baseSSH, ""),
			FileKnownHosts: []byte(knownHostsLine(testGateway)),
			FileWGKey:      []byte(b64(baseWG) + "\n"),
		},
	}
}

func sha(data []byte) string {
	s := sha256.Sum256(data)
	return hex.EncodeToString(s[:])
}

func encodeManifest(t testing.TB, m any) string {
	t.Helper()
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(m); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// manifest returns the manifest text before signing.
func (d *draft) manifest(t testing.TB) string {
	t.Helper()
	if !d.keepDigests {
		d.m.FilesSHA256 = FilesSHA256{
			ClientKey: sha(d.files[FileClientKey]), KnownHosts: sha(d.files[FileKnownHosts]), WGKey: sha(d.files[FileWGKey]),
		}
	}
	raw := encodeManifest(t, d.m)
	if d.editRaw != nil {
		edited := d.editRaw(raw)
		if edited == raw {
			t.Fatal("editRaw changed nothing")
		}
		raw = edited
	}
	return raw
}

func (d *draft) build(t testing.TB) (zipData, digest []byte) {
	t.Helper()
	raw := []byte(d.manifest(t))
	sign := d.sign
	if sign == nil {
		sign = func(raw []byte) []byte { return signerA.sign(raw, signerA.id, "test") }
	}
	list := []entry{
		plain(FileManifest, raw), plain(FileSignature, sign(raw)), plain(FileClientKey, d.files[FileClientKey]),
		plain(FileKnownHosts, d.files[FileKnownHosts]), plain(FileWGKey, d.files[FileWGKey]),
	}
	if d.editEntries != nil {
		list = d.editEntries(list)
	}
	zipData = zipOf(t, list, d.comment)
	if d.editZip != nil {
		zipData = d.editZip(zipData)
	}
	line := sha(zipData) + "\n"
	if d.editDigest != nil {
		line = d.editDigest(line)
	}
	return zipData, []byte(line)
}

func (d *draft) open(t testing.TB, keys ...signer) (*Bundle, error) {
	t.Helper()
	if keys == nil {
		keys = []signer{signerA}
	}
	z, dg := d.build(t)
	return Open(z, dg, keySet(t, keys...))
}

// ---- expectations ----

// marker stands in tests for bundle content that must not reach an error.
const marker = "zzmarker"

// fixedReasons are the only values of Error.Reason.
var fixedReasons = []string{
	// layers 1 to 3
	"larger than the limit", "not the sha256 of the zip",
	"not a readable zip", "an entry that is not an inner file", "more than one entry", "missing",
	"encrypted", "unsupported compression method", "not a regular file",
	"cannot be decompressed", "decompressed size over the limit", "CRC mismatch",
	"signature is not valid",
	// layers 4 and 5
	"not strict JSON", "not a JSON object", "data after the JSON object", "unsupported version",
	"not a string", "not an integer", "not an array", "not an object",
	"out of range", "wrong number of items", "unknown field", "not the required value", "wrong format", "too long",
	// layer 6
	"does not match files_sha256", "not one ssh-ed25519 line for ssh_gateway", "not a WireGuard private key",
	"not an unencrypted OpenSSH ed25519 private key", "not a real date and time", "wrong length or characters",
	"not unique", "numeric last label outside an IPv4 address", "not derived from device_id",
	"not derived from ssh_gateway", "not usable as a device address", "does not belong to wg.key",
}

// contractNames are the only values of Error.Where.
func contractNames() map[string]bool {
	names := map[string]bool{OuterZipName: true, OuterDigestName: true}
	for _, n := range InnerFileNames() {
		names[n] = true
	}
	prefix := map[string]string{"ManifestV3": "", "Endpoint": "endpoints.", "FilesSHA256": "files_sha256."}
	for _, c := range Constraints() {
		names[prefix[c.Object]+c.Field] = true
	}
	return names
}

// expect checks the outcome of Open and, for a rejection, the error itself.
// Layer 0 is acceptance.
func expect(t *testing.T, b *Bundle, err error, layer Layer, code codes.Code) {
	t.Helper()
	if layer == 0 {
		if err != nil || b == nil {
			t.Errorf("rejected: %v", err)
		}
		return
	}
	if b != nil {
		t.Error("a rejected bundle is not nil")
	}
	var e *Error
	if !errors.As(err, &e) {
		t.Fatalf("error = %v (%T), want *Error", err, err)
	}
	if e.Layer != layer || e.Code != code {
		t.Errorf("layer %d code %s, want layer %d code %s (%v)", e.Layer, e.Code, layer, code, e)
	}
	if !contractNames()[e.Where] {
		t.Errorf("Where = %q is not a contract name", e.Where)
	}
	if !slices.Contains(fixedReasons, e.Reason) || e.Error() != "device bundle: "+e.Layer.String()+": "+e.Where+": "+e.Reason {
		t.Errorf("error text %q is not fixed", e.Error())
	}
	if errors.Unwrap(err) != nil {
		t.Errorf("wraps %v", errors.Unwrap(err))
	}
}

// ruleCase is one rule with the outcome of a bundle that has the edit.
type ruleCase struct {
	name  string
	layer Layer
	code  codes.Code
	edit  func(d *draft)
}

func runCases(t *testing.T, cases []ruleCase) {
	t.Helper()
	runCasesAt(t, "", cases)
}

// runCasesAt also requires every rejection to name where.
func runCasesAt(t *testing.T, where string, cases []ruleCase) {
	t.Helper()
	seen := map[string]bool{}
	for _, tc := range cases {
		if seen[tc.name] {
			t.Fatalf("duplicate case %s", tc.name)
		}
		seen[tc.name] = true
		t.Run(tc.name, func(t *testing.T) {
			d := newDraft(t)
			tc.edit(d)
			b, err := d.open(t)
			expect(t, b, err, tc.layer, tc.code)
			if e, ok := err.(*Error); ok && where != "" && e.Where != where {
				t.Errorf("Where = %s, want %s", e.Where, where)
			}
		})
	}
}

// replace returns an edit that replaces the only occurrence of old.
func replace(t testing.TB, old, with string) func(string) string {
	return func(raw string) string {
		t.Helper()
		if n := strings.Count(raw, old); n != 1 {
			t.Fatalf("manifest holds %q %d times, want once", old, n)
		}
		return strings.Replace(raw, old, with, 1)
	}
}

// countingReader counts what it hands out and whether it reported its end.
type countingReader struct {
	r     io.Reader
	n     int
	ended bool
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += n
	c.ended = c.ended || err == io.EOF
	return n, err
}

func (c *countingReader) Close() error { return nil }
