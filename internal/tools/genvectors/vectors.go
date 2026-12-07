package main

import (
	"archive/zip"
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io/fs"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/blue126/remotecc-client/internal/core/bundle"
	"github.com/blue126/remotecc-client/internal/core/codes"
)

// Validation layers; the first one that fails decides the result code.
const (
	layerNone = iota
	layerOuterDigest
	layerZip
	layerSignature
	layerRawJSON
	layerSchema
	layerContent
)

var layerNames = []string{
	"", "outer-digest", "zip-structure", "signature", "raw-json", "schema", "content",
}

// Values of the base manifest; addresses are documentation-reserved.
const (
	gateway          = "192.0.2.10"
	otherGateway     = "192.0.2.11"
	deviceAddress    = "198.51.100.20"
	deviceID         = "demo"
	endpointHost     = "hub.example.com"
	untrustedComment = "signature from minisign secret key"
	trustedComment   = "timestamp:1795161600\tfile:manifest.json\thashed"
	v2Endpoint       = "hub.example.net:51824"
)

// vector is one entry of vectors.json.
type vector struct {
	Name        string     `json:"name"`
	Description string     `json:"description"`
	Code        codes.Code `json:"code"`
	// Layer is the first failing layer, 0 for a bundle that passes.
	Layer     int    `json:"layer"`
	LayerName string `json:"layer_name,omitempty"`
	// GlobalInputHex is the exact message of the global signature.
	GlobalInputHex string `json:"global_signature_input_hex,omitempty"`
	// Params carry public facts that make the defect observable.
	Params map[string]string `json:"params,omitempty"`
}

// index is vectors.json.
type index struct {
	Notice        string   `json:"notice"`
	BundleKeySet  string   `json:"bundle_keyset"`
	ReleaseKeySet string   `json:"release_keyset"`
	Vectors       []vector `json:"vectors"`
}

// output is one file relative to the vector directory.
type output struct {
	Path string
	Data []byte
}

// entry is one raw zip entry.
type entry struct {
	name string
	data []byte
	mode fs.FileMode
	// bare writes permission bits only, without a file type, as Python's
	// zipfile.writestr does.
	bare bool
}

// draft is a bundle under construction. build applies, in order: manifest
// encoding with files_sha256 computed from files, editRaw, signing,
// editSigned, editEntries, zipping and editDigest.
type draft struct {
	manifest bundle.ManifestV3
	files    map[string][]byte

	// rawManifest replaces the encoded manifest when not nil.
	rawManifest []byte
	// editRaw edits the manifest text before it is signed.
	editRaw func(raw string) (string, error)
	// sign replaces signing with the test device bundle key.
	sign func(raw []byte) signature
	// editSigned edits the bundle after signing.
	editSigned func(b *signed) error
	// editEntries edits the zip entries.
	editEntries func(list []entry) []entry
	// editDigest edits the content of device-bundle.sha256.
	editDigest func(line string) string
	params     map[string]string
}

// signed is a signed bundle before zipping.
type signed struct {
	manifest []byte
	sig      signature
	files    map[string][]byte
	params   map[string]string
}

// set is the key material of one generator run. Signing keys never leave it.
type set struct {
	bundleKey, spareKey, releaseKey, foreignKey signer

	manifest bundle.ManifestV3
	files    map[string][]byte
	// other holds well-formed alternatives to the inner files.
	other map[string][]byte
}

func newSet() (*set, error) {
	s := &set{}
	for _, k := range []*signer{&s.bundleKey, &s.spareKey, &s.releaseKey, &s.foreignKey} {
		var err error
		if *k, err = newSigner(); err != nil {
			return nil, err
		}
	}
	var clientPub, hubPub string
	var err error
	if s.files, clientPub, err = newDeviceFiles(); err != nil {
		return nil, err
	}
	if s.other, _, err = newDeviceFiles(); err != nil {
		return nil, err
	}
	if _, hubPub, err = newWGKey(); err != nil {
		return nil, err
	}
	var leaf [32]byte
	if _, err := rand.Read(leaf[:]); err != nil {
		return nil, err
	}
	mtu := 1420
	s.manifest = bundle.ManifestV3{
		SchemaVersion:            bundle.SchemaVersion,
		ToolVersion:              "3.0.0",
		Profile:                  "oci-hub",
		DeviceID:                 deviceID,
		VMHostname:               "oci-hub-demo",
		SSHUser:                  "employee",
		SSHAlias:                 bundle.SSHAliasPrefix + deviceID,
		SSHGateway:               gateway,
		AccessMode:               "mosh",
		MoshPorts:                "60000:61000",
		WireGuardAddress:         deviceAddress + "/32",
		TunnelName:               bundle.TunnelName(deviceID),
		WireGuardPublicKey:       hubPub,
		ClientWireGuardPublicKey: clientPub,
		DesktopURL:               "https://" + gateway + ":8443/",
		TLSCertificateSHA256:     hex.EncodeToString(leaf[:]),
		Endpoints: []bundle.Endpoint{
			{Name: "主线路", Host: endpointHost},
			{Name: "备用线路", Host: "203.0.113.30"},
		},
		IssuedAt: "2026-11-20T08:00:00Z",
		MTU:      &mtu,
	}
	return s, nil
}

// newWGKey returns a WireGuard private key file and its public key. The
// private key is clamped, as "wg genkey" writes it.
func newWGKey() (file []byte, pub string, err error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return nil, "", err
	}
	raw[0] &= 248
	raw[31] = raw[31]&127 | 64
	k, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return nil, "", err
	}
	b64 := base64.StdEncoding.EncodeToString
	return []byte(b64(raw) + "\n"), b64(k.PublicKey().Bytes()), nil
}

// newDeviceFiles returns wg.key, client-key and known_hosts of a throwaway
// device, and the public key of wg.key.
func newDeviceFiles() (files map[string][]byte, wgPub string, err error) {
	wg, wgPub, err := newWGKey()
	if err != nil {
		return nil, "", err
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, "", err
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		return nil, "", err
	}
	hostPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, "", err
	}
	return map[string][]byte{
		bundle.FileWGKey:      wg,
		bundle.FileClientKey:  pem.EncodeToMemory(block),
		bundle.FileKnownHosts: []byte(gateway + " ssh-ed25519 " + base64.StdEncoding.EncodeToString(sshBlob(hostPub)) + "\n"),
	}, wgPub, nil
}

// sshBlob is the SSH wire encoding of an ed25519 public key.
func sshBlob(pub ed25519.PublicKey) []byte {
	var b []byte
	for _, f := range [][]byte{[]byte("ssh-ed25519"), pub} {
		b = binary.BigEndian.AppendUint32(b, uint32(len(f)))
		b = append(b, f...)
	}
	return b
}

func cloneFiles(files map[string][]byte) map[string][]byte {
	out := map[string][]byte{}
	for n, d := range files {
		out[n] = bytes.Clone(d)
	}
	return out
}

// draft returns a fresh copy of the base bundle.
func (s *set) draft() *draft {
	m := s.manifest
	m.Endpoints = append([]bundle.Endpoint{}, m.Endpoints...)
	if m.MTU != nil {
		mtu := *m.MTU
		m.MTU = &mtu
	}
	return &draft{manifest: m, files: cloneFiles(s.files), params: map[string]string{}}
}

// signBase signs with the test device bundle key and the default comments.
func (s *set) signBase(raw []byte) signature {
	return s.bundleKey.sign(raw, algPrehashed, s.bundleKey.id, untrustedComment, trustedComment)
}

func encodeManifest(m any) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(m); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

func sum(data []byte) string {
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:])
}

// build turns a draft into the two outer files and fills in the vector.
func (s *set) build(v *vector, d *draft) ([]output, error) {
	d.manifest.FilesSHA256 = bundle.FilesSHA256{
		ClientKey:  sum(d.files[bundle.FileClientKey]),
		KnownHosts: sum(d.files[bundle.FileKnownHosts]),
		WGKey:      sum(d.files[bundle.FileWGKey]),
	}
	raw := d.rawManifest
	if raw == nil {
		var err error
		if raw, err = encodeManifest(d.manifest); err != nil {
			return nil, err
		}
	}
	if d.editRaw != nil {
		text, err := d.editRaw(string(raw))
		if err != nil {
			return nil, err
		}
		raw = []byte(text)
	}
	sign := s.signBase
	if d.sign != nil {
		sign = d.sign
	}
	b := &signed{manifest: raw, sig: sign(raw), files: d.files, params: d.params}
	if d.editSigned != nil {
		if err := d.editSigned(b); err != nil {
			return nil, err
		}
	}
	if v.Code == codes.OK {
		v.GlobalInputHex = hex.EncodeToString(b.sig.globalInput())
	}
	if len(b.params) > 0 {
		v.Params = b.params
	}

	list := []entry{
		{name: bundle.FileManifest, data: b.manifest},
		{name: bundle.FileSignature, data: b.sig.encode()},
		{name: bundle.FileClientKey, data: b.files[bundle.FileClientKey]},
		{name: bundle.FileKnownHosts, data: b.files[bundle.FileKnownHosts]},
		{name: bundle.FileWGKey, data: b.files[bundle.FileWGKey]},
	}
	if d.editEntries != nil {
		list = d.editEntries(list)
	}
	zipped, err := zipEntries(list)
	if err != nil {
		return nil, err
	}
	digest := sum(zipped) + "\n"
	if d.editDigest != nil {
		digest = d.editDigest(digest)
	}
	return []output{
		{Path: v.Name + "/" + bundle.OuterZipName, Data: zipped},
		{Path: v.Name + "/" + bundle.OuterDigestName, Data: []byte(digest)},
	}, nil
}

func zipEntries(list []entry) ([]byte, error) {
	const creatorUnix = 3 << 8
	epoch := time.Date(1980, 1, 1, 0, 0, 0, 0, time.UTC)
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	for _, e := range list {
		h := &zip.FileHeader{Name: e.name, Method: zip.Deflate, Modified: epoch}
		mode := e.mode
		if mode == 0 {
			mode = 0o600
		}
		h.SetMode(mode)
		if e.bare {
			h.CreatorVersion = creatorUnix
			h.ExternalAttrs = uint32(mode.Perm()) << 16
		}
		f, err := w.CreateHeader(h)
		if err != nil {
			return nil, err
		}
		if _, err := f.Write(e.data); err != nil {
			return nil, err
		}
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// replaceOnce returns an edit that replaces the only occurrence of old.
func replaceOnce(old, with string) func(string) (string, error) {
	return func(raw string) (string, error) {
		if n := strings.Count(raw, old); n != 1 {
			return "", fmt.Errorf("manifest holds %q %d times, want once", old, n)
		}
		return strings.Replace(raw, old, with, 1), nil
	}
}

// padTo returns an edit that grows the manifest to size with line feeds.
func padTo(size int) func(string) (string, error) {
	return func(raw string) (string, error) {
		return raw + strings.Repeat("\n", size-len(raw)), nil
	}
}

// definition is one vector and how to make it from the base bundle.
type definition struct {
	name, description string
	code              codes.Code
	layer             int
	make              func(d *draft)
}

func (s *set) definitions() []definition {
	defs := []definition{
		// Accepted bundles.
		{"ok-base", "Basic positive device bundle", codes.OK, layerNone, func(*draft) {}},
		{"ok-untrusted-comment", "The untrusted comment is changed to something else (naming another key id); nothing else changes", codes.OK, layerNone, func(d *draft) {
			d.editSigned = func(b *signed) error {
				b.sig.untrusted = "edited after signing, key 0123456789ABCDEF"
				return nil
			}
		}},
		{"ok-no-mtu", "The optional field mtu is omitted", codes.OK, layerNone, func(d *draft) { d.manifest.MTU = nil }},
		{"ok-permission-bits-only", "The entries' external attributes have permission bits only, no file type bits (the layout of Python zipfile.writestr)", codes.OK, layerNone, func(d *draft) {
			d.editEntries = func(list []entry) []entry {
				for i := range list {
					list[i].bare = true
				}
				return list
			}
		}},

		// Layer 1.
		{"outer-digest-mismatch", "device-bundle.sha256 is well-formed but does not match the zip bytes", codes.BundleInvalid, layerOuterDigest, func(d *draft) {
			d.editDigest = func(line string) string { return sum([]byte(line)) + "\n" }
		}},
		{"outer-digest-crlf", "The digest in device-bundle.sha256 is correct, but it ends with CRLF", codes.BundleInvalid, layerOuterDigest, func(d *draft) {
			d.editDigest = func(line string) string { return strings.TrimSuffix(line, "\n") + "\r\n" }
		}},

		// Layer 2.
		{"zip-extra-file", "One extra inner file, README.md", codes.BundleInvalid, layerZip, func(d *draft) {
			d.editEntries = func(list []entry) []entry {
				return append(list, entry{name: "README.md", data: []byte("extra\n")})
			}
		}},
		{"zip-missing-signature", "The inner manifest.json.minisig is missing", codes.BundleInvalid, layerZip, func(d *draft) {
			d.editEntries = func(list []entry) []entry { return append(list[:1:1], list[2:]...) }
		}},
		{"zip-duplicate-entry", "Still 5 entries, but client-key is replaced by a second wg.key", codes.BundleInvalid, layerZip, func(d *draft) {
			d.editEntries = func(list []entry) []entry {
				list[2] = list[4]
				return list
			}
		}},
		{"zip-duplicate-entry-extra", "All 5 entries present, plus a second wg.key", codes.BundleInvalid, layerZip, func(d *draft) {
			d.editEntries = func(list []entry) []entry { return append(list, list[4]) }
		}},
		{"zip-symlink", "The client-key entry is of type symbolic link; its content is still the real private key bytes", codes.BundleInvalid, layerZip, func(d *draft) {
			d.editEntries = func(list []entry) []entry {
				list[2].mode = fs.ModeSymlink | 0o777
				return list
			}
		}},
		{"zip-file-too-large", "manifest.json is 64 KiB plus 1 byte uncompressed (padded with LF before signing)", codes.BundleInvalid, layerZip, func(d *draft) {
			d.editRaw = padTo(bundle.MaxFileSize + 1)
		}},
		{"zip-total-too-large", "No file exceeds 64 KiB, but the uncompressed total exceeds 128 KiB (manifest.json padded with LF, a very long trusted comment)", codes.BundleInvalid, layerZip, func(d *draft) {
			d.editRaw = padTo(bundle.MaxFileSize)
			d.sign = func(raw []byte) signature {
				short := len(s.signBase(raw).encode())
				trusted := trustedComment + strings.Repeat("x", bundle.MaxFileSize-short)
				return s.bundleKey.sign(raw, algPrehashed, s.bundleKey.id, untrustedComment, trusted)
			}
		}},

		// Layer 3.
		{"signature-manifest-changed", "One byte of manifest.json is changed after signing", codes.BundleSignatureInvalid, layerSignature, func(d *draft) {
			d.editSigned = func(b *signed) error {
				const field = `"tool_version": "3.0.0"`
				at := bytes.Index(b.manifest, []byte(field))
				if at < 0 {
					return fmt.Errorf("manifest lacks %s", field)
				}
				at += len(field) - 2
				b.manifest = bytes.Clone(b.manifest)
				b.params["changed_offset"] = strconv.Itoa(at)
				b.params["original_byte_hex"] = hex.EncodeToString(b.manifest[at : at+1])
				b.manifest[at] = '1'
				return nil
			}
		}},
		{"signature-legacy-algorithm", "A cryptographically valid legacy Ed signature (signs the raw message, no BLAKE2b)", codes.BundleSignatureInvalid, layerSignature, func(d *draft) {
			d.sign = func(raw []byte) signature {
				return s.bundleKey.sign(raw, algLegacy, s.bundleKey.id, untrustedComment, trustedComment)
			}
		}},
		{"signature-unknown-key-id", "Correctly signed with a key that is in no set", codes.BundleSignatureInvalid, layerSignature, func(d *draft) {
			d.params["signer_public_key"] = s.foreignKey.publicKeyLine()
			d.sign = func(raw []byte) signature {
				return s.foreignKey.sign(raw, algPrehashed, s.foreignKey.id, untrustedComment, trustedComment)
			}
		}},
		{"signature-key-id-of-another-key", "The key id is in the device bundle key set, but another key signed", codes.BundleSignatureInvalid, layerSignature, func(d *draft) {
			d.params["signer_public_key"] = s.foreignKey.publicKeyLine()
			d.sign = func(raw []byte) signature {
				return s.foreignKey.sign(raw, algPrehashed, s.bundleKey.id, untrustedComment, trustedComment)
			}
		}},
		{"signature-release-key", "Correctly signed with the test release key; the release key set is not valid for device bundles", codes.BundleSignatureInvalid, layerSignature, func(d *draft) {
			d.sign = func(raw []byte) signature {
				return s.releaseKey.sign(raw, algPrehashed, s.releaseKey.id, untrustedComment, trustedComment)
			}
		}},
		{"signature-trusted-comment-changed", "Only the trusted comment is changed: the signature is still valid, the global signature is not", codes.BundleSignatureInvalid, layerSignature, func(d *draft) {
			d.editSigned = func(b *signed) error {
				b.params["original_trusted_comment"] = b.sig.trusted
				b.sig.trusted = strings.Replace(b.sig.trusted, "hashed", "edited", 1)
				return nil
			}
		}},

		// Layer 4.
		{"manifest-v2", "v2 field set, schema_version 2, signed with the test device bundle key", codes.ManifestUnsupported, layerRawJSON, func(d *draft) {
			m := d.manifest
			raw, err := encodeManifest(map[string]any{
				"schema_version": 2, "tool_version": "2.0.0", "profile": m.Profile, "device_id": m.DeviceID,
				"vm_hostname": m.VMHostname, "ssh_user": m.SSHUser, "ssh_alias": m.SSHAlias,
				"ssh_gateway": m.SSHGateway, "access_mode": m.AccessMode, "mosh_ports": m.MoshPorts,
				"wireguard_address": m.WireGuardAddress, "wireguard_endpoint": v2Endpoint,
				"tunnel_name": m.TunnelName, "wireguard_public_key": m.WireGuardPublicKey,
				"client_wireguard_public_key": m.ClientWireGuardPublicKey,
				"desktop_url":                 m.DesktopURL, "tls_certificate_sha256": m.TLSCertificateSHA256,
			})
			d.editRaw = func(string) (string, error) { return string(raw), err }
		}},
		{"manifest-version-4", "schema_version 4, otherwise the same as v3", codes.ManifestUnsupported, layerRawJSON, func(d *draft) {
			d.manifest.SchemaVersion = 4
		}},
		{"manifest-duplicate-version-key", "schema_version appears twice, first 3 then 2", codes.ManifestInvalid, layerRawJSON, func(d *draft) {
			d.editRaw = replaceOnce(`"schema_version": 3,`, `"schema_version": 3,`+"\n"+`  "schema_version": 2,`)
		}},

		// Layer 5.
		{"schema-wireguard-endpoint", "A v3 manifest with the removed field wireguard_endpoint", codes.ManifestInvalid, layerSchema, func(d *draft) {
			d.editRaw = replaceOnce(`"schema_version": 3,`, `"schema_version": 3,`+"\n"+`  "wireguard_endpoint": "`+v2Endpoint+`",`)
		}},
		{"schema-endpoint-unknown-field", "An item of endpoints has the unknown field port", codes.ManifestInvalid, layerSchema, func(d *draft) {
			d.editRaw = replaceOnce(`"host": "`+endpointHost+`"`, `"host": "`+endpointHost+`",`+"\n"+`      "port": 51824`)
		}},
		{"schema-endpoints-empty", "endpoints is an empty array", codes.ManifestInvalid, layerSchema, func(d *draft) {
			d.manifest.Endpoints = []bundle.Endpoint{}
		}},
		{"schema-host-with-port", "A route host with a port", codes.ManifestInvalid, layerSchema, func(d *draft) {
			d.manifest.Endpoints[0].Host = endpointHost + ":51824"
		}},
		{"schema-host-upper-case", "A route host with upper-case letters", codes.ManifestInvalid, layerSchema, func(d *draft) {
			d.manifest.Endpoints[0].Host = "Hub.example.com"
		}},
		{"schema-mtu-fraction", "mtu written as 1280.0", codes.ManifestInvalid, layerSchema, func(d *draft) {
			*d.manifest.MTU = bundle.DefaultMTU
			d.editRaw = replaceOnce(`"mtu": 1280`, `"mtu": 1280.0`)
		}},

		// Layer 6.
		{"content-known-hosts-two-lines", "known_hosts has two lines; files_sha256 matches it", codes.BundleInvalid, layerContent, func(d *draft) {
			d.files[bundle.FileKnownHosts] = append(d.files[bundle.FileKnownHosts], s.other[bundle.FileKnownHosts]...)
		}},
		{"content-issued-at-not-a-date", "issued_at is 2026-02-30T00:00:00Z", codes.ManifestInvalid, layerContent, func(d *draft) {
			d.manifest.IssuedAt = "2026-02-30T00:00:00Z"
		}},
		{"content-endpoint-name-duplicate", "Two route names are the same once JSON escapes are undone", codes.ManifestInvalid, layerContent, func(d *draft) {
			d.editRaw = replaceOnce(`"name": "备用线路"`, `"name": "\u4e3b线路"`)
		}},
		{"content-desktop-url", "desktop_url does not point to ssh_gateway", codes.ManifestInvalid, layerContent, func(d *draft) {
			d.manifest.DesktopURL = "https://" + otherGateway + ":8443/"
		}},
		{"content-tunnel-name", "tunnel_name is not the value derived from device_id", codes.ManifestInvalid, layerContent, func(d *draft) {
			d.manifest.TunnelName = bundle.TunnelName("other")
		}},
		{"content-device-address-is-gateway", "The device address equals ssh_gateway", codes.ManifestInvalid, layerContent, func(d *draft) {
			d.manifest.WireGuardAddress = gateway + "/32"
		}},
		{"content-wg-key-mismatch", "The public key derived from wg.key does not equal client_wireguard_public_key; files_sha256 matches the files", codes.ManifestInvalid, layerContent, func(d *draft) {
			d.files[bundle.FileWGKey] = bytes.Clone(s.other[bundle.FileWGKey])
		}},
	}
	for _, r := range []struct{ suffix, file string }{
		{"client-key", bundle.FileClientKey}, {"known-hosts", bundle.FileKnownHosts}, {"wg-key", bundle.FileWGKey},
	} {
		defs = append(defs, definition{
			"content-replaced-" + r.suffix,
			r.file + " replaced by other well-formed content; manifest and signature unchanged, files_sha256 does not match",
			codes.BundleInvalid, layerContent, func(d *draft) {
				d.editSigned = func(b *signed) error {
					b.files = cloneFiles(b.files)
					b.files[r.file] = bytes.Clone(s.other[r.file])
					return nil
				}
			},
		})
	}
	return defs
}

const notice = "Test only: the keys here were generated once by internal/tools/genvectors and belong to no real device; all addresses are documentation-reserved addresses."

// generate builds every file of the vector directory in memory from fresh
// key material. Signing keys are dropped when it returns.
func generate() ([]output, error) {
	s, err := newSet()
	if err != nil {
		return nil, err
	}
	idx := index{Notice: notice, BundleKeySet: "bundle-keyset.pub", ReleaseKeySet: "release-keyset.pub"}
	outs := []output{
		{Path: "README.md", Data: []byte(readme)},
		// The signing key is not the first one, so that a reader has to
		// select it by key id.
		{Path: idx.BundleKeySet, Data: append(s.spareKey.publicKeyFile(), s.bundleKey.publicKeyFile()...)},
		{Path: idx.ReleaseKeySet, Data: s.releaseKey.publicKeyFile()},
	}
	for _, def := range s.definitions() {
		v := vector{
			Name: def.name, Description: def.description, Code: def.code,
			Layer: def.layer, LayerName: layerNames[def.layer],
		}
		d := s.draft()
		def.make(d)
		files, err := s.build(&v, d)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", def.name, err)
		}
		outs = append(outs, files...)
		idx.Vectors = append(idx.Vectors, v)
	}
	data, err := encodeManifest(idx)
	if err != nil {
		return nil, err
	}
	return append(outs, output{Path: "vectors.json", Data: data}), nil
}
