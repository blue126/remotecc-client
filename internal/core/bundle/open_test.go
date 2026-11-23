package bundle

import (
	"archive/zip"
	"bytes"
	"encoding/hex"
	"encoding/json"
	"io"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/blue126/remotecc-client/internal/core/codes"
	"github.com/blue126/remotecc-client/internal/core/trust"
)

// calls records what an observed opener did.
type calls struct {
	verified, parsed [][]byte
}

// observe wraps the real steps and forwards to them.
func observe(c *calls) opener {
	o := newOpener()
	verify, parse := o.verify, o.parse
	o.verify = func(keys trust.BundleKeys, manifest, signature []byte) error {
		c.verified = append(c.verified, manifest)
		return verify(keys, manifest, signature)
	}
	o.parse = func(manifest []byte) (*value, *Error) {
		c.parsed = append(c.parsed, manifest)
		return parse(manifest)
	}
	return o
}

func sameBytes(a, b []byte) bool {
	return len(a) > 0 && len(a) == len(b) && &a[0] == &b[0]
}

func TestVectors(t *testing.T) {
	keys := vectorKeys(t, "bundle-keyset.pub")
	accepted, rejected := 0, 0
	for _, v := range vectors(t) {
		t.Run(v.Name, func(t *testing.T) {
			b, err := Open(v.zip, v.digest, keys)
			expect(t, b, err, v.Layer, v.Code)
			if v.Layer == 0 {
				accepted++
				if v.Code != codes.OK {
					t.Errorf("code = %s", v.Code)
				}
			} else {
				rejected++
			}

			// The manifest is read as JSON only after its signature, once.
			var c calls
			_, _ = observe(&c).open(v.zip, v.digest, keys)
			wantVerify, wantParse := 1, 1
			if v.Layer == LayerOuterDigest || v.Layer == LayerZip {
				wantVerify, wantParse = 0, 0
			} else if v.Layer == LayerSignature {
				wantParse = 0
			}
			if len(c.verified) != wantVerify || len(c.parsed) != wantParse {
				t.Errorf("verified %d times, parsed %d times; want %d and %d", len(c.verified), len(c.parsed), wantVerify, wantParse)
			}
		})
	}
	if accepted != 4 || rejected != 34 {
		t.Errorf("%d accepted and %d rejected vectors, want 4 and 34", accepted, rejected)
	}
}

// members reads a zip without the code under test.
func members(t testing.TB, data []byte) map[string][]byte {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string][]byte{}
	for _, f := range zr.File {
		r, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		if out[f.Name], err = io.ReadAll(r); err != nil {
			t.Fatal(err)
		}
	}
	return out
}

// checkFields compares every output field with the manifest and the inner
// files of the zip.
func checkFields(t *testing.T, b *Bundle, zipData []byte) {
	t.Helper()
	files := members(t, zipData)
	var m ManifestV3
	if err := json.Unmarshal(files[FileManifest], &m); err != nil {
		t.Fatal(err)
	}
	mtu := 1280
	if m.MTU != nil {
		mtu = *m.MTU
	}
	got := map[string]any{
		"DeviceID": b.DeviceID, "IssuedAt": b.IssuedAt.Format(time.RFC3339), "VMHostname": b.VMHostname,
		"DesktopURL": b.DesktopURL, "TLSCertificateSHA256": hex.EncodeToString(b.TLSCertificateSHA256[:]),

		"Root.WGKeyFile": string(b.Root.WGKeyFile.Reveal()), "Root.HubPublicKey": b64(b.Root.HubPublicKey[:]),
		"Root.DeviceAddress": b.Root.DeviceAddress.String(), "Root.Gateway": b.Root.Gateway.String(),
		"Root.TunnelName": b.Root.TunnelName, "Root.Endpoints": b.Root.Endpoints, "Root.MTU": b.Root.MTU,

		"Employee.SSHKeyFile": string(b.Employee.SSHKeyFile.Reveal()), "Employee.KnownHosts": string(b.Employee.KnownHosts),
		"Employee.DeviceID": b.Employee.DeviceID, "Employee.SSHAlias": b.Employee.SSHAlias,
		"Employee.SSHUser": b.Employee.SSHUser, "Employee.Gateway": b.Employee.Gateway.String(),
		"Employee.VMHostname": b.Employee.VMHostname, "Employee.MoshPorts": b.Employee.MoshPorts,
	}
	want := map[string]any{
		"DeviceID": m.DeviceID, "IssuedAt": m.IssuedAt, "VMHostname": m.VMHostname,
		"DesktopURL": m.DesktopURL, "TLSCertificateSHA256": m.TLSCertificateSHA256,

		"Root.WGKeyFile": string(files[FileWGKey]), "Root.HubPublicKey": m.WireGuardPublicKey,
		"Root.DeviceAddress": m.WireGuardAddress, "Root.Gateway": m.SSHGateway,
		"Root.TunnelName": m.TunnelName, "Root.Endpoints": m.Endpoints, "Root.MTU": mtu,

		"Employee.SSHKeyFile": string(files[FileClientKey]), "Employee.KnownHosts": string(files[FileKnownHosts]),
		"Employee.DeviceID": m.DeviceID, "Employee.SSHAlias": m.SSHAlias,
		"Employee.SSHUser": m.SSHUser, "Employee.Gateway": m.SSHGateway,
		"Employee.VMHostname": m.VMHostname, "Employee.MoshPorts": m.MoshPorts,
	}
	for k, w := range want {
		if !reflect.DeepEqual(got[k], w) {
			t.Errorf("%s is not the value in the bundle", k)
		}
	}
	// Every field of the output is compared above.
	var fields int
	for _, typ := range []reflect.Type{reflect.TypeFor[Bundle](), reflect.TypeFor[RootPart](), reflect.TypeFor[EmployeePart]()} {
		fields += typ.NumField()
	}
	if fields-2 != len(want) || len(got) != len(want) {
		t.Errorf("%d output fields, %d compared", fields-2, len(want))
	}
}

func TestAcceptedFields(t *testing.T) {
	keys := vectorKeys(t, "bundle-keyset.pub")
	sawDefault, sawOther := false, false
	for _, v := range vectors(t) {
		if v.Layer != 0 {
			continue
		}
		b, err := Open(v.zip, v.digest, keys)
		if err != nil {
			t.Fatal(err)
		}
		checkFields(t, b, v.zip)
		sawDefault = sawDefault || v.Name == "ok-no-mtu" && b.Root.MTU == 1280
		sawOther = sawOther || b.Root.MTU != 1280
	}
	if !sawDefault || !sawOther {
		t.Error("the vectors do not show both an omitted and a given mtu")
	}
}

func TestPartsHoldOnlyTheirOwnSecret(t *testing.T) {
	v := vectorNamed(t, "ok-base")
	b, err := Open(v.zip, v.digest, vectorKeys(t, "bundle-keyset.pub"))
	if err != nil {
		t.Fatal(err)
	}
	secrets := func(part any) (names []string) {
		pv := reflect.ValueOf(part)
		for i := range pv.NumField() {
			if _, ok := pv.Field(i).Interface().(Secret); ok {
				names = append(names, pv.Type().Field(i).Name)
			}
		}
		return names
	}
	files := members(t, v.zip)
	if got := secrets(b.Root); !reflect.DeepEqual(got, []string{"WGKeyFile"}) || !bytes.Equal(b.Root.WGKeyFile.Reveal(), files[FileWGKey]) {
		t.Errorf("RootPart secrets = %v", got)
	}
	if got := secrets(b.Employee); !reflect.DeepEqual(got, []string{"SSHKeyFile"}) || !bytes.Equal(b.Employee.SSHKeyFile.Reveal(), files[FileClientKey]) {
		t.Errorf("EmployeePart secrets = %v", got)
	}
}

func TestResultsAreIndependent(t *testing.T) {
	d := newDraft(t)
	for _, method := range []uint16{zip.Store, zip.Deflate} {
		d.editEntries = func(list []entry) []entry {
			for i := range list {
				list[i].method = method
			}
			return list
		}
		z, dg := d.build(t)
		keys := keySet(t, signerA)
		pristine := bytes.Clone(z)
		first, err := Open(z, dg, keys)
		if err != nil {
			t.Fatal(err)
		}

		// Changing what one Open returned.
		clear(first.Employee.KnownHosts)
		clear(first.Root.Endpoints)
		clear(first.Root.WGKeyFile.Reveal())
		clear(first.Employee.SSHKeyFile.Reveal())
		if !bytes.Equal(first.Root.WGKeyFile.Reveal(), d.files[FileWGKey]) || !bytes.Equal(first.Employee.SSHKeyFile.Reveal(), d.files[FileClientKey]) {
			t.Error("Reveal returns shared bytes")
		}
		if !bytes.Equal(z, pristine) {
			t.Fatal("the result shares memory with the zip")
		}
		second, err := Open(z, dg, keys)
		if err != nil {
			t.Fatal(err)
		}
		checkFields(t, second, pristine)

		// Changing the input afterwards.
		clear(z)
		clear(dg)
		checkFields(t, second, pristine)
	}
}

func TestParserGetsTheVerifiedBytes(t *testing.T) {
	const head, tail = " \t\r\n", "\r\n\t "
	d := newDraft(t)
	d.editRaw = func(raw string) string { return head + strings.TrimSpace(raw) + tail }
	z, dg := d.build(t)
	var c calls
	b, err := observe(&c).open(z, dg, keySet(t, signerA))
	if err != nil || b == nil {
		t.Fatal(err)
	}
	if len(c.verified) != 1 || len(c.parsed) != 1 {
		t.Fatalf("verified %d times, parsed %d times", len(c.verified), len(c.parsed))
	}
	if !sameBytes(c.verified[0], c.parsed[0]) {
		t.Error("the parser did not get the slice that was verified")
	}
	if !bytes.Equal(c.parsed[0], members(t, z)[FileManifest]) || !bytes.HasPrefix(c.parsed[0], []byte(head)) || !bytes.HasSuffix(c.parsed[0], []byte(tail)) {
		t.Error("the parser did not get the raw manifest")
	}
}

func TestKeySets(t *testing.T) {
	bundleKeys, releaseKeys := vectorKeys(t, "bundle-keyset.pub"), vectorKeys(t, "release-keyset.pub")

	// The release-key vector is a valid signature by a release key.
	v := vectorNamed(t, "signature-release-key")
	files := members(t, v.zip)
	if err := releaseKeys.Verify(files[FileManifest], files[FileSignature]); err != nil {
		t.Errorf("the vector's signature does not verify with its own set: %v", err)
	}
	b, err := Open(v.zip, v.digest, bundleKeys)
	expect(t, b, err, LayerSignature, codes.BundleSignatureInvalid)

	// No key is built in yet, so every bundle is rejected before parsing.
	v = vectorNamed(t, "ok-base")
	for name, keys := range map[string]trust.BundleKeys{"embedded": trust.EmbeddedBundleKeys(), "zero": {}, "release": releaseKeys} {
		var c calls
		o := observe(&c)
		if _, err := o.open(v.zip, v.digest, keys); err == nil || err.Layer != LayerSignature || err.Code != codes.BundleSignatureInvalid {
			t.Errorf("%s set: %v", name, err)
		}
		if len(c.verified) != 1 || len(c.parsed) != 0 {
			t.Errorf("%s set: verified %d times, parsed %d times", name, len(c.verified), len(c.parsed))
		}
		b, err := Open(v.zip, v.digest, keys)
		expect(t, b, err, LayerSignature, codes.BundleSignatureInvalid)
	}
}

func TestKeySelection(t *testing.T) {
	for name, tc := range map[string]struct {
		by    signer
		names signer
		ok    bool
	}{
		"names A, signed by A": {signerA, signerA, true},
		"names B, signed by B": {signerB, signerB, true},
		"names B, signed by A": {signerA, signerB, false},
		"names A, signed by B": {signerB, signerA, false},
	} {
		t.Run(name, func(t *testing.T) {
			d := newDraft(t)
			d.sign = func(raw []byte) []byte { return tc.by.sign(raw, tc.names.id, "test") }
			b, err := d.open(t, signerA, signerB)
			if tc.ok {
				expect(t, b, err, 0, codes.OK)
			} else {
				expect(t, b, err, LayerSignature, codes.BundleSignatureInvalid)
			}
		})
	}
}

// TestFirstFailingLayerDecides has several defects in every bundle.
func TestFirstFailingLayerDecides(t *testing.T) {
	wrongDigest := func(string) string { return sha(nil) + "\n" }
	badSignature := func([]byte) []byte { return []byte("untrusted comment: t\n") }
	notJSON := func(string) string { return "{" + marker }

	cases := []struct {
		ruleCase
		parsed int
		where  string
		keys   []signer
	}{
		{ruleCase{"digest and zip", LayerOuterDigest, codes.BundleInvalid, func(d *draft) {
			d.editDigest = wrongDigest
			d.editZip = func([]byte) []byte { return []byte("PK" + marker) }
		}}, 0, OuterDigestName, nil},
		{ruleCase{"digest and empty key set", LayerOuterDigest, codes.BundleInvalid, func(d *draft) {
			d.editDigest = wrongDigest
		}}, 0, OuterDigestName, []signer{}},
		{ruleCase{"size and digest", LayerOuterDigest, codes.BundleInvalid, func(d *draft) {
			d.editZip = func([]byte) []byte { return make([]byte, MaxZipSize+1) }
			d.editDigest = wrongDigest
		}}, 0, OuterZipName, nil},
		{ruleCase{"zip and signature", LayerZip, codes.BundleInvalid, func(d *draft) {
			d.sign = badSignature
			d.editEntries = func(list []entry) []entry { return list[:4] }
		}}, 0, FileWGKey, nil},
		{ruleCase{"signature and JSON", LayerSignature, codes.BundleSignatureInvalid, func(d *draft) {
			d.sign = badSignature
			d.editRaw = notJSON
		}}, 0, FileSignature, nil},
		{ruleCase{"unknown key and JSON", LayerSignature, codes.BundleSignatureInvalid, func(d *draft) {
			d.editRaw = notJSON
		}}, 0, FileSignature, []signer{signerB}},
		{ruleCase{"signature and version", LayerSignature, codes.BundleSignatureInvalid, func(d *draft) {
			d.sign = badSignature
			d.m.SchemaVersion = 4
		}}, 0, FileSignature, nil},
		{ruleCase{"version and nested duplicate key", LayerRawJSON, codes.ManifestInvalid, func(d *draft) {
			d.m.SchemaVersion = 4
			d.editRaw = func(raw string) string {
				return strings.Replace(raw, `"host": "hub.example.com"`, `"host": "hub.example.com", "host": "b.test"`, 1)
			}
		}}, 1, FileManifest, nil},
		{ruleCase{"version and data after the object", LayerRawJSON, codes.ManifestInvalid, func(d *draft) {
			d.m.SchemaVersion = 4
			d.editRaw = func(raw string) string { return raw + "0" }
		}}, 1, FileManifest, nil},
		{ruleCase{"version and unknown field", LayerRawJSON, codes.ManifestUnsupported, func(d *draft) {
			d.m.SchemaVersion = 4
			d.editRaw = func(raw string) string { return strings.Replace(raw, "{", `{"`+marker+`": 1,`, 1) }
		}}, 1, "schema_version", nil},
		{ruleCase{"schema and file digest", LayerSchema, codes.ManifestInvalid, func(d *draft) {
			d.m.Profile = marker
			d.keepDigests = true
			d.m.FilesSHA256 = FilesSHA256{sha(nil), sha(nil), sha(nil)}
		}}, 1, "profile", nil},
		{ruleCase{"file digest and malformed client-key", LayerContent, codes.BundleInvalid, func(d *draft) {
			d.files[FileClientKey] = []byte(marker)
			d.keepDigests = true
			d.m.FilesSHA256 = FilesSHA256{sha([]byte(marker)), sha(d.files[FileKnownHosts]), sha(nil)}
		}}, 1, FileWGKey, nil}, // the last digest, before any file is parsed
		{ruleCase{"malformed file and derived value", LayerContent, codes.BundleInvalid, func(d *draft) {
			d.files[FileClientKey] = []byte(marker)
			d.m.TunnelName = TunnelName(marker)
			d.m.IssuedAt = "2026-02-30T00:00:00Z"
		}}, 1, FileClientKey, nil},
		{ruleCase{"malformed known_hosts and date", LayerContent, codes.BundleInvalid, func(d *draft) {
			d.files[FileKnownHosts] = []byte(marker)
			d.m.IssuedAt = "2026-02-30T00:00:00Z"
		}}, 1, FileKnownHosts, nil},
		{ruleCase{"malformed wg.key and date", LayerContent, codes.BundleInvalid, func(d *draft) {
			d.files[FileWGKey] = []byte(marker)
			d.m.IssuedAt = "2026-02-30T00:00:00Z"
		}}, 1, FileWGKey, nil},
		{ruleCase{"file digest and wrong public key", LayerContent, codes.BundleInvalid, func(d *draft) {
			d.files[FileWGKey] = []byte(b64(bytes.Repeat([]byte{0x50}, 32)) + "\n")
			d.keepDigests = true
			d.m.FilesSHA256 = FilesSHA256{sha(d.files[FileClientKey]), sha(d.files[FileKnownHosts]), sha([]byte(b64(baseWG) + "\n"))}
		}}, 1, FileWGKey, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := newDraft(t)
			tc.edit(d)
			keys := keySet(t, signerA)
			if tc.keys != nil {
				keys = keySet(t, tc.keys...)
			}
			z, dg := d.build(t)
			b, err := Open(z, dg, keys)
			expect(t, b, err, tc.layer, tc.code)
			if e, ok := err.(*Error); ok && e.Where != tc.where {
				t.Errorf("Where = %s, want %s", e.Where, tc.where)
			}
			var c calls
			if _, err := observe(&c).open(z, dg, keys); err == nil {
				t.Error("accepted")
			}
			if len(c.parsed) != tc.parsed {
				t.Errorf("parsed %d times, want %d", len(c.parsed), tc.parsed)
			}
		})
	}
}

func TestLayerNames(t *testing.T) {
	var idx struct {
		Vectors []struct {
			Layer     Layer  `json:"layer"`
			LayerName string `json:"layer_name"`
		}
	}
	if err := json.Unmarshal(readFile(t, vectorDir, "vectors.json"), &idx); err != nil {
		t.Fatal(err)
	}
	for _, v := range idx.Vectors {
		if v.Layer != 0 && v.Layer.String() != v.LayerName {
			t.Errorf("layer %d is %q, want %q", int(v.Layer), v.Layer, v.LayerName)
		}
	}
	if Layer(0).String() != "unknown" || Layer(7).String() != "unknown" {
		t.Error("an unknown layer has a name")
	}
}
