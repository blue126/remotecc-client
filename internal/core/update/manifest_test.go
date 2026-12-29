package update

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/blue126/remotecc-client/internal/core/codes"
	"github.com/blue126/remotecc-client/internal/core/trust"
	"github.com/blue126/remotecc-client/internal/port/fake"
	"github.com/blue126/remotecc-client/test/e2e/fakerelease"
)

const contracts = "../../../docs/contracts"

func readFile(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(contracts, name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// signer is a fakerelease.Signer with the key sets that trust it.
type signer struct{ fakerelease.Signer }

func newSigner(id, seed byte) signer { return signer{fakerelease.NewSigner(id, seed)} }

func (s signer) public(t *testing.T) trust.PublicKey {
	t.Helper()
	k, err := trust.ParsePublicKey(s.Public())
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func (s signer) keys(t *testing.T) trust.ReleaseKeys {
	t.Helper()
	set, err := trust.NewReleaseKeys(s.public(t))
	if err != nil {
		t.Fatal(err)
	}
	return set
}

func (s signer) sign(message []byte) []byte { return s.Sign(message) }

const (
	hashA = "0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a"
	art   = `{"os":"darwin","arch":"arm64","sha256":"` + hashA + `","size":7}`
	base  = `{"schema_version":1,"version":"1.2.3","issued_at":"2026-12-28T08:00:00Z","expires_at":"2027-06-26T08:00:00Z","artifacts":[` + art + `]}`
)

// with returns base with old replaced by new.
func with(t *testing.T, old, new string) string {
	t.Helper()
	if strings.Count(base, old) != 1 {
		t.Fatalf("base has %q %d times", old, strings.Count(base, old))
	}
	return strings.Replace(base, old, new, 1)
}

// codeOf returns the result code of err, "" for nil.
func codeOf(t *testing.T, err error) codes.Code {
	t.Helper()
	if err == nil {
		return ""
	}
	var e *Error
	if !errors.As(err, &e) {
		t.Fatalf("%v is not an *Error", err)
	}
	return e.Code
}

func at(s string) time.Time {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		panic(err)
	}
	return t
}

func TestOpenRelease(t *testing.T) {
	s := newSigner(1, 1)
	r, err := OpenRelease(s.keys(t), []byte(base), s.sign([]byte(base)))
	if err != nil {
		t.Fatal(err)
	}
	want := &Release{
		Version: "1.2.3", IssuedAt: at("2026-12-28T08:00:00Z"), ExpiresAt: at("2027-06-26T08:00:00Z"),
		Artifacts: []Artifact{{OS: "darwin", Arch: "arm64", SHA256: hashA, Size: 7}},
	}
	if !reflect.DeepEqual(r, want) {
		t.Errorf("release = %+v, want %+v", r, want)
	}
}

func TestOpenReleaseSignature(t *testing.T) {
	release, sameID, bundleKey := newSigner(1, 1), newSigner(1, 2), newSigner(3, 3)
	bundleKeys, err := trust.NewBundleKeys(bundleKey.public(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := bundleKeys.Verify([]byte(base), bundleKey.sign([]byte(base))); err != nil {
		t.Fatalf("the bundle key's signature is not valid: %v", err)
	}
	good := release.sign([]byte(base))
	for name, tc := range map[string]struct {
		manifest string
		sig      []byte
	}{
		"one byte changed":     {with(t, `"size":7`, `"size":8`), good},
		"unknown key id":       {base, newSigner(9, 1).sign([]byte(base))},
		"same id, another key": {base, sameID.sign([]byte(base))},
		"device bundle key":    {base, bundleKey.sign([]byte(base))},
		"no signature":         {base, nil},
		// The signature is the first check.
		"and not JSON": {"{", good},
		"and expired":  {with(t, "2027-06-26", "2026-12-29"), good},
	} {
		r, err := OpenRelease(release.keys(t), []byte(tc.manifest), tc.sig)
		if got := codeOf(t, err); got != codes.UpdateSignatureInvalid || r != nil {
			t.Errorf("%s: %q, want %s", name, got, codes.UpdateSignatureInvalid)
		}
	}
	if _, err := OpenRelease(trust.ReleaseKeys{}, []byte(base), good); codeOf(t, err) != codes.UpdateSignatureInvalid {
		t.Errorf("no release key: %v", err)
	}
}

func TestOpenReleaseContent(t *testing.T) {
	s := newSigner(1, 1)
	open := func(manifest string) (*Release, error) {
		return OpenRelease(s.keys(t), []byte(manifest), s.sign([]byte(manifest)))
	}
	artifacts := func(list string) string { return with(t, "["+art+"]", list) }
	artifact := func(old, new string) string {
		if !strings.Contains(art, old) {
			t.Fatalf("art lacks %q", old)
		}
		return artifacts("[" + strings.Replace(art, old, new, 1) + "]")
	}

	for name, manifest := range map[string]string{
		"white space":            " " + base + "\n",
		"unknown field":          with(t, `"version"`, `"later":{"a":[null]},"version"`),
		"unknown artifact field": artifact(`"os"`, `"url":"x","os"`),
		"other case is unknown":  with(t, `"version"`, `"Version":1,"version"`),
		"unknown platform":       artifact(`"darwin"`, `"plan9"`),
		"same os, other arch":    artifacts("[" + art + "," + strings.Replace(art, "arm64", "amd64", 1) + "]"),
		"zero version":           with(t, "1.2.3", "0.0.0"),
		"leap day":               with(t, "2027-06-26", "2028-02-29"),
		"one second":             with(t, "2027-06-26T08:00:00Z", "2026-12-28T08:00:01Z"),
		"size 1":                 artifact(`:7`, `:1`),
	} {
		if r, err := open(manifest); err != nil || r == nil {
			t.Errorf("%s: %v", name, err)
		}
	}

	rejected := map[string]struct{ manifest, where string }{
		"empty":                 {"", ManifestAsset},
		"not JSON":              {"{", ManifestAsset},
		"null":                  {"null", "schema_version"},
		"array":                 {"[]", ManifestAsset},
		"data after":            {base + "{}", ManifestAsset},
		"BOM":                   {"\ufeff" + base, ManifestAsset},
		"invalid UTF-8":         {with(t, `"version"`, "\"x\":\"\xff\",\"version\""), ManifestAsset},
		"duplicate key":         {with(t, `"version"`, `"version":"1.2.3","version"`), ManifestAsset},
		"duplicate unknown key": {with(t, `"version"`, `"x":1,"x":1,"version"`), ManifestAsset},
		"duplicate escaped key": {with(t, `"version"`, `"versio\u006e":"1.2.3","version"`), ManifestAsset},
		"duplicate in artifact": {artifact(`"os"`, `"os":"darwin","os"`), ManifestAsset},
		"version is a number":   {with(t, `"1.2.3"`, `1`), ManifestAsset},
		"schema as text":        {with(t, `"schema_version":1`, `"schema_version":"1"`), ManifestAsset},
		"schema 1.0":            {with(t, `"schema_version":1`, `"schema_version":1.0`), ManifestAsset},
		"size 1e3":              {artifact(`:7`, `:1e3`), ManifestAsset},
		"size too large":        {artifact(`:7`, `:9223372036854775808`), ManifestAsset},
		"artifact is a string":  {artifacts(`["x"]`), ManifestAsset},
		"schema 2":              {with(t, `"schema_version":1`, `"schema_version":2`), "schema_version"},
		"schema 0":              {with(t, `"schema_version":1`, `"schema_version":0`), "schema_version"},
		"no artifacts":          {artifacts(`[]`), "artifacts"},
		"null artifacts":        {artifacts(`null`), "artifacts"},
		"null artifact":         {artifacts(`[null]`), "os"},
		"empty os":              {artifact(`"darwin"`, `""`), "os"},
		"path in arch":          {artifact(`"arm64"`, `"../x"`), "arch"},
		"short hash":            {artifact(hashA, hashA[1:]), "sha256"},
		"upper-case hash":       {artifact(hashA, strings.ToUpper(hashA)), "sha256"},
		"hash and LF":           {artifact(hashA, hashA+`\n`), "sha256"},
		"size 0":                {artifact(`:7`, `:0`), "size"},
		"negative size":         {artifact(`:7`, `:-1`), "size"},
		"repeated platform":     {artifacts("[" + art + "," + strings.Replace(art, ":7", ":8", 1) + "]"), "artifacts"},
		"expires when issued":   {with(t, "2027-06-26", "2026-12-28"), "expires_at"},
		"expires before issued": {with(t, "2027-06-26", "2026-12-27"), "expires_at"},
		// Content comes before expiry, so what CheckUpdate would say of an
		// expired manifest does not matter.
		"and expired": {strings.Replace(with(t, "2027-06-26", "2026-12-29"), "1.2.3", "x", 1), "version"},
	}
	for _, v := range []string{"", "1.2", "v1.2.3", "1.2.3.4", "01.2.3", "1.2.3-rc.1", "1.2.3+b", "1.2.3 ", `1.2.3\n`, "18446744073709551616.0.0"} {
		rejected["version "+v] = struct{ manifest, where string }{with(t, "1.2.3", v), "version"}
	}
	for _, v := range []string{
		"", "2026-02-30T08:00:00Z", "2026-12-28T24:00:00Z", "2026-12-28T08:00:60Z", "2026-12-28T08:00:00.5Z",
		"2026-12-28T08:00:00+00:00", "2026-12-28 08:00:00Z", "0000-12-28T08:00:00Z",
	} {
		rejected["issued_at "+v] = struct{ manifest, where string }{with(t, "2026-12-28T08:00:00Z", v), "issued_at"}
		rejected["expires_at "+v] = struct{ manifest, where string }{with(t, "2027-06-26T08:00:00Z", v), "expires_at"}
	}
	for _, f := range []string{"schema_version", "version", "issued_at", "expires_at", "artifacts"} {
		rejected["missing "+f] = struct{ manifest, where string }{with(t, `"`+f+`"`, `"x"`), f}
	}
	for _, f := range []string{"os", "arch", "sha256", "size"} {
		rejected["missing "+f] = struct{ manifest, where string }{artifact(`"`+f+`"`, `"x"`), f}
	}
	for name, tc := range rejected {
		r, err := open(tc.manifest)
		if got := codeOf(t, err); got != codes.UpdateManifestInvalid || r != nil {
			t.Errorf("%s: %q, want %s", name, got, codes.UpdateManifestInvalid)
			continue
		}
		if e := err.(*Error); e.Where != tc.where {
			t.Errorf("%s: at %s, want %s (%v)", name, e.Where, tc.where, err)
		}
	}
}

func TestCheckUpdate(t *testing.T) {
	s := newSigner(1, 1)
	r, err := OpenRelease(s.keys(t), []byte(base), s.sign([]byte(base)))
	if err != nil {
		t.Fatal(err)
	}
	const ok = codes.Code("")
	for name, tc := range map[string]struct {
		late             time.Duration // after expires_at
		current, highest string
		want             codes.Code
	}{
		"higher than both":             {-time.Hour, "1.2.2", "1.2.2", ok},
		"same as both":                 {-time.Hour, "1.2.3", "1.2.3", ok},
		"no highest":                   {-time.Hour, "1.2.2", "", ok},
		"numbers, not text":            {-time.Hour, "1.2.2", "1.1.10", ok},
		"development build":            {-time.Hour, "0.0.0-dev", "", ok},
		"at expires_at":                {0, "1.2.2", "", ok},
		"one second late":              {time.Second, "1.2.2", "", codes.UpdateManifestExpired},
		"lower than current":           {-time.Hour, "1.2.4", "", codes.UpdateDowngradeRejected},
		"lower than current only":      {-time.Hour, "1.2.4", "1.2.3", codes.UpdateDowngradeRejected},
		"lower than highest only":      {-time.Hour, "1.2.3", "1.10.0", codes.UpdateDowngradeRejected},
		"expired and a downgrade":      {time.Second, "1.2.4", "1.2.4", codes.UpdateManifestExpired},
		"no current":                   {-time.Hour, "", "1.2.2", codes.InternalError},
		"bad current":                  {-time.Hour, "x", "", codes.InternalError},
		"bad highest":                  {-time.Hour, "1.2.2", "v1.2.2", codes.InternalError},
		"bad current, below highest":   {-time.Hour, "", "1.2.4", codes.InternalError},
		"bad highest, below current":   {-time.Hour, "1.2.4", "x", codes.InternalError},
		"expired and bad local record": {time.Second, "", "x", codes.UpdateManifestExpired},
	} {
		clock := fake.NewClock(r.ExpiresAt.Add(tc.late))
		err := r.CheckUpdate(clock.Now(), tc.current, tc.highest)
		if got := codeOf(t, err); got != tc.want {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
}

// TestErrorsCarryNoInput: an error may end up in a log or on the screen.
func TestErrorsCarryNoInput(t *testing.T) {
	s := newSigner(1, 1)
	manifest := []byte(with(t, "1.2.3", "SECRET"))
	_, err := OpenRelease(s.keys(t), manifest, s.sign(manifest))
	if err == nil || strings.Contains(err.Error(), "SECRET") {
		t.Errorf("error = %v", err)
	}
	r, err := OpenRelease(s.keys(t), []byte(base), s.sign([]byte(base)))
	if err != nil {
		t.Fatal(err)
	}
	if err := r.CheckUpdate(r.IssuedAt, "SECRET", ""); err == nil || strings.Contains(err.Error(), "SECRET") {
		t.Errorf("error = %v", err)
	}
}

// TestContractSample: the sample of releases.md is the vector signed by the
// official minisign, and the client accepts it.
func TestContractSample(t *testing.T) {
	doc := string(readFile(t, "releases.md"))
	block := func(name string) []byte {
		_, rest, ok := strings.Cut(doc, "<!-- sample:"+name+" -->\n```")
		_, rest, lang := strings.Cut(rest, "\n")
		text, _, end := strings.Cut(rest, "```")
		if !ok || !lang || !end {
			t.Fatalf("releases.md has no sample %s", name)
		}
		return []byte(text)
	}
	files := map[string]string{"manifest": ManifestAsset, "signature": SignatureAsset, "public-key": "minisign.pub"}
	for name, file := range files {
		if !bytes.Equal(block(name), readFile(t, "testdata/release-v1/"+file)) {
			t.Errorf("the sample %s is not testdata/release-v1/%s", name, file)
		}
	}
	key, err := trust.ParsePublicKey(block("public-key"))
	if err != nil {
		t.Fatal(err)
	}
	keys, err := trust.NewReleaseKeys(key)
	if err != nil {
		t.Fatal(err)
	}
	manifest := block("manifest")
	r, err := OpenRelease(keys, manifest, block("signature"))
	if err != nil {
		t.Fatal(err)
	}
	if got := r.ExpiresAt.Sub(r.IssuedAt); got != 180*24*time.Hour {
		t.Errorf("the sample is valid for %v, want 180 days", got)
	}
	if err := r.CheckUpdate(r.IssuedAt, "1.2.2", ""); err != nil {
		t.Error(err)
	}
	for i := range manifest {
		changed := bytes.Clone(manifest)
		changed[i] ^= 1
		if _, err := OpenRelease(keys, changed, block("signature")); codeOf(t, err) != codes.UpdateSignatureInvalid {
			t.Fatalf("byte %d changed: %v", i, err)
		}
	}
}

// Everything has to match before the bytes are returned, and the program is
// read only when all that comes before it does.
func TestVerifyProgram(t *testing.T) {
	const code = "program 1.2.3"
	mine, other := newSigner(1, 1), newSigner(2, 2)
	r := fakerelease.Release{Version: "1.2.3", Issued: at("2020-01-01T00:00:00Z"), Expires: at("2020-01-02T00:00:00Z"),
		OS: "darwin", Arch: "arm64", Program: []byte(code)} // it has expired
	signed := func(r fakerelease.Release) (manifest, signature []byte) { return r.Manifest(), mine.sign(r.Manifest()) }
	unreadable := errors.New("unreadable")

	for name, tc := range map[string]struct {
		edit                  func(manifest, signature []byte) (m, s []byte)
		version, os, arch, in string
		readErr               error
		want                  codes.Code
		reads                 int
	}{
		"good":        {in: code, reads: 1},
		"another key": {edit: func(m, _ []byte) ([]byte, []byte) { return m, other.sign(m) }, in: code, want: codes.UpdateSignatureInvalid},
		"signature changed": {edit: func(m, s []byte) ([]byte, []byte) {
			return m, bytes.Replace(s, []byte("comment: c"), []byte("comment: d"), 1)
		}, in: code, want: codes.UpdateSignatureInvalid},
		"no signature":     {edit: func(m, _ []byte) ([]byte, []byte) { return m, nil }, in: code, want: codes.UpdateSignatureInvalid},
		"manifest changed": {edit: func(m, s []byte) ([]byte, []byte) { return append(m, ' '), s }, in: code, want: codes.UpdateSignatureInvalid},
		"not a manifest":   {edit: func([]byte, []byte) ([]byte, []byte) { return []byte("{}"), mine.sign([]byte("{}")) }, in: code, want: codes.UpdateManifestInvalid},
		"higher version":   {version: "1.2.4", in: code, want: codes.UpdateManifestInvalid},
		"build metadata":   {version: "1.2.3+1", in: code, want: codes.UpdateManifestInvalid},
		"another system":   {os: "linux", in: code, want: codes.UpdateManifestInvalid},
		"another chip":     {arch: "amd64", in: code, want: codes.UpdateManifestInvalid},
		"a byte changed":   {in: "Program 1.2.3", want: codes.UpdateHashMismatch, reads: 1},
		"a byte less":      {in: "program 1.2.", want: codes.UpdateHashMismatch, reads: 1},
		"cannot be read":   {readErr: unreadable, reads: 1},
		"empty":            {in: "", want: codes.UpdateHashMismatch, reads: 1},
	} {
		t.Run(name, func(t *testing.T) {
			manifest, signature := signed(r)
			if tc.edit != nil {
				manifest, signature = tc.edit(manifest, signature)
			}
			or := func(s, otherwise string) string {
				if s == "" {
					return otherwise
				}
				return s
			}
			reads := 0
			got, err := VerifyProgram(mine.keys(t), manifest, signature, or(tc.version, "1.2.3"), or(tc.os, "darwin"), or(tc.arch, "arm64"),
				func(limit int64) ([]byte, error) {
					reads++
					if limit != int64(len(code)) {
						t.Errorf("limit %d", limit)
					}
					return []byte(tc.in), tc.readErr
				})
			if reads != tc.reads {
				t.Errorf("read %d times", reads)
			}
			switch {
			case tc.readErr != nil:
				if err != tc.readErr || got != nil {
					t.Errorf("%q, %v", got, err)
				}
			case codeOf(t, err) != tc.want || (err == nil) != (string(got) == code):
				t.Errorf("%q, %v", got, err)
			}
		})
	}
	manifest, signature := signed(r)
	if _, err := VerifyProgram(trust.ReleaseKeys{}, manifest, signature, "1.2.3", "darwin", "arm64", nil); codeOf(t, err) != codes.UpdateSignatureInvalid {
		t.Errorf("no key: %v", err)
	}
}
