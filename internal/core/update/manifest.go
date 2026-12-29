package update

import (
	"encoding/json/v2"
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/blue126/remotecc-client/internal/core/bundle"
	"github.com/blue126/remotecc-client/internal/core/codes"
	"github.com/blue126/remotecc-client/internal/core/trust"
)

// ReleaseSchemaVersion is the release manifest schema version this client
// accepts.
const ReleaseSchemaVersion = 1

// Names of the release assets that carry the manifest and its signature.
const (
	ManifestAsset  = "remotecc-release.json"
	SignatureAsset = ManifestAsset + ".minisig"
)

// ReleaseManifest is remotecc-release.json. The Go types in this file and
// ReleaseConstraints are the only definition of the manifest;
// docs/contracts/release-v1.schema.json is generated from them. Every field
// is required; unknown fields are ignored.
type ReleaseManifest struct {
	SchemaVersion int        `json:"schema_version"`
	Version       string     `json:"version"`
	IssuedAt      string     `json:"issued_at"`
	ExpiresAt     string     `json:"expires_at"`
	Artifacts     []Artifact `json:"artifacts"`
}

// Artifact is one program of a release.
type Artifact struct {
	OS     string `json:"os"`
	Arch   string `json:"arch"`
	SHA256 string `json:"sha256"`
	Size   int    `json:"size"`
}

const (
	releaseTimeLayout = "2006-01-02T15:04:05Z"

	versionNumber   = `(?:0|[1-9][0-9]*)`
	versionPattern  = `^` + versionNumber + `\.` + versionNumber + `\.` + versionNumber + `$`
	timePattern     = `^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$`
	platformPattern = `^[a-z0-9]+$`
	sha256Pattern   = `^[0-9a-f]{64}$`
)

// ReleaseConstraints returns the constraint table: exactly one entry for
// every field of ReleaseManifest and Artifact.
func ReleaseConstraints() []bundle.Constraint {
	const root, artifact = "ReleaseManifest", "Artifact"
	one := 1
	return []bundle.Constraint{
		{Object: root, Field: "schema_version", Const: ReleaseSchemaVersion,
			Description: "Manifest format version."},
		{Object: root, Field: "version", Pattern: versionPattern,
			Description: "Version of the release, X.Y.Z without a v prefix, pre-release or build metadata; each number is below 2^64."},
		{Object: root, Field: "issued_at", Pattern: timePattern,
			Description: "Time at which the manifest was made, before it is signed, UTC, without fractional seconds; must be a real date and time."},
		{Object: root, Field: "expires_at", Pattern: timePattern,
			Description: "Last moment at which the manifest is accepted, in the form of issued_at and later than it; 180 days after issued_at by default."},
		{Object: root, Field: "artifacts", MinItems: &one,
			Description: "The programs of the release; no two items have the same os and arch."},

		{Object: artifact, Field: "os", Pattern: platformPattern,
			Description: "Operating system, as Go names it (GOOS)."},
		{Object: artifact, Field: "arch", Pattern: platformPattern,
			Description: "Processor architecture, as Go names it (GOARCH)."},
		{Object: artifact, Field: "sha256", Pattern: sha256Pattern,
			Description: "sha256 of the raw bytes of the program, 64 lower-case hex digits."},
		{Object: artifact, Field: "size", Minimum: &one,
			Description: "Size of the program in bytes."},
	}
}

// Error is why a release was not accepted, or could not be fetched or
// staged. All of its text is fixed or a name from the contract; nothing in it
// comes from the manifest or from the cause.
type Error struct {
	Code codes.Code
	// Where is the contract name of the offending file, field or input.
	Where string
	// Reason is a fixed explanation.
	Reason string
	// Err is the cause, if there is one. It can hold anything.
	Err error
}

func (e *Error) Error() string { return "update: " + e.Where + ": " + e.Reason }

// Unwrap returns the cause.
func (e *Error) Unwrap() error { return e.Err }

func invalid(where, reason string) *Error {
	return &Error{Code: codes.UpdateManifestInvalid, Where: where, Reason: reason}
}

// Release is a release manifest whose signature and content are good. It may
// have expired or be a downgrade: see CheckUpdate.
type Release struct {
	Version   string
	IssuedAt  time.Time
	ExpiresAt time.Time
	// Artifacts has at least one entry and one per platform at most.
	Artifacts []Artifact
}

// OpenRelease checks the signature of a release manifest, then its content.
// manifest and signature are the contents of remotecc-release.json and
// remotecc-release.json.minisig. It has no side effects. A rejected manifest
// is a nil *Release and an *Error.
func OpenRelease(keys trust.ReleaseKeys, manifest, signature []byte) (*Release, error) {
	if keys.Verify(manifest, signature) != nil {
		return nil, &Error{Code: codes.UpdateSignatureInvalid, Where: SignatureAsset, Reason: "signature is not valid"}
	}
	r, err := parseRelease(manifest)
	if err != nil {
		return nil, err
	}
	return r, nil
}

// artifact returns the program of the release for a platform, if it has one.
func (r *Release) artifact(goos, arch string) (Artifact, bool) {
	i := slices.IndexFunc(r.Artifacts, func(a Artifact) bool { return a.OS == goos && a.Arch == arch })
	if i < 0 {
		return Artifact{}, false
	}
	return r.Artifacts[i], true
}

// VerifyProgram checks that a program is the one of version for a platform
// that a release manifest names, and returns its bytes, which are the only
// ones that were checked. manifest and signature are as for OpenRelease. The
// checks are, in this order: the signature, the content of the manifest, its
// version, which has to be exactly version, the platform, and the size and
// digest of the program. The expiry is not one of them, nor is a downgrade.
//
// read returns the program. It is called once, and only when the checks before
// have passed; limit is the size in the manifest, and read must fail for a
// program that is larger, without reading all of it.
//
// An error is an *Error or that of read.
func VerifyProgram(keys trust.ReleaseKeys, manifest, signature []byte, version, goos, arch string, read func(limit int64) ([]byte, error)) ([]byte, error) {
	r, err := OpenRelease(keys, manifest, signature)
	if err != nil {
		return nil, err
	}
	if r.Version != version {
		return nil, invalid("version", "not that of the program")
	}
	a, ok := r.artifact(goos, arch)
	if !ok {
		return nil, invalid("artifacts", "no program for "+goos+"/"+arch)
	}
	program, err := read(int64(a.Size))
	if err != nil {
		return nil, err
	}
	if err := checkProgram(a, program); err != nil {
		return nil, err
	}
	return program, nil
}

func parseRelease(manifest []byte) (*Release, *Error) {
	// The defaults of encoding/json/v2 refuse duplicate keys and invalid
	// UTF-8, match names by case and ignore unknown fields. A missing field
	// or null leaves the zero value, which no constraint allows.
	var m ReleaseManifest
	if json.Unmarshal(manifest, &m) != nil {
		return nil, invalid(ManifestAsset, "not JSON of the expected form")
	}
	if err := checkFields(reflect.ValueOf(m)); err != nil {
		return nil, err
	}
	if _, err := ParseVersion(m.Version); err != nil {
		return nil, invalid("version", "number too large")
	}
	issued, ok := parseTime(m.IssuedAt)
	if !ok {
		return nil, invalid("issued_at", "not a real date and time")
	}
	expires, ok := parseTime(m.ExpiresAt)
	if !ok {
		return nil, invalid("expires_at", "not a real date and time")
	}
	if !expires.After(issued) {
		return nil, invalid("expires_at", "not later than issued_at")
	}
	seen := map[[2]string]bool{}
	for _, a := range m.Artifacts {
		platform := [2]string{a.OS, a.Arch}
		if seen[platform] {
			return nil, invalid("artifacts", "repeated platform")
		}
		seen[platform] = true
	}
	return &Release{Version: m.Version, IssuedAt: issued, ExpiresAt: expires, Artifacts: m.Artifacts}, nil
}

func parseTime(s string) (time.Time, bool) {
	t, err := time.Parse(releaseTimeLayout, s)
	return t, err == nil && t.Year() >= 1
}

// fieldRule is a Constraint with its pattern compiled.
type fieldRule struct {
	bundle.Constraint
	pattern *regexp.Regexp
}

// fieldRules maps "Type.field" to the rule of the field.
var fieldRules = sync.OnceValue(func() map[string]fieldRule {
	rules := map[string]fieldRule{}
	for _, c := range ReleaseConstraints() {
		r := fieldRule{Constraint: c}
		if c.Pattern != "" {
			r.pattern = regexp.MustCompile(c.Pattern)
		}
		rules[c.Object+"."+c.Field] = r
	}
	return rules
})

// checkFields checks every field of the struct v, and of the structs in its
// lists, against the constraint table. It panics when types and table do not
// match, which the package tests rule out.
func checkFields(v reflect.Value) *Error {
	t := v.Type()
	for i := range t.NumField() {
		name, _, _ := strings.Cut(t.Field(i).Tag.Get("json"), ",")
		r, ok := fieldRules()[t.Name()+"."+name]
		if !ok {
			panic(fmt.Sprintf("update: no constraint for %s.%s", t.Name(), name))
		}
		f := v.Field(i)
		if r.Const != nil && r.Const != f.Interface() {
			return invalid(name, "not the required value")
		}
		switch f.Kind() {
		case reflect.String:
			if r.pattern != nil && !r.pattern.MatchString(f.String()) {
				return invalid(name, "wrong format")
			}
		case reflect.Int:
			if r.Minimum != nil && f.Int() < int64(*r.Minimum) {
				return invalid(name, "out of range")
			}
		case reflect.Slice:
			if r.MinItems != nil && f.Len() < *r.MinItems {
				return invalid(name, "too few items")
			}
			for j := range f.Len() {
				if err := checkFields(f.Index(j)); err != nil {
					return err
				}
			}
		default:
			panic(fmt.Sprintf("update: unsupported type of %s.%s", t.Name(), name))
		}
	}
	return nil
}

// CheckUpdate checks whether the release may be installed at now: first that
// its manifest has not expired, then that it is no downgrade. current is the
// version of this program and highest the highest_release of
// antirollback.json, empty when none is recorded. When either of them cannot
// be parsed, the release is refused with INTERNAL_ERROR: whether it is a
// downgrade cannot be told. A refusal is an *Error.
func (r *Release) CheckUpdate(now time.Time, current, highest string) error {
	if now.After(r.ExpiresAt) {
		return &Error{Code: codes.UpdateManifestExpired, Where: "expires_at", Reason: "the manifest has expired"}
	}
	// IsDowngrade takes an empty version as none recorded, which must not
	// happen to the current one. Both are checked before either is compared.
	if _, err := ParseVersion(current); err != nil {
		return &Error{Code: codes.InternalError, Where: "current version", Reason: "not a semantic version"}
	}
	if highest != "" {
		if _, err := ParseVersion(highest); err != nil {
			return &Error{Code: codes.InternalError, Where: "highest_release", Reason: "not a semantic version"}
		}
	}
	for _, base := range []string{current, highest} {
		down, err := IsDowngrade(r.Version, base)
		if err != nil {
			return &Error{Code: codes.InternalError, Where: "version", Reason: "not a semantic version"}
		}
		if down {
			return &Error{Code: codes.UpdateDowngradeRejected, Where: "version", Reason: "lower than the current or highest seen version"}
		}
	}
	return nil
}
