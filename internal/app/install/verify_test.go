package install

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/blue126/remotecc-client/internal/buildinfo"
	"github.com/blue126/remotecc-client/internal/core/bundle"
	"github.com/blue126/remotecc-client/internal/core/codes"
)

const vectorDir = "../../../docs/contracts/testdata/bundle-v3"

func readVector(t *testing.T, name string) (zipData, digest []byte) {
	t.Helper()
	var err error
	if zipData, err = os.ReadFile(filepath.Join(vectorDir, name, "device-bundle.zip")); err != nil {
		t.Fatal(err)
	}
	if digest, err = os.ReadFile(filepath.Join(vectorDir, name, "device-bundle.sha256")); err != nil {
		t.Fatal(err)
	}
	return zipData, digest
}

// keyLines returns the second line of every key file in a key set file.
func keyLines(t *testing.T, name string) []string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(vectorDir, name))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	var out []string
	for i := 1; i < len(lines); i += 2 {
		out = append(out, lines[i])
	}
	if len(out) == 0 {
		t.Fatalf("%s has no keys", name)
	}
	return out
}

func setBuild(t *testing.T, version, keys string) {
	t.Helper()
	oldVersion, oldKeys := buildinfo.Version, buildinfo.DevBundleKeys
	t.Cleanup(func() { buildinfo.Version, buildinfo.DevBundleKeys = oldVersion, oldKeys })
	buildinfo.Version, buildinfo.DevBundleKeys = version, keys
}

func TestVerifyBundle(t *testing.T) {
	bundleKeys := strings.Join(keyLines(t, "bundle-keyset.pub"), ",")
	releaseKeys := strings.Join(keyLines(t, "release-keyset.pub"), ",")
	zipData, digest := readVector(t, "ok-base")

	for name, tc := range map[string]struct {
		version, keys string
		want          codes.Code // "" for accepted
		bad           bool       // ErrDevBundleKeys
	}{
		"dev with the bundle keys":     {buildinfo.DevVersion, bundleKeys, "", false},
		"dev with the release keys":    {buildinfo.DevVersion, releaseKeys, codes.BundleSignatureInvalid, false},
		"dev without keys":             {buildinfo.DevVersion, "", codes.BundleSignatureInvalid, false},
		"release with the bundle keys": {"1.2.3", bundleKeys, codes.BundleSignatureInvalid, false},
		"release with bad keys":        {"1.2.3", "x", codes.BundleSignatureInvalid, false},
		"pre-release with bundle keys": {"0.0.0-dev.1", bundleKeys, codes.BundleSignatureInvalid, false},
		"dev with bad keys":            {buildinfo.DevVersion, "x", "", true},
		"dev with one bad key":         {buildinfo.DevVersion, bundleKeys + ",x", "", true},
		"dev with a duplicate key":     {buildinfo.DevVersion, bundleKeys + "," + bundleKeys, "", true},
		"dev with only commas":         {buildinfo.DevVersion, ",", "", true},
	} {
		setBuild(t, tc.version, tc.keys)
		b, err := VerifyBundle(zipData, digest)
		switch {
		case tc.bad:
			if !errors.Is(err, ErrDevBundleKeys) || b != nil {
				t.Errorf("%s: %v, want ErrDevBundleKeys", name, err)
			}
		case tc.want == "":
			if err != nil || b == nil {
				t.Errorf("%s: %v", name, err)
			}
		default:
			var be *bundle.Error
			if !errors.As(err, &be) || be.Code != tc.want || b != nil {
				t.Errorf("%s: %v, want %s", name, err, tc.want)
			}
		}
	}

	// Malformed keys reject every bundle, before any of it is read.
	setBuild(t, buildinfo.DevVersion, "x")
	if _, err := VerifyBundle(nil, nil); !errors.Is(err, ErrDevBundleKeys) {
		t.Errorf("empty input with bad keys: %v", err)
	}
	// With good keys the layers run as usual.
	setBuild(t, buildinfo.DevVersion, bundleKeys)
	var be *bundle.Error
	if _, err := VerifyBundle(zipData, nil); !errors.As(err, &be) || be.Code != codes.BundleInvalid {
		t.Errorf("no digest: %v", err)
	}
}

// TestVerifyBundleVectors runs every contract vector through the entry that
// install will use.
func TestVerifyBundleVectors(t *testing.T) {
	setBuild(t, buildinfo.DevVersion, strings.Join(keyLines(t, "bundle-keyset.pub"), ","))
	entries, err := os.ReadDir(vectorDir)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		n++
		zipData, digest := readVector(t, e.Name())
		_, err := VerifyBundle(zipData, digest)
		ok := strings.HasPrefix(e.Name(), "ok-")
		if ok != (err == nil) {
			t.Errorf("%s: %v", e.Name(), err)
		}
	}
	if n < 30 {
		t.Errorf("only %d vectors", n)
	}
}
