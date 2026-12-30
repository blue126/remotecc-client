package trust

import (
	"bytes"
	"crypto/ed25519"
	"os"
	"reflect"
	"regexp"
	"testing"
)

func releaseSetOf(t testing.TB, k testKey) ReleaseKeys {
	t.Helper()
	set, err := NewReleaseKeys(k.public(t))
	if err != nil {
		t.Fatal(err)
	}
	return set
}

// needReleaseKey fails the test while the owner's key is not embedded. The
// tests that use it must not be skipped: a build without the key must not be
// released.
func needReleaseKey(t *testing.T) PublicKey {
	t.Helper()
	if embeddedReleaseKey == "" {
		t.Fatal("embeddedReleaseKey is empty: the owner's release public key is still missing")
	}
	k, err := ParsePublicKey([]byte(untrustedPrefix + "x\n" + embeddedReleaseKey + "\n"))
	if err != nil {
		t.Fatalf("embeddedReleaseKey: %v", err)
	}
	return k
}

func TestReleaseKeysVerify(t *testing.T) {
	release, bundleKey, sameID := newTestKey(1), newTestKey(2), newTestKey(3)
	sameID.id = release.id
	set := releaseSetOf(t, release)
	m := []byte("message")
	good := release.sign(m, "ED", release.id, "c")
	if err := set.Verify(m, good); err != nil {
		t.Errorf("signed by the release key: %v", err)
	}
	// The bundle key does verify, in its own set.
	bundleSig := bundleKey.sign(m, "ED", bundleKey.id, "c")
	if err := setOf(t, bundleKey).Verify(m, bundleSig); err != nil {
		t.Errorf("bundle key in the bundle set: %v", err)
	}
	for name, tc := range map[string]struct {
		message, sig []byte
	}{
		"changed message":         {[]byte("messagf"), good},
		"unknown key id":          {m, release.sign(m, "ED", KeyID{9}, "c")},
		"same id, another key":    {m, sameID.sign(m, "ED", sameID.id, "c")},
		"bundle key":              {m, bundleSig},
		"legacy algorithm":        {m, release.sign(m, "Ed", release.id, "c")},
		"empty signature":         {m, nil},
		"zero key id, other key":  {m, bundleKey.sign(m, "ED", KeyID{}, "c")},
		"trusted comment changed": {m, bytes.Replace(good, []byte("comment: c\n"), []byte("comment: d\n"), 1)},
	} {
		if err := set.Verify(tc.message, tc.sig); err != ErrSignature {
			t.Errorf("%s: %v, want ErrSignature", name, err)
		}
		if err := (ReleaseKeys{}).Verify(tc.message, tc.sig); err != ErrSignature {
			t.Errorf("%s, empty set: %v, want ErrSignature", name, err)
		}
	}
	if err := (ReleaseKeys{}).Verify(m, good); err != ErrSignature {
		t.Errorf("empty set: %v", err)
	}
}

func TestNewReleaseKeys(t *testing.T) {
	if set, err := NewReleaseKeys(PublicKey{}); err != ErrPublicKey || set.key.key != nil {
		t.Errorf("zero key: %v", err)
	}
	// The set holds its own copy.
	k := newTestKey(1)
	pub := k.public(t)
	set, err := NewReleaseKeys(pub)
	if err != nil {
		t.Fatal(err)
	}
	clear(pub.key)
	if err := set.Verify([]byte("m"), k.sign([]byte("m"), "ED", k.id, "c")); err != nil {
		t.Errorf("after changing the input: %v", err)
	}
	for name, line := range map[string]string{
		"empty": "", "malformed": "RWQ", "two lines": "RWQ\nRWQ",
		// What "minisign -G" makes without -E since 2.0: not Ed25519.
		"SLH-DSA key": "U0znkw1ffeU/kzbJqTSol0+QFqpXhizEuhyz8zfrCgA41NTRKMPPgVQP",
	} {
		if set, err := parseReleaseKey(line); err != ErrPublicKey || set.key.key != nil {
			t.Errorf("%s: %v, want ErrPublicKey", name, err)
		}
	}
}

// TestKeySetsAreNotConvertible: not even an explicit conversion turns one
// key set into the other.
func TestKeySetsAreNotConvertible(t *testing.T) {
	b, r := reflect.TypeFor[BundleKeys](), reflect.TypeFor[ReleaseKeys]()
	if b.ConvertibleTo(r) || r.ConvertibleTo(b) {
		t.Error("BundleKeys and ReleaseKeys convert into each other")
	}
}

// ---- the owner's key ----

// builtInReleaseKeyID is the key id of embeddedReleaseKey. Whoever changes the
// key changes this line too, and testdata/release-key-check.txt.minisig.
const builtInReleaseKeyID = "A63574EB72E7FCE9"

func TestEmbeddedReleaseKey(t *testing.T) {
	want := needReleaseKey(t)
	if want.id.String() != builtInReleaseKeyID {
		t.Errorf("embedded key id = %s, want %s", want.id, builtInReleaseKeyID)
	}
	got := EmbeddedReleaseKeys().key
	if got.id != want.id || !bytes.Equal(got.key, want.key) {
		t.Errorf("the embedded set holds key %s, not the constant's %s", got.id, want.id)
	}
	for id, key := range EmbeddedBundleKeys().keys {
		if id == got.id || bytes.Equal(key, got.key) {
			t.Errorf("the release key %s is also the device bundle key %s", got.id, id)
		}
	}
	if len(got.key) != ed25519.PublicKeySize {
		t.Errorf("the key has %d bytes", len(got.key))
	}
}

// TestReleaseKeyLine: scripts/check-release-key recognizes the declaration.
// test/releasekey runs the script itself on this file.
func TestReleaseKeyLine(t *testing.T) {
	needReleaseKey(t)
	src, err := os.ReadFile("releasekey.go")
	if err != nil {
		t.Fatal(err)
	}
	line := regexp.MustCompile(`(?m)^const embeddedReleaseKey = "(RW[QRST][A-Za-z0-9+/]{53})"$`)
	m := line.FindAllSubmatch(src, -1)
	if len(m) != 1 || string(m[0][1]) != embeddedReleaseKey {
		t.Errorf("releasekey.go has %d declarations in the form the script reads, want 1", len(m))
	}
}

// TestReleaseKeyPair: the owner signed testdata/release-key-check.txt with
// the real private key, which proves that the embedded key belongs to it.
func TestReleaseKeyPair(t *testing.T) {
	needReleaseKey(t)
	message, err := os.ReadFile("testdata/release-key-check.txt")
	if err != nil {
		t.Fatal(err)
	}
	signature, err := os.ReadFile("testdata/release-key-check.txt.minisig")
	if err != nil {
		t.Fatalf("the owner's signature is missing: %v", err)
	}
	if err := EmbeddedReleaseKeys().Verify(message, signature); err != nil {
		t.Errorf("the embedded key does not verify the owner's signature: %v", err)
	}
}
