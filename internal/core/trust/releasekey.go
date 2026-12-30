package trust

import (
	"bytes"
	"crypto/ed25519"
)

// embeddedReleaseKey is the owner's release public key: the second line of
// its minisign public key file, an Ed25519 key ("minisign -G -E"). It
// verifies release manifests and nothing else. Its key id is
// A63574EB72E7FCE9; the private key is only in the owner's hands.
//
// It is a constant, so that no build flag can replace it. Keep it on one line
// in exactly this form: scripts/check-release-key reads it from the source of
// two releases and refuses a release whose key differs from the previous one,
// unless scripts/release-key-changes registers that change.
const embeddedReleaseKey = "RWTp/Ody63Q1pmHzT99R92n8o+If2eGjVsTEHCcPuimnOIJ4a+0nkCWa"

// ReleaseKeys is the set of public keys that verify release manifests; it
// holds one key at most. It is built differently from BundleKeys on purpose:
// Go then refuses to convert one into the other. The zero value is the empty
// set, which verifies nothing.
type ReleaseKeys struct {
	key PublicKey
}

// NewReleaseKeys returns the set of the given key. Production code must use
// EmbeddedReleaseKeys instead.
func NewReleaseKeys(key PublicKey) (ReleaseKeys, error) {
	if !acceptablePoint(key.key) {
		return ReleaseKeys{}, ErrPublicKey
	}
	return ReleaseKeys{key: PublicKey{id: key.id, key: bytes.Clone(key.key)}}, nil
}

// EmbeddedReleaseKeys returns the release key set built into the program.
func EmbeddedReleaseKeys() ReleaseKeys {
	set, err := parseReleaseKey(embeddedReleaseKey)
	if err != nil {
		// No usable key is built in; trust nothing.
		return ReleaseKeys{}
	}
	return set
}

// parseReleaseKey parses the second line of a public key file.
func parseReleaseKey(line string) (ReleaseKeys, error) {
	k, err := ParsePublicKey([]byte(untrustedPrefix + "release key\n" + line + "\n"))
	if err != nil {
		return ReleaseKeys{}, err
	}
	return NewReleaseKeys(k)
}

// Verify checks that signature, the content of a minisign signature file, is
// a signature of message by the release key. Every failure is ErrSignature.
func (k ReleaseKeys) Verify(message, signature []byte) error {
	return verify(message, signature, func(id KeyID) (ed25519.PublicKey, bool) {
		return k.key.key, k.key.key != nil && id == k.key.id
	})
}
