package trust

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

// Errors about public keys and key sets. They never carry key file content.
var (
	// ErrPublicKey means a public key file is malformed.
	ErrPublicKey = errors.New("trust: malformed minisign public key")
	// ErrDuplicateKeyID means two keys of one set share a key id.
	ErrDuplicateKeyID = errors.New("trust: duplicate key id in key set")
)

const (
	untrustedPrefix = "untrusted comment: "

	// keyAlgorithm marks a public key, whatever algorithm signs with it.
	keyAlgorithm = "Ed"
	keyIDSize    = 8
	keyLineSize  = len(keyAlgorithm) + keyIDSize + ed25519.PublicKeySize
)

// embeddedBundleKeys is the built-in device bundle key set: minisign public
// key files, one directly after another. It is empty because the issuer's
// key has not been provided yet; an empty set rejects every bundle.
const embeddedBundleKeys = ""

// KeyID identifies a key, as the 8 little-endian bytes minisign stores.
type KeyID [keyIDSize]byte

// String returns the key id as minisign displays it: an upper-case hex
// number.
func (id KeyID) String() string {
	return fmt.Sprintf("%016X", binary.LittleEndian.Uint64(id[:]))
}

// PublicKey is a minisign public key. The zero value is not a key.
type PublicKey struct {
	id  KeyID
	key ed25519.PublicKey
}

// ID returns the key id.
func (k PublicKey) ID() KeyID { return k.id }

// ParsePublicKey parses the content of a minisign public key file: exactly
// two lines ending in LF. A malformed file is ErrPublicKey.
func ParsePublicKey(file []byte) (PublicKey, error) {
	lines, ok := splitLines(file, 2)
	if !ok || !bytes.HasPrefix(lines[0], []byte(untrustedPrefix)) {
		return PublicKey{}, ErrPublicKey
	}
	raw, ok := decodeBase64(lines[1], keyLineSize)
	if !ok || string(raw[:len(keyAlgorithm)]) != keyAlgorithm {
		return PublicKey{}, ErrPublicKey
	}
	raw = raw[len(keyAlgorithm):]
	return PublicKey{
		id:  KeyID(raw[:keyIDSize]),
		key: ed25519.PublicKey(raw[keyIDSize:]),
	}, nil
}

// BundleKeys is a set of public keys that verify device bundles. It is a
// type of its own so that a set for another purpose cannot take its place.
// The zero value is the empty set, which verifies nothing.
type BundleKeys struct {
	keys map[KeyID]ed25519.PublicKey
}

// NewBundleKeys returns the set of the given keys. Production code outside
// this package must use EmbeddedBundleKeys instead.
func NewBundleKeys(keys ...PublicKey) (BundleKeys, error) {
	set := BundleKeys{keys: make(map[KeyID]ed25519.PublicKey, len(keys))}
	for _, k := range keys {
		if len(k.key) != ed25519.PublicKeySize {
			return BundleKeys{}, ErrPublicKey
		}
		if _, dup := set.keys[k.id]; dup {
			return BundleKeys{}, ErrDuplicateKeyID
		}
		set.keys[k.id] = bytes.Clone(k.key)
	}
	return set, nil
}

// EmbeddedBundleKeys returns the device bundle key set built into the
// program.
func EmbeddedBundleKeys() BundleKeys {
	set, err := parseBundleKeys(embeddedBundleKeys)
	if err != nil {
		// Unreachable while the package tests pass; trust nothing.
		return BundleKeys{}
	}
	return set
}

// parseBundleKeys parses concatenated two-line public key files.
func parseBundleKeys(text string) (BundleKeys, error) {
	lines := strings.SplitAfter(text, "\n")
	if lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	if len(lines)%2 != 0 {
		return BundleKeys{}, ErrPublicKey
	}
	var keys []PublicKey
	for i := 0; i < len(lines); i += 2 {
		k, err := ParsePublicKey([]byte(lines[i] + lines[i+1]))
		if err != nil {
			return BundleKeys{}, err
		}
		keys = append(keys, k)
	}
	return NewBundleKeys(keys...)
}

// splitLines splits data into exactly n lines that all end in LF, not CRLF,
// and returns them without the LF.
func splitLines(data []byte, n int) ([][]byte, bool) {
	if bytes.Contains(data, []byte("\r\n")) {
		return nil, false
	}
	lines := bytes.Split(data, []byte("\n"))
	if len(lines) != n+1 || len(lines[n]) != 0 {
		return nil, false
	}
	return lines[:n], true
}

// decodeBase64 decodes standard padded base64 of exactly size bytes and
// accepts only the canonical encoding: encoding/base64 skips line breaks, so
// the result is encoded again and compared.
func decodeBase64(text []byte, size int) ([]byte, bool) {
	if len(text) != base64.StdEncoding.EncodedLen(size) {
		return nil, false
	}
	raw, err := base64.StdEncoding.DecodeString(string(text))
	if err != nil || len(raw) != size || base64.StdEncoding.EncodeToString(raw) != string(text) {
		return nil, false
	}
	return raw, true
}
