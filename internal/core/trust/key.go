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
	if !acceptablePoint(raw[keyIDSize:]) {
		return PublicKey{}, ErrPublicKey
	}
	return PublicKey{
		id:  KeyID(raw[:keyIDSize]),
		key: ed25519.PublicKey(raw[keyIDSize:]),
	}, nil
}

// smallOrderY lists the y coordinates of the 8 points of small order, as
// 32 little-endian bytes with the sign bit clear: the identity (y = 1), the
// point of order 2 (y = p-1), the two of order 4 (y = 0) and the four of
// order 8 (two values of y, each with two signs of x). The tests derive them
// again from the curve equation.
var smallOrderY = [][32]byte{
	{0x01},
	{0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f},
	{},
	{0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98, 0xf0,
		0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53, 0xfc, 0x05},
	{0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67, 0x0f,
		0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac, 0x03, 0x7a},
}

// acceptablePoint reports whether key is the encoding of an Ed25519 public
// key that may enter a key set: 32 bytes, y below p = 2^255-19 (the only
// canonical encoding) and not one of the points of small order, whatever the
// sign bit. A small-order key lets anyone forge signatures that the standard
// library accepts: with the identity, R = identity and S = 0 verify for every
// message.
func acceptablePoint(key []byte) bool {
	if len(key) != ed25519.PublicKeySize {
		return false
	}
	var y [32]byte
	copy(y[:], key)
	y[31] &= 0x7f
	for _, bad := range smallOrderY {
		if y == bad {
			return false
		}
	}
	return !atLeastP(y)
}

// atLeastP reports whether the little-endian number y, below 2^255, is at
// least p = 2^255-19: y[31] is 0x7f, y[1..30] are 0xff and y[0] is 0xed or
// more.
func atLeastP(y [32]byte) bool {
	if y[31] != 0x7f || y[0] < 0xed {
		return false
	}
	for _, b := range y[1:31] {
		if b != 0xff {
			return false
		}
	}
	return true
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
		if !acceptablePoint(k.key) {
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

// WithExtraBundleKeys returns base with the keys of lines added. lines holds
// the second line of minisign public key files (the base64 of "Ed", key id
// and key), separated by commas or white space. It succeeds or fails as a
// whole: an empty list, a malformed or unacceptable key is ErrPublicKey, and
// a key id that is already in the result is ErrDuplicateKeyID. base is not
// changed. Only development builds may call it, with keys injected at build
// time.
func WithExtraBundleKeys(base BundleKeys, lines string) (BundleKeys, error) {
	fields := strings.FieldsFunc(lines, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t' || r == '\n' || r == '\r'
	})
	if len(fields) == 0 {
		return BundleKeys{}, ErrPublicKey
	}
	keys := make([]PublicKey, 0, len(base.keys)+len(fields))
	for id, key := range base.keys {
		keys = append(keys, PublicKey{id: id, key: key})
	}
	for _, line := range fields {
		k, err := ParsePublicKey([]byte(untrustedPrefix + "injected\n" + line + "\n"))
		if err != nil {
			return BundleKeys{}, err
		}
		keys = append(keys, k)
	}
	return NewBundleKeys(keys...)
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
