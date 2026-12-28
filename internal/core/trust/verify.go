package trust

import (
	"bytes"
	"crypto/ed25519"
	"errors"

	"golang.org/x/crypto/blake2b"
)

// ErrSignature is every way a signature can fail: a malformed signature
// file, the wrong algorithm, an unknown key or a signature that does not
// match. It carries nothing from the input.
var ErrSignature = errors.New("trust: signature is not valid")

const (
	trustedPrefix = "trusted comment: "

	// signatureAlgorithm is the prehashed algorithm; the legacy "Ed" is
	// rejected even when the signature itself is valid.
	signatureAlgorithm = "ED"
	signatureLineSize  = len(signatureAlgorithm) + keyIDSize + ed25519.SignatureSize
)

// signatureFile is a parsed minisign signature file.
type signatureFile struct {
	id             KeyID
	signature      []byte
	trustedComment []byte
	global         []byte
}

func parseSignature(file []byte) (signatureFile, bool) {
	lines, ok := splitLines(file, 4)
	if !ok || !bytes.HasPrefix(lines[0], []byte(untrustedPrefix)) {
		return signatureFile{}, false
	}
	raw, ok := decodeBase64(lines[1], signatureLineSize)
	if !ok || string(raw[:len(signatureAlgorithm)]) != signatureAlgorithm {
		return signatureFile{}, false
	}
	raw = raw[len(signatureAlgorithm):]
	// The trusted comment is signed as it stands, spaces included.
	comment, ok := bytes.CutPrefix(lines[2], []byte(trustedPrefix))
	if !ok {
		return signatureFile{}, false
	}
	global, ok := decodeBase64(lines[3], ed25519.SignatureSize)
	if !ok {
		return signatureFile{}, false
	}
	return signatureFile{
		id:             KeyID(raw[:keyIDSize]),
		signature:      raw[keyIDSize:],
		trustedComment: comment,
		global:         global,
	}, true
}

// Verify checks that signature, the content of a minisign signature file,
// is a signature of message by the key of the set that the signature names.
// No other key is tried. Every failure is ErrSignature.
func (k BundleKeys) Verify(message, signature []byte) error {
	return verify(message, signature, func(id KeyID) (ed25519.PublicKey, bool) {
		key, ok := k.keys[id]
		return key, ok
	})
}

// verify checks signature over message with the key that find returns for the
// key id the signature names. Every failure is ErrSignature.
func verify(message, signature []byte, find func(KeyID) (ed25519.PublicKey, bool)) error {
	sig, ok := parseSignature(signature)
	if !ok {
		return ErrSignature
	}
	key, ok := find(sig.id)
	if !ok {
		return ErrSignature
	}
	digest := blake2b.Sum512(message)
	if !ed25519.Verify(key, digest[:], sig.signature) {
		return ErrSignature
	}
	if !ed25519.Verify(key, append(bytes.Clone(sig.signature), sig.trustedComment...), sig.global) {
		return ErrSignature
	}
	return nil
}
