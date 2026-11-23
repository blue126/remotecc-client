package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"fmt"

	"golang.org/x/crypto/blake2b"
)

// Signature algorithms of a minisign signature line. Only the prehashed one
// is legal in a device bundle.
const (
	algPrehashed = "ED"
	algLegacy    = "Ed"
	// algKey marks a public key line.
	algKey = "Ed"
)

const (
	untrustedPrefix = "untrusted comment: "
	trustedPrefix   = "trusted comment: "
)

// signer is a signing key that exists only in this process.
type signer struct {
	id   [8]byte
	pub  ed25519.PublicKey
	priv ed25519.PrivateKey
}

func newSigner() (signer, error) {
	var s signer
	var err error
	if _, err = rand.Read(s.id[:]); err != nil {
		return signer{}, err
	}
	s.pub, s.priv, err = ed25519.GenerateKey(rand.Reader)
	return s, err
}

// keyID is the key id as minisign displays it: the 8 bytes read as a
// little-endian number, in upper-case hex.
func (s signer) keyID() string {
	return fmt.Sprintf("%016X", binary.LittleEndian.Uint64(s.id[:]))
}

// publicKeyLine is the base64 line of a minisign public key file.
func (s signer) publicKeyLine() string {
	raw := append([]byte(algKey), s.id[:]...)
	return base64.StdEncoding.EncodeToString(append(raw, s.pub...))
}

// publicKeyFile is a complete minisign public key file.
func (s signer) publicKeyFile() []byte {
	return []byte(untrustedPrefix + "minisign public key " + s.keyID() + "\n" + s.publicKeyLine() + "\n")
}

// signature is a minisign signature file before encoding.
type signature struct {
	untrusted string
	alg       string
	id        [8]byte
	sig       []byte
	trusted   string
	global    []byte
}

// globalInput is the message of the global signature: the 64 signature bytes
// followed by the trusted comment without its prefix and line feed.
func (g signature) globalInput() []byte {
	return append(append([]byte{}, g.sig...), g.trusted...)
}

func (g signature) encode() []byte {
	raw := append([]byte(g.alg), g.id[:]...)
	raw = append(raw, g.sig...)
	b64 := base64.StdEncoding.EncodeToString
	return []byte(untrustedPrefix + g.untrusted + "\n" + b64(raw) + "\n" +
		trustedPrefix + g.trusted + "\n" + b64(g.global) + "\n")
}

// sign signs message with s. id is the key id written into the signature.
func (s signer) sign(message []byte, alg string, id [8]byte, untrusted, trusted string) signature {
	signed := message
	if alg == algPrehashed {
		sum := blake2b.Sum512(message)
		signed = sum[:]
	}
	g := signature{untrusted: untrusted, alg: alg, id: id, trusted: trusted}
	g.sig = ed25519.Sign(s.priv, signed)
	g.global = ed25519.Sign(s.priv, g.globalInput())
	return g
}
