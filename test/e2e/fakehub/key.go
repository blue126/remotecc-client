package fakehub

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"testing"
)

// Key is a throwaway WireGuard key pair.
type Key struct {
	Private, Public [32]byte
}

// NewKey returns a new key pair.
func NewKey(t testing.TB) Key {
	t.Helper()
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return Key{Private: [32]byte(k.Bytes()), Public: [32]byte(k.PublicKey().Bytes())}
}

// File returns the private key in the format of wg.key.
func (k Key) File() []byte {
	return []byte(base64.StdEncoding.EncodeToString(k.Private[:]) + "\n")
}

func hexKey(k [32]byte) string { return hex.EncodeToString(k[:]) }
