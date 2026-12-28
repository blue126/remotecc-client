// Package fakerelease makes releases of the client for tests: the manifest,
// its signature by a test key and the URLs. It deals in bytes only; each test
// makes the set of trusted keys itself, in a _test.go file, since no
// production file may (internal/archtest).
package fakerelease

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"runtime"
	"strings"
	"time"

	"golang.org/x/crypto/blake2b"
)

// Prefix is what the URL of every download starts with, and the other two are
// the URLs of the newest manifest and its signature.
const (
	Prefix       = "https://github.com/blue126/remotecc-client/releases/"
	ManifestURL  = Prefix + "latest/download/remotecc-release.json"
	SignatureURL = ManifestURL + ".minisig"
)

// Signer signs in minisign's format, with a key from a fixed seed.
type Signer struct {
	id   [8]byte
	priv ed25519.PrivateKey
}

// NewSigner returns the Signer with the key ID that id gives and the key that
// seed gives.
func NewSigner(id, seed byte) Signer {
	return Signer{[8]byte{id, 2, 3, 4, 5, 6, 7, 8}, ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, ed25519.SeedSize))}
}

func b64(parts ...[]byte) string { return base64.StdEncoding.EncodeToString(bytes.Join(parts, nil)) }

// Public returns the public key file.
func (s Signer) Public() []byte {
	return []byte("untrusted comment: x\n" + b64([]byte("Ed"), s.id[:], s.priv.Public().(ed25519.PublicKey)) + "\n")
}

// Sign returns the signature file for message.
func (s Signer) Sign(message []byte) []byte {
	sum := blake2b.Sum512(message)
	sig := ed25519.Sign(s.priv, sum[:])
	global := ed25519.Sign(s.priv, append(bytes.Clone(sig), 'c'))
	return []byte("untrusted comment: y\n" + b64([]byte("ED"), s.id[:], sig) + "\ntrusted comment: c\n" + b64(global) + "\n")
}

// Release is a release with one program.
type Release struct {
	Version         string
	Issued, Expires time.Time
	// OS and Arch are the platform of the program; empty means this one.
	OS, Arch string
	Program  []byte
}

func (r Release) platform() (goos, arch string) {
	goos, arch = r.OS, r.Arch
	if goos == "" {
		goos = runtime.GOOS
	}
	if arch == "" {
		arch = runtime.GOARCH
	}
	return goos, arch
}

// Manifest returns remotecc-release.json.
func (r Release) Manifest() []byte {
	const layout = "2006-01-02T15:04:05Z"
	goos, arch := r.platform()
	sum := sha256.Sum256(r.Program)
	return fmt.Appendf(nil, `{"schema_version":1,"version":%q,"issued_at":%q,"expires_at":%q,"artifacts":[{"os":%q,"arch":%q,"sha256":%q,"size":%d}]}`,
		r.Version, r.Issued.UTC().Format(layout), r.Expires.UTC().Format(layout), goos, arch, hex.EncodeToString(sum[:]), len(r.Program))
}

// ProgramURL is the URL of the program.
func (r Release) ProgramURL() string {
	goos, arch := r.platform()
	name := strings.Join([]string{"remotecc", goos, arch}, "_")
	if goos == "windows" {
		name += ".exe"
	}
	return Prefix + "download/v" + r.Version + "/" + name
}

// Bodies returns the three files by URL, as the newest release, signed by s.
func (r Release) Bodies(s Signer) map[string][]byte {
	manifest := r.Manifest()
	return map[string][]byte{ManifestURL: manifest, SignatureURL: s.Sign(manifest), r.ProgramURL(): r.Program}
}
