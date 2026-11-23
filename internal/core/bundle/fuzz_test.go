package bundle

import (
	"errors"
	"testing"
)

// FuzzOpen mutates whole bundles. With fix set the digest follows the zip, so
// that a mutation gets past layer 1. A changed manifest or signature stops at
// layer 3; FuzzManifest and FuzzInnerFiles cover the parsing behind it.
func FuzzOpen(f *testing.F) {
	for _, v := range vectors(f) {
		f.Add(v.zip, v.digest, true)
		f.Add(v.zip, v.digest, false)
	}
	z, dg := newDraft(f).build(f)
	f.Add(z, dg, true)
	keys := vectorKeys(f, "bundle-keyset.pub")
	f.Fuzz(func(t *testing.T, zipData, digest []byte, fix bool) {
		if fix {
			digest = []byte(sha(zipData) + "\n")
		}
		b, err := Open(zipData, digest, keys)
		if err == nil {
			if b == nil {
				t.Error("neither a bundle nor an error")
			}
			return
		}
		var e *Error
		if b != nil || !errors.As(err, &e) || !contractNames()[e.Where] || e.Layer < LayerOuterDigest || e.Layer > LayerContent {
			t.Errorf("bundle %v, error %v", b != nil, err)
		}
	})
}
