package install

import (
	"errors"

	"github.com/blue126/remotecc-client/internal/buildinfo"
	"github.com/blue126/remotecc-client/internal/core/bundle"
	"github.com/blue126/remotecc-client/internal/core/trust"
)

// ErrDevBundleKeys means the device bundle keys injected into this
// development build are malformed. No bundle is verified then: falling back
// to the built-in keys alone would hide the mistake.
var ErrDevBundleKeys = errors.New("install: the device bundle keys injected at build time are malformed")

// VerifyBundle checks a delivered device bundle: zipData and digest are the
// contents of device-bundle.zip and device-bundle.sha256. It trusts the
// built-in device bundle keys and, in a development build only, the keys in
// buildinfo.DevBundleKeys. It has no side effects. A rejected bundle is a
// *bundle.Error; malformed injected keys are ErrDevBundleKeys, whatever the
// bundle.
func VerifyBundle(zipData, digest []byte) (*bundle.Bundle, error) {
	keys := trust.EmbeddedBundleKeys()
	if buildinfo.IsDev() && buildinfo.DevBundleKeys != "" {
		var err error
		keys, err = trust.WithExtraBundleKeys(keys, buildinfo.DevBundleKeys)
		if err != nil {
			return nil, ErrDevBundleKeys
		}
	}
	return bundle.Open(zipData, digest, keys)
}
