package buildinfo

// DevVersion is the version reported by builds that did not inject one.
const DevVersion = "0.0.0-dev"

// Version is the semver of this build. Release builds set it with
//
//	-ldflags "-X github.com/blue126/remotecc-client/internal/buildinfo.Version=1.2.3"
//
// It must stay a string literal initializer so the linker can override it.
var Version = "0.0.0-dev"

// IsDev reports whether this is a development build (no version injected).
func IsDev() bool {
	return Version == DevVersion
}

// DevBundleKeys holds extra device bundle public keys that a development
// build trusts besides the built-in ones: the second line of minisign public
// key files, separated by commas or white space. It is set with
//
//	-ldflags "-X github.com/blue126/remotecc-client/internal/buildinfo.DevBundleKeys=RWQ...,RWQ..."
//
// (make DEV_BUNDLE_KEYS=...). Builds whose Version is not DevVersion ignore
// it. It must stay a string literal initializer so the linker can override
// it.
var DevBundleKeys = ""
