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
