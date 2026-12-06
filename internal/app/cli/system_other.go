//go:build !darwin

package cli

// SystemDeps returns Deps with the adapters of the operating system. There
// are none for this one yet: status and verify answer
// UNSUPPORTED_ENVIRONMENT.
func SystemDeps() Deps { return Deps{} }
