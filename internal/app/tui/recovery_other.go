//go:build !darwin

package tui

// recovery is empty: when the daemon does not run, the screen shows the
// next step of the registry.
const recovery = ""
