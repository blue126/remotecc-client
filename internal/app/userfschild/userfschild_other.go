//go:build !darwin

package userfschild

import (
	"fmt"
	"io"
)

// exitUnsupported is the exit code where the role has no implementation.
// It is the one of the macOS child.
const exitUnsupported = 79

// Main reports that this operating system has no UserFS child.
func Main(_ []string, _ io.Reader, _, stderr io.Writer) int {
	fmt.Fprintln(stderr, "userfs: not supported on this operating system")
	return exitUnsupported
}
