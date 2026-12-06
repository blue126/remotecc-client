package userfschild

import (
	"io"

	"github.com/blue126/remotecc-client/internal/platform/darwin"
)

// Main performs the operation that args (the arguments after Role) give and
// returns the exit code for the parent. See darwin.RunUserFSChild.
func Main(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	return darwin.RunUserFSChild(args, stdin, stdout, stderr)
}
