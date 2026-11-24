package paths

import "runtime"

// controlEndpoints is the control endpoint per operating system.
//
// On macOS it is not under /var/run: /var is a symbolic link and
// /private/var/run is writable by the group daemon. On Windows the prefix
// keeps ordinary accounts from creating a pipe of this name first; who may
// connect is up to the security descriptor of the pipe.
var controlEndpoints = map[string]string{
	"darwin":  "/Library/Application Support/remotecc/run/remotecc.sock",
	"linux":   "/run/remotecc/remotecc.sock",
	"windows": `\\.\pipe\ProtectedPrefix\Administrators\remotecc\control`,
}

// ControlEndpoint returns the control endpoint: the path of a Unix socket,
// or the name of a named pipe on Windows. It is a constant of the operating
// system and empty on one that is not supported.
func ControlEndpoint() string { return controlEndpoint(runtime.GOOS) }

func controlEndpoint(goos string) string { return controlEndpoints[goos] }
