package paths

import (
	"runtime"
	"strings"
	"testing"
)

func TestControlEndpoint(t *testing.T) {
	want := map[string]string{
		"darwin":  "/Library/Application Support/remotecc/run/remotecc.sock",
		"linux":   "/run/remotecc/remotecc.sock",
		"windows": `\\.\pipe\ProtectedPrefix\Administrators\remotecc\control`,
		"plan9":   "",
	}
	for goos, w := range want {
		got := controlEndpoint(goos)
		if got != w {
			t.Errorf("%s: %q, want %q", goos, got, w)
		}
		// sun_path has 104 bytes on macOS, including the NUL.
		if goos == "darwin" && len(got) > 103 || goos != "windows" && len(got) > 104 {
			t.Errorf("%s: %d bytes, more than a socket path can have", goos, len(got))
		}
		if goos != "windows" && got != "" && !strings.HasPrefix(got, "/") {
			t.Errorf("%s: %q is not absolute", goos, got)
		}
	}
	if len(controlEndpoints) != 3 {
		t.Errorf("%d endpoints, want 3", len(controlEndpoints))
	}
}

func TestControlEndpointIgnoresTheEnvironment(t *testing.T) {
	want := controlEndpoint(runtime.GOOS)
	for _, value := range []string{"", "/elsewhere", "relative"} {
		for _, name := range []string{
			"HOME", "USERPROFILE", "TMPDIR", "TEMP", "XDG_RUNTIME_DIR", "RUNTIME_DIRECTORY",
			"ProgramData", "ProgramFiles", "SystemRoot", "REMOTECC_HOME", "REMOTECC_SOCKET", "GOOS",
		} {
			t.Setenv(name, value)
		}
		if got := ControlEndpoint(); got != want {
			t.Errorf("environment %q: %q, want %q", value, got, want)
		}
	}
}
