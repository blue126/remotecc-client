package install

import "testing"

// Only the fixed macOS system links are resolved before UserFS sees a path.
func TestSystemLinksResolved(t *testing.T) {
	for in, want := range map[string]string{
		"/tmp/device-bundle.zip":             "/private/tmp/device-bundle.zip",
		"/var/folders/x/device-bundle.zip":   "/private/var/folders/x/device-bundle.zip",
		"/tmpx/device-bundle.zip":            "/tmpx/device-bundle.zip",
		"/Users/alice/tmp/device-bundle.zip": "/Users/alice/tmp/device-bundle.zip",
		"":                                   "",
	} {
		if got := systemLinksResolved(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}
