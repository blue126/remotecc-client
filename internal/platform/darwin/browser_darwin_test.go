package darwin

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/blue126/remotecc-client/internal/port"
	"github.com/blue126/remotecc-client/internal/port/fake"
)

// R10: open gets the URL as its only argument, by its absolute path and
// without the environment of the caller; PATH alone, as the browser it
// starts gets the same and must not run with the C locale.
func TestBrowserOpen(t *testing.T) {
	const url = "https://192.0.2.10:8443/"
	run := &fake.ProcRunner{}
	if err := NewBrowser(run).Open(url); err != nil {
		t.Fatal(err)
	}
	if len(run.Calls) != 1 {
		t.Fatalf("%d runs", len(run.Calls))
	}
	if c := run.Calls[0]; c.Path != "/usr/bin/open" || !slices.Equal(c.Args, []string{url}) || c.InheritEnv || !slices.Equal(c.Env, []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin"}) || !c.Detached {
		t.Errorf("%+v", c)
	}
}

// R10: anything but an https URL is refused before open runs.
func TestBrowserRefuses(t *testing.T) {
	for _, url := range []string{
		"", "-a", "--args", "/etc/passwd", "file:///etc/passwd", "http://192.0.2.10:8443/", "vnc://192.0.2.10",
		"https:", "https:///x", "https:192.0.2.10", "//192.0.2.10:8443/", " https://192.0.2.10/", "https://192.0.2.10/\n",
	} {
		run := &fake.ProcRunner{}
		if err := NewBrowser(run).Open(url); !errors.Is(err, ErrNotHTTPS) || len(run.Calls) != 0 {
			t.Errorf("%q: %v, %d runs", url, err, len(run.Calls))
		}
	}
}

// R10: a failure of open is an error, with its cause when there is one.
func TestBrowserFails(t *testing.T) {
	start := errors.New("no such file")
	for name, tc := range map[string]struct {
		res   port.Result
		err   error
		cause error
	}{
		"exit code":     {res: port.Result{ExitCode: 1}},
		"does not run":  {err: start, cause: start},
		"does not come": {err: context.DeadlineExceeded, cause: context.DeadlineExceeded},
	} {
		run := &fake.ProcRunner{Handler: func(context.Context, port.Cmd) (port.Result, error) { return tc.res, tc.err }}
		err := NewBrowser(run).Open("https://192.0.2.10:8443/")
		if !errors.Is(err, ErrBrowser) || tc.cause != nil && !errors.Is(err, tc.cause) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
