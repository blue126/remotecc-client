package darwin

import (
	"context"
	"errors"
	"net/url"
	"time"

	"github.com/blue126/remotecc-client/internal/port"
)

// openPath is the tool that opens a URL in the default browser.
const openPath = "/usr/bin/open"

// openTimeout bounds a run of open, which returns once the browser has
// started: a first start takes several seconds. [ASSUMPTION]
const openTimeout = 30 * time.Second

// openEnv is the whole environment of open: the PATH of toolEnv alone. open
// hands its environment to the application that it starts, so with toolEnv a
// browser that was not running would start with LC_ALL=C.
var openEnv = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin"}

// Errors of Browser. Neither holds the URL.
var (
	// ErrNotHTTPS reports a URL that is not an https one with a host.
	ErrNotHTTPS = errors.New("darwin: not an https URL")
	// ErrBrowser reports that open did not open the URL.
	ErrBrowser = errors.New("darwin: cannot open the browser")
)

// Browser is the port.Browser of macOS: it runs open.
type Browser struct{ run port.ProcRunner }

var _ port.Browser = (*Browser)(nil)

// NewBrowser returns a Browser that starts open with run.
func NewBrowser(run port.ProcRunner) *Browser { return &Browser{run: run} }

// Open implements port.Browser. It takes https URLs only, so that open never
// gets an option, a file or the scheme of another application.
func (b *Browser) Open(rawURL string) error {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" {
		return ErrNotHTTPS
	}
	ctx, cancel := context.WithTimeout(context.Background(), openTimeout)
	defer cancel()
	// Detached: a browser that open starts outlives the run, and what it
	// prints does not matter.
	res, err := b.run.Run(ctx, port.Cmd{Path: openPath, Args: []string{u.String()}, Env: openEnv, Detached: true})
	if err != nil {
		return fail(ErrBrowser, err)
	}
	if res.ExitCode != 0 {
		return ErrBrowser
	}
	return nil
}
