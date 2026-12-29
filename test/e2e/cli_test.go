package e2e

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/blue126/remotecc-client/internal/app/cli"
	"github.com/blue126/remotecc-client/internal/app/daemon"
	"github.com/blue126/remotecc-client/internal/app/install"
	"github.com/blue126/remotecc-client/internal/app/tui"
	"github.com/blue126/remotecc-client/internal/core/codes"
	"github.com/blue126/remotecc-client/internal/port/fake"
	"github.com/blue126/remotecc-client/test/e2e/fakehub"
)

// typed is an input that somebody types on, and counts how often it is read.
type typed struct{ reads int }

func (r *typed) Read(p []byte) (int, error) {
	r.reads++
	return copy(p, "y\nq\n"), nil
}

// times are what differs between two runs that are the same otherwise.
var times = regexp.MustCompile(`\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ|\d{8}-\d{6}`)

// TestCommandsReadNoInput runs every subcommand on a computer whose standard
// input is empty, and on one where somebody types: the results are the same,
// and nobody reads what was typed (R14.3). Entering the workspace, without a
// subcommand, is the one use of the input (internal/archtest).
func TestCommandsReadNoInput(t *testing.T) {
	order := [][]string{
		{"version"}, {"install"}, {"daemon"}, {"status"}, {"status", "--logs"}, {"verify"}, {"check-update"}, {"apply-update"}, {"uninstall"},
	}
	for _, c := range cli.Commands() {
		if !slices.ContainsFunc(order, func(args []string) bool { return args[0] == c.Name }) {
			t.Errorf("the test does not run %s", c.Name)
		}
	}
	results := func(input io.Reader) map[string]string {
		c := newComputer(t, fakehub.Options{})
		root := cli.Deps{
			Version: "1.2.3", Env: c.env,
			Daemon: func(ctx context.Context) error {
				return daemon.Run(ctx, daemon.Deps{Version: "1.2.3", Roots: roots(), Lock: c.machine.lock, FS: c.fs, Clock: systemClock{}})
			},
			Install:   func(req install.Request) install.Result { return install.Run(c.deps, req) },
			Uninstall: func() install.Result { return install.Uninstall(c.deps) },
		}
		out := map[string]string{}
		for _, args := range order {
			deps := c.employee()
			if slices.Contains([]string{"install", "uninstall", "daemon"}, args[0]) {
				deps = root
			}
			deps.Stdin = input
			var stdout, stderr bytes.Buffer
			exit := cli.Main(args, &stdout, &stderr, deps)
			out[strings.Join(args, " ")] = times.ReplaceAllString(fmt.Sprintf("%d\n%s%s", exit, stdout.String(), stderr.String()), "TIME")
		}
		return out
	}
	empty := results(strings.NewReader(""))
	keyboard := &typed{}
	with := results(keyboard)
	for args, want := range empty {
		if with[args] != want {
			t.Errorf("%s: with an input\n%s\nwithout one\n%s", args, with[args], want)
		}
	}
	if keyboard.reads != 0 {
		t.Errorf("the input was read %d times", keyboard.reads)
	}
	// They did run, and not only fail alike.
	for args, code := range map[string]codes.Code{
		"install": codes.Installed, "status": codes.OK, "verify": codes.ConnectionVerified, "daemon": codes.AlreadyRunning, "uninstall": codes.OK,
	} {
		if !strings.Contains(empty[args], `"code":"`+string(code)+`"`) {
			t.Errorf("%s: %s, want %s", args, empty[args], code)
		}
	}
}

// screenText is what the status screen has drawn so far.
type screenText struct {
	mu   sync.Mutex
	text bytes.Buffer
}

func (s *screenText) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.text.Write(p)
}

func (s *screenText) has(text string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return bytes.Contains(s.text.Bytes(), []byte(text))
}

// TestScreenOpensDesktop has the employee open the desktop of the workspace
// from the status screen after an install.
func TestScreenOpensDesktop(t *testing.T) {
	c := newComputer(t, fakehub.Options{})
	c.install(codes.Installed)
	browser := &fake.Browser{}
	deps := c.employee()
	screen := &screenText{}
	t.Cleanup(func() {
		if t.Failed() {
			screen.mu.Lock()
			defer screen.mu.Unlock()
			t.Logf("the screen was sent %q", screen.text.String())
		}
	})
	in, keys := io.Pipe()
	done := make(chan error, 1)
	go func() {
		_, enter, err := tui.Deps{Control: deps.Control, Clock: deps.Clock, Fetcher: deps.Fetcher, Procs: deps.Procs,
			Browser: browser, Location: time.UTC, Version: deps.Version}.Run(in, screen)
		if err == nil && enter {
			err = fmt.Errorf("the screen entered the workspace")
		}
		done <- err
	}()
	press := func(key string) {
		t.Helper()
		if _, err := io.WriteString(keys, key); err != nil {
			t.Fatal(err)
		}
	}
	eventually(t, c.ctx, "the status", func() bool {
		// A terminal reports its size, 30 lines of 100 columns. Again and again,
		// since the screen begins with a size of zero, which may come later.
		press("\x1b[8;30;100t")
		return screen.has("已连接")
	})
	press("o")
	eventually(t, c.ctx, "the desktop", func() bool { return screen.has("指纹已核对") })
	press("q")
	if err := fakehub.Within(t, "the end of the screen", func() error { return <-done }); err != nil {
		t.Fatal(err)
	}
	if want := []string{"https://" + desktop + "/"}; !slices.Equal(browser.Opened, want) {
		t.Errorf("opened %q, want %q", browser.Opened, want)
	}
}
