package cli

import (
	"context"
	"errors"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/blue126/remotecc-client/internal/app/daemon"
	"github.com/blue126/remotecc-client/internal/core/codes"
	"github.com/blue126/remotecc-client/internal/port/fake"
)

// runDaemonCLI runs "remotecc daemon" with args, and fails the test if it
// does not return within a short time.
func runDaemonCLI(t *testing.T, deps Deps, args ...string) (stdout, stderr string, exit int) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		stdout, stderr, exit = runCLI(Commands(), deps, append([]string{"daemon"}, args...)...)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("remotecc daemon does not return")
	}
	return stdout, stderr, exit
}

func wantLine(t *testing.T, stdout string, exit int, code codes.Code, wantExit int) {
	t.Helper()
	if want := `{"schema_version":1,"code":"` + string(code) + `"}` + "\n"; stdout != want || exit != wantExit {
		t.Errorf("stdout %q, exit %d; want %q, %d", stdout, exit, want, wantExit)
	}
}

func TestDaemonNotInjected(t *testing.T) {
	schema := loadSchema(t)
	stdout, stderr, exit := runDaemonCLI(t, Deps{Version: "1.2.3"})
	assertContract(t, schema, stdout, stderr, exit, codes.InternalError)
	wantLine(t, stdout, exit, codes.InternalError, codes.ExitInternal)
	if !strings.Contains(stderr, "the daemon role is not available") {
		t.Errorf("stderr %q", stderr)
	}
}

func TestDaemonArguments(t *testing.T) {
	schema := loadSchema(t)
	for _, args := range [][]string{{"x"}, {""}, {"--foreground"}, {"a", "b"}} {
		called := false
		deps := Deps{Daemon: func(context.Context) error { called = true; return nil }}
		stdout, stderr, exit := runDaemonCLI(t, deps, args...)
		assertContract(t, schema, stdout, stderr, exit, codes.InvalidArgument)
		wantLine(t, stdout, exit, codes.InvalidArgument, codes.ExitUsage)
		if called || !strings.Contains(stderr, "daemon takes no arguments") || !strings.Contains(stderr, "usage: remotecc") {
			t.Errorf("%q: called %v, stderr %q", args, called, stderr)
		}
	}
}

func TestDaemonResults(t *testing.T) {
	schema := loadSchema(t)
	held := &fake.InstanceLock{}
	if _, err := held.Acquire(); err != nil {
		t.Fatal(err)
	}
	system := codes.UnsupportedEnvironment
	if runtime.GOOS == "darwin" {
		system = codes.NeedsAdmin
	}
	for name, tc := range map[string]struct {
		run  func(context.Context) error
		code codes.Code
		exit int
	}{
		"stopped": {func(context.Context) error { return nil }, codes.OK, 0},
		"already running": {func(ctx context.Context) error {
			return daemon.Run(ctx, daemon.Deps{Lock: held})
		}, codes.AlreadyRunning, codes.ExitConflict},
		"other error": {func(context.Context) error { return errors.New(secretMarker) }, codes.InternalError, codes.ExitInternal},
		// The real role refuses at once: tests do not run as root, and other
		// systems have no adapters.
		"system": {func(ctx context.Context) error { return daemon.System(ctx, "1.2.3") }, system, codes.ExitEnvironment},
	} {
		t.Run(name, func(t *testing.T) {
			if name == "system" && runtime.GOOS == "darwin" && os.Geteuid() == 0 {
				t.Skip("would start the daemon as root")
			}
			stdout, stderr, exit := runDaemonCLI(t, Deps{Daemon: tc.run})
			assertContract(t, schema, stdout, stderr, exit, tc.code)
			wantLine(t, stdout, exit, tc.code, tc.exit)
			if l := leaks(stdout + stderr); l != nil {
				t.Errorf("leaked %q", l)
			}
			if hint := "system service, not by hand; to install or repair it: sudo remotecc install"; strings.Contains(stderr, hint) != (tc.code == codes.NeedsAdmin) {
				t.Errorf("stderr %q", stderr)
			}
		})
	}
}
