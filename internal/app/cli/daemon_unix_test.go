//go:build unix

package cli

import (
	"context"
	"errors"
	"os"
	"syscall"
	"testing"
	"time"

	"github.com/blue126/remotecc-client/internal/core/codes"
)

// TestDaemonStopsOnSignal sends a stop signal to this process while the
// daemon role runs: its context ends, and the result is OK.
func TestDaemonStopsOnSignal(t *testing.T) {
	schema := loadSchema(t)
	for name, sig := range map[string]syscall.Signal{"SIGTERM": syscall.SIGTERM, "SIGINT": syscall.SIGINT} {
		t.Run(name, func(t *testing.T) {
			deps := Deps{Daemon: func(ctx context.Context) error {
				if ctx.Err() != nil {
					return errors.New("cancelled before the signal")
				}
				// The handler is installed before the role is called.
				if err := syscall.Kill(os.Getpid(), sig); err != nil {
					return err
				}
				select {
				case <-ctx.Done():
					return nil
				case <-time.After(5 * time.Second):
					return errors.New("the signal did not end the context")
				}
			}}
			stdout, stderr, exit := runDaemonCLI(t, deps)
			assertContract(t, schema, stdout, stderr, exit, codes.OK)
			wantLine(t, stdout, exit, codes.OK, 0)
		})
	}
}
