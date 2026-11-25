package tunnel

import (
	"errors"
	"fmt"
	"io/fs"
	"syscall"
	"testing"

	"github.com/blue126/remotecc-client/test/e2e/fakehub"
)

// TestCauses checks what is left of the errors of the adapters.
func TestCauses(t *testing.T) {
	for name, tc := range map[string]struct{ err, want error }{
		"errno":    {fmt.Errorf("injected, %w: %w", errInjected, &fs.PathError{Op: "x", Path: "/secret", Err: syscall.EACCES}), syscall.EACCES},
		"sentinel": {fmt.Errorf("%w: %w", errInjected, fs.ErrNotExist), fs.ErrNotExist},
		"unknown":  {errInjected, nil},
	} {
		for stage, f := range map[string]struct {
			kind error
			set  func(*fakehub.TUN, *recorder)
		}{
			"name":      {ErrInterface, func(d *fakehub.TUN, _ *recorder) { d.NameErr = tc.err }},
			"configure": {ErrConfigure, func(_ *fakehub.TUN, n *recorder) { n.configureErr = tc.err }},
			"MTU":       {ErrMTU, func(d *fakehub.TUN, _ *recorder) { d.MTUErr = tc.err }},
		} {
			t.Run(name+", "+stage, func(t *testing.T) {
				once := func() error {
					dev, nc := newTestTUN(), &recorder{}
					f.set(dev, nc)
					_, err := Up(testConfig(t), dev, nc, newTestClock())
					return err
				}
				err := once()
				if !errors.Is(err, f.kind) || errors.Is(err, errInjected) || err.Error() != f.kind.Error() {
					t.Errorf("error %v", err)
				}
				if tc.want != nil && !errors.Is(err, tc.want) {
					t.Errorf("no cause %v", tc.want)
				}
				// Nothing else is below, not even the sentinel's value.
				var stage *stageError
				if !errors.As(err, &stage) || stage.Unwrap() != tc.want {
					t.Errorf("cause %v, want %v", stage.Unwrap(), tc.want)
				}
				if err == f.kind || err == once() {
					t.Error("the error is shared")
				}
			})
		}
		t.Run(name+", cleanup", func(t *testing.T) {
			nc := &recorder{configureErr: errInjected, onReset: func() error { return tc.err }}
			_, err := Up(testConfig(t), newTestTUN(), nc, newTestClock())
			cfg := testConfig(t)
			cfg.Bind = newStubBind()
			tn, upErr := Up(cfg, newTestTUN(), &recorder{onReset: nc.onReset}, newTestClock())
			if upErr != nil {
				t.Fatal(upErr)
			}
			for _, err := range []error{err, closeTunnel(t, tn)} {
				var c *CleanupError
				if !errors.As(err, &c) || c.Interface != testInterface || c.Unwrap() != tc.want || errors.Is(err, errInjected) {
					t.Errorf("error %v", err)
				}
			}
		})
	}
	// A wrong MTU has no cause, whatever the cleanup says.
	dev := newTestTUN()
	dev.InterfaceMTU++
	_, err := Up(testConfig(t), dev, &recorder{onReset: func() error { return syscall.EACCES }}, newTestClock())
	var stage *stageError
	if !errors.As(err, &stage) || !errors.Is(stage, ErrMTU) || stage.Unwrap() != nil {
		t.Errorf("error %v", err)
	}
}

// TestSetupHasNoCause keeps the errors of the library out.
func TestSetupHasNoCause(t *testing.T) {
	for name, f := range map[string]struct {
		want error
		set  func(*stubEngine)
	}{
		"IpcSet": {ErrSetup, func(e *stubEngine) { e.setErr = syscall.EACCES }},
		"Up":     {ErrStart, func(e *stubEngine) { e.upErr = syscall.EACCES }},
	} {
		eng := newStubEngine(nil)
		f.set(eng)
		if _, err := up(testConfig(t), newTestTUN(), &recorder{}, newTestClock(), eng.make); err == nil || !errors.Is(err, f.want) || errors.Is(err, syscall.EACCES) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := readStats(newStubEngine(func() (string, error) { return "", syscall.EACCES })); err != ErrStats {
		t.Errorf("IpcGet: %v", err)
	}
}
