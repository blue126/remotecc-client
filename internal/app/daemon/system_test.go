package daemon

import (
	"context"
	"errors"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/blue126/remotecc-client/internal/core/codes"
	"github.com/blue126/remotecc-client/internal/core/paths"
	"github.com/blue126/remotecc-client/internal/port"
)

// logFile is the log file of a fake host.
type logFile struct {
	logBuffer
	closed atomic.Int32
}

func (f *logFile) Close() error {
	f.closed.Add(1)
	return nil
}

// observed is what the daemon role asked a fake host for.
type observed struct {
	ports, opened int
	roots         paths.Roots
	lock, log     paths.File
	ran           []Deps
}

// systemHost returns a host whose ports are those of e. euid is the
// effective user ID it reports.
func (e *env) systemHost(euid int, o *observed, w logStore) host {
	return host{
		euid: func() int { return euid },
		ports: func(roots paths.Roots, lock paths.File) Deps {
			o.ports++
			o.roots, o.lock = roots, lock
			d := e.deps
			d.Version, d.Roots, d.Log, d.Logs = "", paths.Roots{}, nil, nil
			return d
		},
		openLog: func(f paths.File) (logStore, error) {
			o.opened++
			o.log = f
			if w == nil {
				return nil, errInjected
			}
			return w, nil
		},
		run: func(ctx context.Context, d Deps) error {
			o.ran = append(o.ran, d)
			return run(ctx, d, e.up)
		},
	}
}

// defaultRoots returns the roots of this system, or skips the test.
func defaultRoots(t *testing.T) paths.Roots {
	t.Helper()
	roots, ok := paths.DefaultRoots()
	if !ok {
		t.Skip("no fixed roots on " + runtime.GOOS)
	}
	return roots
}

// wantCode checks the result code of err and its exit code.
func wantCode(t *testing.T, err error, code codes.Code, exit int) {
	t.Helper()
	if got := Code(err); got != code || got.ExitCode() != exit {
		t.Errorf("%v: code %s, exit %d; want %s, %d", err, got, got.ExitCode(), code, exit)
	}
}

// TestSystem starts the daemon role, asks for the status and stops it, with
// HOME set to anything: the directories, and what is read, stay the same.
func TestSystem(t *testing.T) {
	roots := defaultRoots(t)
	lock, _ := paths.LockFile(roots)
	logPath, _ := paths.DaemonLog(roots)
	var first []string
	for _, home := range []string{"", "/var/empty", "/Users/someone", "relative"} {
		t.Run("HOME="+home, func(t *testing.T) {
			t.Setenv("HOME", home)
			if home == "" {
				os.Unsetenv("HOME") // restored by Setenv
			}
			bubble(t, func(t *testing.T) {
				e := newEnvAt(t, roots)
				o := &observed{}
				w := &logFile{}
				ctx, cancel := context.WithCancel(e.ctx)
				e.cancel = cancel
				e.result = make(chan error, 1)
				go func() { e.result <- runOn(ctx, "1.2.3", e.systemHost(0, o, w)) }()
				e.settle()
				e.wantStatus("up", "demo", firstRoute, "")
				if n := w.closed.Load(); n != 0 {
					t.Errorf("log closed %d times while running", n)
				}
				e.cancel()
				err := e.returned()
				wantCode(t, err, codes.OK, 0)
				if len(e.nc.Interfaces) != 0 {
					t.Errorf("left: %v", e.nc.Interfaces)
				}

				if o.ports != 1 || o.opened != 1 || len(o.ran) != 1 {
					t.Fatalf("%+v", o)
				}
				if o.roots != roots || o.lock != lock || o.log != logPath {
					t.Errorf("roots %+v, lock %+v, log %+v", o.roots, o.lock, o.log)
				}
				if d := o.ran[0]; d.Version != "1.2.3" || d.Roots != roots || d.Log == nil || d.Logs != LogReader(w) {
					t.Errorf("version %q, roots %+v, log %v, %v", d.Version, d.Roots, d.Log, d.Logs)
				}
				if n := w.closed.Load(); n != 1 {
					t.Errorf("log closed %d times", n)
				}
				w.check(t)
				lines := w.lines()
				if !slices.Contains(lines, "daemon_started") || !slices.Contains(lines, "daemon_stopped requested") {
					t.Errorf("log: %q", lines)
				}

				var read []string
				for _, r := range e.fs.Reads() {
					if r.Path != roots.Data && r.Path != roots.Program && !strings.HasPrefix(r.Path, roots.Data+"/") && !strings.HasPrefix(r.Path, roots.Program+"/") && !isInstallCheck(r, roots) {
						t.Errorf("%s of %s, outside the roots", r.Op, r.Path)
					}
					read = append(read, r.Op+" "+r.Path)
				}
				slices.Sort(read)
				read = slices.Compact(read)
				if len(read) == 0 {
					t.Error("nothing read")
				}
				if first == nil {
					first = read
				} else if !slices.Equal(read, first) {
					t.Errorf("read %q\nwith another HOME %q", read, first)
				}
			})
		})
	}
}

func TestSystemSecondInstance(t *testing.T) {
	roots := defaultRoots(t)
	bubble(t, func(t *testing.T) {
		e := newEnvAt(t, roots)
		release, err := e.lock.Acquire()
		if err != nil {
			t.Fatal(err)
		}
		defer release()
		o := &observed{}
		w := &logFile{}
		err = runOn(e.ctx, "1.2.3", e.systemHost(0, o, w))
		if !errors.Is(err, port.ErrInstanceHeld) {
			t.Errorf("Run: %v", err)
		}
		wantCode(t, err, codes.AlreadyRunning, codes.ExitConflict)
		if o.opened != 1 || len(o.ran) != 1 || w.closed.Load() != 1 {
			t.Errorf("%+v, log closed %d times", o, w.closed.Load())
		}
		if text := w.text(); text != "" {
			t.Errorf("the log of the other instance: %q", text)
		}
		// The install check describes the tree (Lstat, Owner, Readlink)
		// before the lock; no file is read.
		if len(e.readFiles()) != 0 || len(e.lis.Calls()) != 0 {
			t.Errorf("reads %v, steps %v", e.readFiles(), e.lis.Calls())
		}
	})
}

func TestSystemNeedsRoot(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := newEnv(t)
		for _, euid := range []int{501, 1, -1} {
			o := &observed{}
			err := runOn(e.ctx, "1.2.3", e.systemHost(euid, o, &logFile{}))
			wantCode(t, err, codes.NeedsAdmin, codes.ExitEnvironment)
			if o.ports != 0 || o.opened != 0 || len(o.ran) != 0 {
				t.Errorf("euid %d: %+v", euid, o)
			}
		}
		if len(e.fs.Reads()) != 0 || len(e.fs.Writes()) != e.own+1 {
			t.Errorf("reads %v, writes %v", e.fs.Reads(), e.fs.Writes())
		}
	})
}

func TestSystemLogFails(t *testing.T) {
	defaultRoots(t)
	bubble(t, func(t *testing.T) {
		e := newEnv(t)
		o := &observed{}
		err := runOn(e.ctx, "1.2.3", e.systemHost(0, o, nil))
		if !errors.Is(err, errInjected) || strings.Contains(err.Error(), errInjected.Error()) {
			t.Errorf("Run: %v", err)
		}
		wantCode(t, err, codes.InternalError, codes.ExitInternal)
		if o.opened != 1 || len(o.ran) != 0 || e.lock.Held() {
			t.Errorf("%+v", o)
		}
	})
}

// TestSystemOfThisProcess runs the real daemon role, which must refuse at
// once: tests do not run as root, and other systems have no adapters.
func TestSystemOfThisProcess(t *testing.T) {
	want := codes.UnsupportedEnvironment
	if runtime.GOOS == "darwin" {
		if os.Geteuid() == 0 {
			t.Skip("would start the daemon as root")
		}
		want = codes.NeedsAdmin
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	wantCode(t, System(ctx, "1.2.3"), want, codes.ExitEnvironment)
}

func TestSystemClock(t *testing.T) {
	var c port.Clock = systemClock{}
	if d := time.Since(c.Now()); d < 0 || d > time.Minute {
		t.Errorf("Now is %v off", d)
	}
	start := time.Now()
	timer := c.NewTimer(10 * time.Millisecond)
	select {
	case <-timer.C():
		if time.Since(start) < 10*time.Millisecond {
			t.Error("the timer fired early")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the timer does not fire")
	}
	if timer.Stop() {
		t.Error("Stop after firing")
	}
	if !c.NewTimer(time.Hour).Stop() {
		t.Error("Stop of a running timer")
	}
}

// TestSystemInstallUnsafe checks that an unsafe install directory is refused
// before the log is opened or the lock is taken: nothing is created in it.
func TestSystemInstallUnsafe(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the check reads modes, which Windows does not use")
	}
	roots := defaultRoots(t)
	bubble(t, func(t *testing.T) {
		e := newEnvAt(t, roots)
		if err := e.fs.Chmod(roots.Data, 0o777); err != nil {
			t.Fatal(err)
		}
		writes := len(e.fs.Writes())
		o := &observed{}
		err := runOn(e.ctx, "1.2.3", e.systemHost(0, o, &logFile{}))
		wantCode(t, err, codes.InstallPathUnsafe, codes.ExitEnvironment)
		if !strings.Contains(err.Error(), roots.Data) {
			t.Errorf("the error does not name the entry: %v", err)
		}
		if o.opened != 0 || len(o.ran) != 0 || e.lock.Held() || len(e.fs.Writes()) != writes {
			t.Errorf("%+v, lock held %v, writes %v", o, e.lock.Held(), e.fs.Writes()[writes:])
		}
	})
}
