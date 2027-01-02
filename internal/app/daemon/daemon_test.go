package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/blue126/remotecc-client/internal/core/bundle"
	"github.com/blue126/remotecc-client/internal/core/codes"
	"github.com/blue126/remotecc-client/internal/core/control"
	"github.com/blue126/remotecc-client/internal/core/paths"
	"github.com/blue126/remotecc-client/internal/core/state"
	"github.com/blue126/remotecc-client/internal/port"
	"github.com/blue126/remotecc-client/internal/port/fake"
)

func TestStart(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := newEnv(t)
		e.lis.OnCleanup = func(context.Context) error {
			if reads := e.readFiles(); len(reads) != 1 || reads[0].Path != e.files.State.Path || !e.lock.Held() || len(e.tuns) != 0 {
				t.Errorf("at Cleanup: reads %v, lock held: %v, %d interfaces", reads, e.lock.Held(), len(e.tuns))
			}
			return nil
		}
		e.lis.OnListen = func(context.Context) error {
			if len(e.tuns) != 0 || len(e.res.Lookups()) != 0 {
				t.Error("connects before Listen")
			}
			return nil
		}
		e.begin()
		endpoint := paths.ControlEndpoint()
		want := []fake.ControlCall{
			{Op: fake.ControlCleanup, Endpoint: endpoint},
			{Op: fake.ControlListen, Endpoint: endpoint, Employee: employee},
			{Op: fake.ControlAccept},
		}
		if got := e.lis.Calls(); endpoint == "" || !slices.Equal(got, want) {
			t.Errorf("steps %v, want %v", got, want)
		}
		e.wantStatus("up", "demo", firstRoute, "")
		e.finish()
	})
}

func TestCommands(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := connected(t)
		for _, peer := range []port.Identity{employee, root} {
			cl := e.dial(peer)
			for _, req := range []string{
				`"route","args":{"name":"主线路"}`, `"check-update","args":{}`, `"apply-update","args":null`,
				`"logs","args":{"cursor":"a"}`, `"logs","args":{"cursor":""}`, `"route"`, `"dial"`,
				`"set-auto-check"`, `"set-auto-check","args":{"state":"On"}`, `"set-auto-check","args":{"state":"on","x":""}`,
			} {
				if got := cl.exchange(`{"id":"2","cmd":` + req + `}`); got != `{"id":"2","code":"COMMAND_REJECTED","data":null,"next":null}` {
					t.Errorf("%s: %s", req, got)
				}
			}
			// A route of the device, the current one.
			if got := cl.exchange(`{"id":"2","cmd":"route","args":{"name":"` + firstRoute + `"}}`); got != `{"id":"2","code":"ROUTE_CHANGED","data":null,"next":null}` {
				t.Errorf("route: %s", got)
			}
			// The current value: nothing is written.
			if got := cl.exchange(`{"id":"2","cmd":"set-auto-check","args":{"state":"on"}}`); got != `{"id":"2","code":"OK","data":null,"next":null}` {
				t.Errorf("set-auto-check: %s", got)
			}
			// The log so far.
			var logs struct {
				Code string
				Data control.LogsData
				Next *string
			}
			got := cl.exchange(`{"id":"2","cmd":"logs"}`)
			if err := json.Unmarshal([]byte(got), &logs); err != nil {
				t.Fatal(err)
			}
			if text := strings.Join(logs.Data.Lines, "\n") + "\n"; logs.Code != "OK" || logs.Data.Truncated || logs.Next != nil || text != e.log.text() {
				t.Errorf("logs: %s\nwant %s", got, e.log.text())
			}
			for _, req := range []string{"up", "down", "status", "route", "set-auto-check", "logs"} {
				if got := cl.exchange(`{"id":"2","cmd":"` + req + `","args":{"x":""}}`); got != `{"id":"2","code":"COMMAND_REJECTED","data":null,"next":null}` {
					t.Errorf("%s: %s", req, got)
				}
			}
			_ = cl.conn.Close()
		}
		e.wantTunnel("up")
		e.finish()
	})
}

// A device that was only updated keeps the employee state directory that
// state.json records, where earlier versions had it.
func TestStatusEarlierStateDir(t *testing.T) {
	bubble(t, func(t *testing.T) {
		const dir = "/Users/e/EmployeeWorkspace/remotecc/demo"
		e := newEnv(t)
		e.install(func(_ *bundle.Bundle, st *state.State) { st.EmployeeStateDir = dir })
		e.begin()
		if got := e.status(); !strings.Contains(got, `"employee_state_dir":"`+dir+`"`) {
			t.Errorf("status %s", got)
		}
		e.finish()
	})
}

func TestStartWithSID(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := newEnv(t)
		sid := port.Identity{Kind: port.IdentitySID, Value: "S-1-281474976710655-21"}
		e.install(func(_ *bundle.Bundle, st *state.State) {
			st.Employee = state.Employee{Kind: sid.Kind, Value: sid.Value}
			st.EmployeeStateDir = `C:\Users\e\.remotecc\demo`
		})
		e.begin()
		if got := e.lis.Calls()[1].Employee; got != sid {
			t.Errorf("Listen for %v", got)
		}
		e.finish()
	})
}

func TestSecondInstance(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := connected(t)
		before, steps := e.counts(), len(e.lis.Calls())
		err := run(e.ctx, e.deps, e.up)
		if !errors.Is(err, port.ErrInstanceHeld) || Code(err) != codes.AlreadyRunning || err.Error() != "daemon: another instance is running" {
			t.Errorf("Run: %v, code %s", err, Code(err))
		}
		e.wantCounts(before, counts{})
		if n := len(e.lis.Calls()); n != steps {
			t.Errorf("%d steps, then %d", steps, n)
		}
		if !e.lock.Held() {
			t.Error("the lock is gone")
		}
		e.wantTunnel("up")
		e.finish()
	})
}

func TestStartFails(t *testing.T) {
	fail := func(context.Context) error { return errInjected }
	each(t, map[string]struct {
		edit  func(*env)
		is    error
		steps int
	}{
		"lock":            {func(e *env) { e.lock.Err = errInjected }, errInjected, 0},
		"no directories":  {func(e *env) { e.deps.Roots = paths.Roots{} }, paths.ErrRoots, 0},
		"state missing":   {func(e *env) { e.remove(e.files.State) }, state.ErrNotInstalled, 0},
		"state corrupt":   {func(e *env) { e.put(e.files.State, "{") }, state.ErrCorrupt, 0},
		"state no access": {func(e *env) { e.fs.FailRead(e.files.State.Path, fs.ErrPermission) }, fs.ErrPermission, 0},
		"cleanup":         {func(e *env) { e.lis.OnCleanup = fail }, errInjected, 1},
		"listen":          {func(e *env) { e.lis.OnListen = fail }, errInjected, 2},
		// An error that only looks like a held lock.
		"listen, misleading": {func(e *env) {
			e.lis.OnListen = func(context.Context) error { return port.ErrInstanceHeld }
		}, port.ErrInstanceHeld, 2},
	}, func(t *testing.T, tc struct {
		edit  func(*env)
		is    error
		steps int
	}) {
		e := newEnv(t)
		tc.edit(e)
		e.begin()
		err := e.returned()
		if !errors.Is(err, tc.is) || Code(err) != codes.InternalError || strings.Contains(err.Error(), tc.is.Error()) {
			t.Errorf("Run: %v, code %s", err, Code(err))
		}
		if n := len(e.lis.Calls()); n != tc.steps || len(e.tuns) != 0 {
			t.Errorf("%d steps, %d interfaces", n, len(e.tuns))
		}
	})
}

// TestStartInstallUnsafe checks the install directory below the lock and
// before the state: when it fails, nothing is read or written and the
// daemon does not run.
func TestStartInstallUnsafe(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the check reads modes, which Windows does not use")
	}
	each(t, map[string]func(*env){
		"key readable by others": func(e *env) { _ = e.fs.Chmod(e.files.WGKey.Path, 0o644) },
		"state not root":         func(e *env) { _ = e.fs.Chown(e.files.State.Path, 501, 20) },
		"data root writable":     func(e *env) { _ = e.fs.Chmod(e.roots.Data, 0o777) },
		"current outside": func(e *env) {
			_ = e.fs.MkdirAll(e.roots.Program, 0o755)
			e.own++ // a write of the test
			_ = e.fs.Symlink("/tmp", e.roots.Program+"/current")
		},
	}, func(t *testing.T, edit func(*env)) {
		e := newEnv(t)
		edit(e)
		held := false
		writes := len(e.fs.Writes())
		e.deps.FS = checkFS{PrivFS: e.fs, lstat: func() { held = held || e.lock.Held() }}
		e.begin()
		err := e.returned()
		if !errors.Is(err, paths.ErrInstallUnsafe) || Code(err) != codes.InstallPathUnsafe {
			t.Fatalf("Run: %v, code %s", err, Code(err))
		}
		if !held {
			t.Error("checked without the lock")
		}
		if e.lock.Held() {
			t.Error("the lock is still held")
		}
		if n := len(e.readFiles()); n != 0 {
			t.Errorf("%d files read", n)
		}
		if n := len(e.fs.Writes()); n != writes {
			t.Errorf("%d writes", n-writes)
		}
		if n := len(e.lis.Calls()); n != 0 || len(e.tuns) != 0 {
			t.Errorf("%d steps, %d interfaces", n, len(e.tuns))
		}
		if lines := e.log.lines(); !slices.Contains(lines, "daemon_start_failed install_path_unsafe") {
			t.Errorf("log: %q", lines)
		}
	})
}

// checkFS calls lstat at every Lstat.
type checkFS struct {
	port.PrivFS
	lstat func()
}

func (f checkFS) Lstat(p string) (fs.FileInfo, error) {
	f.lstat()
	return f.PrivFS.Lstat(p)
}

func TestCode(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want codes.Code
	}{
		{nil, codes.OK},
		{errInjected, codes.InternalError},
		{port.ErrInstanceHeld, codes.InternalError}, // not an error of Run
	} {
		if got := Code(tc.err); got != tc.want {
			t.Errorf("%v: %s, want %s", tc.err, got, tc.want)
		}
	}
}

// hookLock runs a hook at the start of Acquire, which can make it fail.
type hookLock struct {
	port.InstanceLock
	hook func() error
}

func (l hookLock) Acquire() (func(), error) {
	if err := l.hook(); err != nil {
		return nil, err
	}
	return l.InstanceLock.Acquire()
}

// hookFS does so for reads of path.
type hookFS struct {
	port.PrivFS
	path string
	hook func() error
}

func (f hookFS) ReadFile(p string) ([]byte, error) {
	if p == f.path {
		if err := f.hook(); err != nil {
			return nil, err
		}
	}
	return f.PrivFS.ReadFile(p)
}

// TestRunCancelledWhileOpening cancels during a step; the step then fails,
// with or without the error of the context, or succeeds after all.
func TestRunCancelledWhileOpening(t *testing.T) {
	for name, result := range map[string]error{
		"context error": context.Canceled, "other error": errors.New("interrupted"), "lock held": port.ErrInstanceHeld, "success": nil,
	} {
		for step, steps := range map[string]int{"lock": 0, "state": 0, "cleanup": 1, "listen": 2} {
			t.Run(step+", "+name, func(t *testing.T) {
				bubble(t, func(t *testing.T) {
					e := newEnv(t)
					entered := false
					hook := func() error {
						entered = true
						e.cancel()
						return result
					}
					switch step {
					case "lock":
						e.deps.Lock = hookLock{e.lock, hook}
					case "state":
						e.deps.FS = hookFS{e.fs, e.files.State.Path, hook}
					case "cleanup":
						e.lis.OnCleanup = func(context.Context) error { return hook() }
					case "listen":
						e.lis.OnListen = func(context.Context) error { return hook() }
					}
					e.begin()
					if !entered {
						t.Fatal("the step was not reached")
					}
					e.finish()
					switch {
					case step == "lock" && result != nil:
						e.wantLog()
					case step == "lock", step == "state":
						e.wantLog("daemon_stopped requested")
					}
					if calls := e.lis.Calls(); len(calls) != steps {
						t.Errorf("steps %v", calls)
					}
					if opened := step == "listen" && result == nil; e.lis.Closed() != opened {
						t.Errorf("closed %v, opened %v", e.lis.Closed(), opened)
					}
					if len(e.tuns) != 0 || len(e.res.Lookups()) != 0 {
						t.Error("tried to connect")
					}
				})
			})
		}
	}
}

// TestFirstAttempt accepts connections whatever becomes of the first attempt.
func TestFirstAttempt(t *testing.T) {
	t.Run("stuck", func(t *testing.T) {
		bubble(t, func(t *testing.T) {
			e := newEnv(t)
			var g gate
			g.close()
			e.res.OnLookup = func(ctx context.Context, _ string) error { return g.pass(ctx) }
			e.begin()
			e.wantStatus("connecting", "demo", "", "")
			g.open()
			e.settle()
			e.wantTunnel("up")
			e.finish()
		})
	})
	t.Run("fails", func(t *testing.T) {
		bubble(t, func(t *testing.T) {
			e := newEnv(t)
			e.openErr = errInjected
			e.begin()
			e.wantStatus("connecting", "demo", "", "")
			e.openErr = nil
			e.pass(retryDelay - time.Nanosecond)
			e.wantTunnel("connecting")
			e.pass(time.Nanosecond)
			e.wantTunnel("up")
			e.finish()
		})
	})
}

// TestRestart connects again although the last thing was down.
func TestRestart(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := disconnected(t)
		e.finish()
		e.begin()
		e.wantTunnel("up")
		e.ended = false
		e.finish()
	})
}

// ---- the end ----

func TestExit(t *testing.T) {
	held := func(e *env) *gate { // the resolver waits
		g := &gate{}
		g.close()
		e.res.OnLookup = func(ctx context.Context, _ string) error { return g.pass(ctx) }
		return g
	}
	each(t, map[string]func(*env){
		"connected": func(e *env) { e.begin(); e.wantTunnel("up") },
		"resolving": func(e *env) {
			g := held(e)
			e.begin()
			if g.waiting() != 1 {
				e.t.Error("does not resolve")
			}
		},
		"up waits for a handshake": func(e *env) {
			e.begin()
			c := e.send("up")
			c.want("")
			e.t.Cleanup(func() { c.wantAbort("TUNNEL_DOWN") })
		},
		"up waits for an attempt": func(e *env) {
			held(e)
			e.begin()
			c := e.send("up")
			c.want("")
			e.t.Cleanup(func() { c.wantAbort("TUNNEL_DOWN") })
		},
		"backing off": func(e *env) {
			e.openErr = errInjected
			e.begin()
			e.wantTunnel("connecting")
		},
		"status reads": func(e *env) {
			g := &gate{}
			e.newLink = func(l *testLink) { l.onStat = func() { _ = g.pass(e.ctx) } }
			e.begin()
			g.close()
			cl := e.dial(employee)
			out := cl.send(`{"id":"1","cmd":"status"}`)
			e.settle()
			if g.waiting() != 1 {
				e.t.Error("does not read")
			}
			e.cancel()
			e.settle()
			if s, ok := <-out; ok && s != `{"id":"1","code":"OK","data":`+statusText("connecting", "demo", "", "")+`,"next":null}` {
				e.t.Errorf("answer %s", s)
			}
			if !e.lock.Held() {
				e.t.Error("a task is left behind")
			}
			g.open() // the read itself cannot be cancelled
		},
		"down": func(e *env) { e.begin(); e.do("down", "OK") },
	}, func(t *testing.T, state func(*env)) {
		e := newEnv(t)
		state(e)
		e.finish()
		for i, l := range e.links {
			if l.closes != 1 {
				t.Errorf("tunnel %d closed %d times", i, l.closes)
			}
		}
	})
}

func TestExitWhileDownWaits(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := newEnv(t)
		var g gate
		e.nc.OnReset = func(string) error { return g.pass(e.ctx) }
		e.begin()
		g.close()
		c := e.send("down")
		c.want("")
		e.cancel()
		c.wantAbort("INTERNAL_ERROR")
		if !e.lock.Held() || e.open != 1 {
			t.Error("the cleanup was abandoned")
		}
		g.open()
		e.finish()
		if e.nc.Resets != 1 {
			t.Errorf("%d resets", e.nc.Resets)
		}
	})
}

// TestExitWhileDownWaitsForAnAttempt ends when the round of down will never
// come.
func TestExitWhileDownWaitsForAnAttempt(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := newEnv(t)
		var g gate
		g.close()
		e.onOpen = func() { _ = g.pass(e.ctx) }
		e.begin()
		c := e.send("down")
		c.want("")
		e.cancel()
		c.wantAbort("INTERNAL_ERROR")
		if !e.lock.Held() || e.open != 1 {
			t.Error("the attempt was abandoned")
		}
		g.open()
		e.finish()
	})
}

// TestExitWithLateResult ends while a step of an attempt blocks, which then
// succeeds.
func TestExitWithLateResult(t *testing.T) {
	each(t, map[string]func(*env, *gate){
		"open": func(e *env, g *gate) { e.onOpen = func() { _ = g.pass(e.ctx) } },
		"configure": func(e *env, g *gate) {
			e.nc.OnConfigure = func(string) error { return g.pass(e.ctx) }
		},
		"up": func(e *env, g *gate) { e.afterUp = func() error { return g.pass(e.ctx) } },
	}, func(t *testing.T, edit func(*env, *gate)) {
		e := newEnv(t)
		var g gate
		g.close()
		edit(e, &g)
		e.begin()
		if g.waiting() != 1 {
			t.Fatal("the step was not reached")
		}
		e.cancel()
		e.settle()
		if !e.lock.Held() || !e.lis.Closed() || e.open != 1 {
			t.Errorf("lock held: %v, listener closed: %v, %d interfaces", e.lock.Held(), e.lis.Closed(), e.open)
		}
		g.open()
		e.finish()
	})
}

func TestExitBecauseOfTheListener(t *testing.T) {
	each(t, map[string]struct {
		err error
		is  error
	}{
		"closed":        {net.ErrClosed, net.ErrClosed},
		"keeps failing": {errInjected, errInjected},
	}, func(t *testing.T, tc struct{ err, is error }) {
		e := newEnv(t)
		var fails error
		e.lis.OnAccept = func() error { return fails }
		e.begin()
		e.wantTunnel("up")
		waiting := e.send("up")
		waiting.want("")
		fails = tc.err
		_ = e.dial2(t) // wakes Accept
		for range 10 {
			e.clock.Advance(time.Second)
			e.settle()
		}
		err := e.returned()
		if !errors.Is(err, tc.is) || Code(err) != codes.InternalError || err.Error() != "daemon: the control channel failed" {
			t.Errorf("Run: %v", err)
		}
		waiting.wantAbort("TUNNEL_DOWN")
		if e.nc.Resets != 1 || len(e.nc.Interfaces) != 0 {
			t.Errorf("%d resets, left %v", e.nc.Resets, e.nc.Interfaces)
		}
	})
}

// dial2 connects without any exchange.
func (e *env) dial2(t *testing.T) net.Conn {
	t.Helper()
	c, _, err := e.lis.Dial(e.ctx, employee)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// TestExitWithLeftovers cannot clean up at the end.
func TestExitWithLeftovers(t *testing.T) {
	each(t, map[string]struct {
		before func(*env)
		resets int // at the end
		serve  bool
	}{
		// The tunnel is closed, and what is left then is tried once more.
		"tunnel":         {func(e *env) { e.wantTunnel("up") }, 2, false},
		"tunnel, accept": {func(e *env) { e.wantTunnel("up") }, 2, true},
		"after down": {func(e *env) {
			e.nc.ResetErr = errInjected
			e.do("down", "INTERNAL_ERROR")
		}, 1, false},
		"after a failed attempt": {func(e *env) {
			e.do("down", "OK")
			e.nc.ConfigureErr, e.nc.ResetErr = errInjected, errInjected
			e.do("up", "TUNNEL_DOWN")
		}, 1, false},
	}, func(t *testing.T, tc struct {
		before func(*env)
		resets int
		serve  bool
	}) {
		e := newEnv(t)
		var fails error
		e.lis.OnAccept = func() error { return fails }
		e.begin()
		tc.before(e)
		e.nc.ResetErr = errInjected
		resets := e.counts().resets
		if tc.serve {
			fails = net.ErrClosed
			_ = e.dial2(t)
		} else {
			e.cancel()
		}
		err := e.returned()
		if !errors.Is(err, ErrCleanup) || errors.Is(err, net.ErrClosed) != tc.serve || Code(err) != codes.InternalError ||
			err.Error() != "daemon: cannot undo the configuration of an interface" {
			t.Errorf("Run: %v", err)
		}
		if n := e.nc.Resets - resets; n != tc.resets {
			t.Errorf("%d resets, want %d", n, tc.resets)
		}
	})
}

// TestExitCleansUp gets rid of what was left before.
func TestExitCleansUp(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := connected(t)
		e.nc.ResetErr = errInjected
		e.do("down", "INTERNAL_ERROR")
		e.nc.ResetErr = nil
		e.finish()
	})
}

// ---- sessions ----

func TestSessionsWaiting(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := connected(t)
		gone := e.send("up")
		e.pass(10 * time.Second)
		var others []*call
		for range 15 {
			others = append(others, e.send("up"))
		}
		busy := func() {
			t.Helper()
			data := make(chan string, 1)
			c := e.dial2(t)
			go func() {
				all, _ := io.ReadAll(c)
				data <- string(all)
			}()
			e.settle()
			select {
			case got := <-data:
				if got != `{"id":null,"code":"CONTROL_BUSY","data":null,"next":null}`+"\n" {
					t.Errorf("answer %q", got)
				}
			default:
				t.Error("no answer")
			}
		}
		busy()
		_ = gone.client.conn.Close()
		e.pass(upBudget - 10*time.Second - time.Second)
		busy()
		e.pass(time.Second)
		e.wantTunnel("up")
		for _, c := range others {
			c.want("")
		}
		e.pass(9 * time.Second)
		for _, c := range others {
			c.want("")
		}
		e.pass(time.Second)
		for _, c := range others {
			c.want("NO_RECENT_HANDSHAKE")
		}
		e.wantCounts(counts{}, counts{opens: 1, lookups: 1, reads: 4})
		e.finish()
	})
}

// ---- files ----

// keyFS hands out the bytes of wg.key and looks at them later.
type keyFS struct {
	port.PrivFS
	path string
	got  [][]byte
}

func (f *keyFS) ReadFile(p string) ([]byte, error) {
	data, err := f.PrivFS.ReadFile(p)
	if p == f.path {
		f.got = append(f.got, data)
	}
	return data, err
}

// gatedFS stops reads of path at a gate.
type gatedFS struct {
	port.PrivFS
	path string
	g    *gate
}

func (f gatedFS) ReadFile(p string) ([]byte, error) {
	if p == f.path {
		_ = f.g.pass(context.Background())
	}
	return f.PrivFS.ReadFile(p)
}

func TestKeyBytesAreCleared(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := newEnv(t)
		k := &keyFS{PrivFS: e.fs, path: e.files.WGKey.Path}
		e.deps.FS = k
		e.begin()
		e.do("down", "OK")
		e.put(e.files.WGKey, string(make([]byte, 45))+"x") // not a key
		e.do("up", "INTERNAL_ERROR")
		if len(k.got) != 2 {
			t.Fatalf("%d reads", len(k.got))
		}
		for _, data := range k.got {
			if len(data) == 0 || slices.ContainsFunc(data, func(b byte) bool { return b != 0 }) {
				t.Error("the bytes are still there")
			}
		}
		e.finish()
	})
}
