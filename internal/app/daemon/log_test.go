package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"maps"
	"net"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/blue126/remotecc-client/internal/core/control"
	"github.com/blue126/remotecc-client/internal/core/paths"
	"github.com/blue126/remotecc-client/internal/core/state"
	"github.com/blue126/remotecc-client/internal/core/tunnel"
	"github.com/blue126/remotecc-client/internal/port"
	"github.com/blue126/remotecc-client/internal/port/fake"
	"github.com/blue126/remotecc-client/test/e2e/fakehub"
)

// logBuffer is the log of a daemon.
type logBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *logBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *logBuffer) text() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// End, Size and ReadAt make a logBuffer a LogReader with one file.
func (l *logBuffer) End() (uint32, int64) { return 1, int64(len(l.text())) }

func (l *logBuffer) Size(file uint32) (int64, error) {
	if file != 1 {
		return 0, fs.ErrNotExist
	}
	return int64(len(l.text())), nil
}

func (l *logBuffer) ReadAt(file uint32, p []byte, off int64) (int, error) {
	if file != 1 {
		return 0, fs.ErrNotExist
	}
	return strings.NewReader(l.text()).ReadAt(p, off)
}

func (l *logBuffer) logger() *slog.Logger {
	return slog.New(slog.NewJSONHandler(l, &slog.HandlerOptions{Level: slog.LevelDebug}))
}

// lines returns the lines without time and level: the message and the
// reason, and then the other fields by name.
func (l *logBuffer) lines() []string {
	var out []string
	for text := range strings.Lines(l.text()) {
		var m map[string]any
		dec := json.NewDecoder(strings.NewReader(text))
		dec.UseNumber()
		if err := dec.Decode(&m); err != nil {
			return []string{err.Error()}
		}
		line := fmt.Sprint(m["msg"])
		if r, ok := m["reason"]; ok {
			line += fmt.Sprint(" ", r)
		}
		for _, k := range slices.Sorted(maps.Keys(m)) {
			if !slices.Contains([]string{"time", "level", "msg", "reason"}, k) {
				line += fmt.Sprintf(" %s=%v", k, m[k])
			}
		}
		out = append(out, line)
	}
	return out
}

// reset forgets what is in the log.
func (l *logBuffer) reset() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.b.Reset()
}

func (l *logBuffer) want(t *testing.T, want ...string) {
	t.Helper()
	if got := l.lines(); !slices.Equal(got, want) {
		t.Errorf("log:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

var identifier = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)

// levels are the levels of the messages. Those of core/tunnel are warnings.
var levels = map[string]string{
	"daemon_started": "INFO", "daemon_start_failed": "ERROR", "daemon_stopped": "INFO",
	"target_changed": "INFO", "tunnel_up": "INFO", "tunnel_down": "INFO", "first_handshake": "INFO",
	"connect_failed": "WARN", "cleanup_failed": "ERROR",
	"control_peer_refused": "WARN", "control_accept_failed": "WARN", "control_failed": "ERROR", "command_failed": "ERROR",
	"route_changed": "INFO", "route_change_failed": "WARN", "route_restore_failed": "ERROR", "route_handshake_failed": "WARN",
	"endpoint_changed": "INFO", "endpoint_refresh_failed": "WARN", "net_events_failed": "WARN", "route_check_failed": "WARN",
	"route_fallback": "WARN", "route_joined": "INFO", "route_join_failed": "WARN", "route_endpoint_failed": "WARN",
	"auto_check_changed": "INFO", "auto_check_change_failed": "WARN",
	"update_checked": "INFO", "update_staged": "INFO", "update_check_failed": "WARN", "update_discarded": "WARN",
	"update_trial_started": "INFO", "update_trial_passed": "INFO", "update_trial_failed": "WARN", "update_apply_failed": "WARN",
	"update_switched": "INFO", "update_self_check_passed": "INFO", "update_self_check_failed": "WARN", "update_self_check_ended": "INFO",
	"update_rolled_back": "WARN", "update_rollback_failed": "ERROR", "update_rejected": "INFO", "update_suspected": "INFO", "update_reject_failed": "WARN",
	"update_record_failed": "WARN", "temporary_files_failed": "WARN",
}

// check checks what holds for every line.
func (l *logBuffer) check(t *testing.T) {
	t.Helper()
	for text := range strings.Lines(l.text()) {
		var m map[string]any
		if err := json.Unmarshal([]byte(text), &m); err != nil {
			t.Error(err)
			continue
		}
		for k, v := range m {
			s, _ := v.(string)
			ok := false
			switch k {
			case "time", "handshake_at":
				_, err := time.Parse(time.RFC3339, s)
				ok = err == nil && strings.HasSuffix(s, "Z")
			case "level":
				msg, _ := m["msg"].(string)
				ok = s == levels[msg] || s == "WARN" && strings.HasPrefix(msg, "wireguard_")
			case "errno", "suppressed":
				ok = true
			case "msg", "reason", "cause":
				ok = identifier.MatchString(s)
			case "uid":
				ok = port.Identity{Kind: port.IdentityUID, Value: s}.WellFormed()
			case "sid":
				ok = port.Identity{Kind: port.IdentitySID, Value: s}.WellFormed()
			case "command":
				ok = slices.ContainsFunc(control.Commands(), func(c control.Command) bool { return c.Name == s })
			}
			if !ok {
				t.Errorf("field %s in %s", k, text)
			}
		}
	}
}

// ---- the limit ----

func newTestLogger() (*logger, *logBuffer, *fake.Clock) {
	var b logBuffer
	clock := fake.NewClock(time.Date(2026, 1, 1, 8, 0, 0, 0, time.FixedZone("x", 8*3600)))
	return newLogger(b.logger(), clock), &b, clock
}

func TestLogLimit(t *testing.T) {
	l, b, clock := newTestLogger()
	for range 100 {
		l.info("m", "r")
		clock.Advance(100 * time.Millisecond)
	}
	b.want(t, "m r")
	l.info("m", "other") // has a window of its own
	l.info("m", "")
	l.info("other", "r")
	b.want(t, "m r", "m other", "m", "other r")
	b.reset()

	clock.Advance(50*time.Second - time.Nanosecond)
	l.info("m", "other")
	b.want(t)
	clock.Advance(time.Nanosecond) // a minute since the first one
	l.info("m", "r")
	b.want(t, "m r suppressed=99")
	b.reset()
	l.info("m", "r")
	b.want(t)
	clock.Advance(time.Minute)
	l.info("m", "r")
	b.want(t, "m r suppressed=1")
	b.reset()
	clock.Advance(time.Hour)
	l.info("m", "r")
	b.want(t, "m r")
	b.reset()

	// A clock that was set back does not silence the log.
	clock.Advance(-24 * time.Hour)
	l.info("m", "r")
	b.want(t, "m r")
	b.reset()

	l.handshake(clock.Now())
	l.handshake(clock.Now())
	b.want(t, "first_handshake handshake_at=2025-12-31T01:02:00Z", "first_handshake handshake_at=2025-12-31T01:02:00Z")
	b.check(t)
	b.reset()
	l.close()
	l.info("new", "")
	l.handshake(clock.Now())
	b.want(t)
}

func TestLogKeyHasNoFields(t *testing.T) {
	l, b, _ := newTestLogger()
	l.failed(slog.LevelWarn, "m", "r", causeOf(syscall.EACCES))
	l.failed(slog.LevelWarn, "m", "r", causeOf(fs.ErrExist))
	l.log(slog.LevelWarn, "m", "r", slog.String("uid", "1"))
	b.want(t, fmt.Sprintf("m r cause=permission_denied errno=%d", syscall.EACCES))
}

func TestLogLevel(t *testing.T) {
	var b logBuffer
	// Without a clock: what is not written is not looked at.
	l := newLogger(slog.New(slog.NewJSONHandler(&b, &slog.HandlerOptions{Level: slog.LevelWarn})), nil)
	l.info("m", "r")
	b.want(t)
	newLogger(nil, nil).failed(slog.LevelError, "m", "r", cause{})
}

func TestLogConcurrently(t *testing.T) {
	l, b, _ := newTestLogger()
	var wg sync.WaitGroup
	for range 10 {
		wg.Go(func() {
			for range 100 {
				l.wireGuard(tunnel.EventSend)
			}
		})
	}
	wg.Wait()
	b.want(t, "wireguard_send_failed")
}

// ---- causes ----

func TestCauseOf(t *testing.T) {
	text := func(c cause) string {
		if c.numbered {
			return fmt.Sprint(c.name, " ", int(c.errno))
		}
		return c.name
	}
	errno := func(name string, e syscall.Errno) string { return fmt.Sprint(name, " ", int(e)) }
	secret := errors.New("private_key=x")
	for name, tc := range map[string]struct {
		err  error
		want string
	}{
		"nil":                {nil, ""},
		"unknown":            {secret, ""},
		"EACCES":             {fmt.Errorf("%w: %w", secret, syscall.EACCES), errno("permission_denied", syscall.EACCES)},
		"ENOENT":             {&fs.PathError{Op: "o", Path: "/p", Err: syscall.ENOENT}, errno("not_found", syscall.ENOENT)},
		"another errno":      {os.NewSyscallError("bind", syscall.EADDRINUSE), errno("system_error", syscall.EADDRINUSE)},
		"permission":         {fs.ErrPermission, "permission_denied"},
		"exist":              {fs.ErrExist, "already_exists"},
		"not exist":          {fs.ErrNotExist, "not_found"},
		"invalid":            {fs.ErrInvalid, "invalid"},
		"closed":             {fs.ErrClosed, "closed"},
		"canceled":           {context.Canceled, "canceled"},
		"deadline":           {context.DeadlineExceeded, "deadline_exceeded"},
		"connection closed":  {&net.OpError{Op: "accept", Err: net.ErrClosed}, "connection_closed"},
		"route conflict":     {fmt.Errorf("%w: %w", secret, port.ErrRouteConflict), "route_conflict"},
		"of core/state":      {state.ErrCorrupt, ""},
		"DNS flags are lost": {&net.DNSError{Name: "x", IsNotFound: true}, ""},
	} {
		if got := text(causeOf(tc.err)); got != tc.want {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
	for name, tc := range map[string]struct {
		err  error
		want string
	}{
		"not found":     {fmt.Errorf("%w: %w", secret, &net.DNSError{Err: "private_key=x", Name: "h", IsNotFound: true}), "dns_not_found"},
		"timeout":       {&net.DNSError{Err: "x", IsTimeout: true, UnwrapErr: context.DeadlineExceeded}, "dns_timeout"},
		"another":       {&net.DNSError{Err: "x", UnwrapErr: syscall.ECONNREFUSED}, errno("system_error", syscall.ECONNREFUSED)},
		"temporary":     {&net.DNSError{Err: "x", IsTemporary: true}, ""},
		"no DNS error":  {syscall.EACCES, errno("permission_denied", syscall.EACCES)},
		"nothing known": {secret, ""},
	} {
		if got := text(resolveCause(tc.err)); got != tc.want {
			t.Errorf("resolver, %s: %q, want %q", name, got, tc.want)
		}
	}
}

// TestUpErrors takes the errors apart that tunnel.Up itself returns.
func TestUpErrors(t *testing.T) {
	coded := func(e syscall.Errno) error { return fmt.Errorf("%w: %w", errInjected, e) }
	for name, tc := range map[string]struct {
		edit func(*env)
		want []string
	}{
		"both": {func(e *env) { e.nc.ConfigureErr, e.nc.ResetErr = coded(syscall.EACCES), coded(syscall.EBUSY) },
			[]string{fmt.Sprintf("connect_failed interface_configure cause=permission_denied errno=%d", syscall.EACCES),
				fmt.Sprintf("cleanup_failed reset cause=system_error errno=%d", syscall.EBUSY)}},
		// What is known about the cleanup is not the cause of the failure.
		"cleanup only": {func(e *env) {
			e.editTUN = func(d *fakehub.TUN) { d.InterfaceMTU++ }
			e.nc.ResetErr = coded(syscall.EBUSY)
		}, []string{"connect_failed interface_mtu", fmt.Sprintf("cleanup_failed reset cause=system_error errno=%d", syscall.EBUSY)}},
		"stage only": {func(e *env) { e.nc.ConfigureErr, e.nc.ResetErr = coded(syscall.EACCES), errInjected },
			[]string{fmt.Sprintf("connect_failed interface_configure cause=permission_denied errno=%d", syscall.EACCES), "cleanup_failed reset"}},
		"name": {func(e *env) { e.editTUN = func(d *fakehub.TUN) { d.NameErr = coded(syscall.EACCES) } },
			[]string{fmt.Sprintf("connect_failed interface_name cause=permission_denied errno=%d", syscall.EACCES)}},
		"setup": {func(e *env) { e.bindFails = "ParseEndpoint" }, []string{"wireguard_error", "connect_failed wireguard_setup"}},
		"start": {func(e *env) {
			e.bindFails = "Open"
			e.editTUN = func(d *fakehub.TUN) { d.HoldEventUp = true }
		}, []string{"wireguard_bind_update_failed", "connect_failed wireguard_start"}},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			tc.edit(e)
			store, err := state.New(e.fs, e.deps.Roots)
			if err != nil {
				t.Fatal(err)
			}
			c := newController(e.ctx, e.deps, newLogger(e.deps.Log, e.clock), realUp, store, e.files.WGKey.Path, true)
			c.try(&attempt{gen: c.gen})
			c.stop()
			_ = c.close()
			got := e.log.lines()
			if len(got) < len(tc.want) || !slices.Equal(got[:len(tc.want)], tc.want) {
				t.Errorf("log:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(tc.want, "\n"))
			}
			e.log.check(t)
		})
	}
}

// ---- the daemon ----

// begun is what every log begins with.
var begun = []string{"daemon_started", "tunnel_up"}

func (e *env) wantLog(want ...string) {
	e.t.Helper()
	e.settle()
	e.log.check(e.t)
	e.log.want(e.t, want...)
	e.log.reset()
}

func TestLogOfARun(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := connected(t)
		e.wantLog(begun...)
		e.do("down", "OK")
		e.do("down", "OK") // changes nothing
		e.wantLog("target_changed disconnect", "tunnel_down disconnect")
		e.pass(time.Minute)
		e.handshake = e.clock.Now()
		e.do("up", "OK")
		e.do("up", "OK")
		e.wantLog("target_changed connect", "tunnel_up", "first_handshake handshake_at=2026-01-01T00:01:00Z")
		e.handshake = time.Time{}
		e.pass(time.Minute)
		e.lose()
		e.wantLog("tunnel_down device_lost")
		e.pass(retryDelay)
		e.wantLog("tunnel_up")
		e.finish()
		e.wantLog("tunnel_down stopping", "daemon_stopped requested")
		e.log.check(t)
	})
}

// TestLogOfChanges has the same changes several times in less than a minute.
func TestLogOfChanges(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := connected(t, func(e *env) { e.handshake = e.clock.Now() })
		e.pass(pollInterval)
		const greeting = "first_handshake handshake_at=2026-01-01T00:00:00Z"
		e.wantLog(append(begun, greeting)...)
		for range 3 {
			e.do("down", "OK")
			e.wantLog("target_changed disconnect", "tunnel_down disconnect")
			e.do("up", "OK")
			e.wantLog("target_changed connect", "tunnel_up", greeting)
		}
		e.handshake = time.Time{}
		for range 3 {
			e.lose()
			e.wantLog("tunnel_down device_lost")
			e.pass(retryDelay)
			e.wantLog("tunnel_up")
		}
		e.finish()
	})
}

// TestLogIsOptional has no log at all.
func TestLogIsOptional(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := connected(t, func(e *env) { e.deps.Log = nil; e.handshake = e.clock.Now() })
		e.do("up", "OK")
		e.do("down", "OK")
		e.finish()
	})
}

func TestLogOfTheSecondInstance(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := connected(t)
		e.log.reset()
		deps := e.deps
		deps.Clock = nil // no port is used
		if err := run(e.ctx, deps, e.up); !errors.Is(err, port.ErrInstanceHeld) {
			t.Error(err)
		}
		e.wantLog()
		e.finish()
	})
}

func TestLogOfAFailedStart(t *testing.T) {
	coded := fmt.Errorf("%w: %w", errInjected, syscall.EACCES)
	denied := fmt.Sprintf(" cause=permission_denied errno=%d", syscall.EACCES)
	fail := func(context.Context) error { return coded }
	each(t, map[string]struct {
		edit func(*env)
		want string
	}{
		"lock":             {func(e *env) { e.lock.Err = coded }, "daemon_start_failed lock" + denied},
		"directories":      {func(e *env) { e.deps.Roots = paths.Roots{} }, "daemon_start_failed directories"},
		"state missing":    {func(e *env) { e.remove(e.files.State) }, "daemon_start_failed state_missing cause=not_found"},
		"state corrupt":    {func(e *env) { e.put(e.files.State, "{") }, "daemon_start_failed state_corrupt"},
		"state unreadable": {func(e *env) { e.fs.FailRead(e.files.State.Path, coded) }, "daemon_start_failed state_unreadable" + denied},
		"cleanup":          {func(e *env) { e.lis.OnCleanup = fail }, "daemon_start_failed endpoint_cleanup" + denied},
		"listen":           {func(e *env) { e.lis.OnListen = fail }, "daemon_start_failed endpoint_listen" + denied},
		"unknown":          {func(e *env) { e.lis.OnListen = func(context.Context) error { return errInjected } }, "daemon_start_failed endpoint_listen"},
	}, func(t *testing.T, tc struct {
		edit func(*env)
		want string
	}) {
		e := newEnv(t)
		tc.edit(e)
		e.begin()
		if e.returned() == nil {
			t.Error("no error")
		}
		e.wantLog(tc.want)
	})
	// A start that was cancelled is no failure.
	each(t, map[string]func(*env){
		"cleanup": func(e *env) { e.lis.OnCleanup = func(context.Context) error { e.cancel(); return coded } },
		"listen":  func(e *env) { e.lis.OnListen = func(context.Context) error { e.cancel(); return coded } },
	}, func(t *testing.T, edit func(*env)) {
		e := newEnv(t)
		edit(e)
		e.begin()
		if err := e.returned(); err != nil {
			t.Error(err)
		}
		e.wantLog("daemon_stopped requested")
	})
}

// TestLogOfFailures has a line for every way to fail.
func TestLogOfFailures(t *testing.T) {
	want := map[string]string{
		"key is of another device": "key_mismatch", "Hub key is the own key": "device_corrupt",
		"refused configuration": "tunnel_config", "host is the gateway": "endpoint_inside_tunnel",
		"host is the device": "endpoint_inside_tunnel", "resolution fails": "resolve",
		"resolution fails, misleading": "resolve", "no address": "no_usable_address", "IPv6 only": "no_usable_address",
		"inner addresses only": "no_usable_address", "no interface": "interface_open", "no interface, misleading": "interface_open",
		"interface name": "interface_name", "configure": "interface_configure", "MTU": "interface_mtu",
		"setup": "wireguard_setup", "start": "wireguard_start", "device lost": "wireguard_lost", "leftovers": "cleanup_pending",
		"device missing": "device_missing cause=not_found", "device corrupt": "device_corrupt", "device not readable": "device_unreadable cause=permission_denied",
		"state missing": "state_missing cause=not_found", "state corrupt": "state_corrupt", "state not readable": "state_unreadable cause=permission_denied",
		"key missing": "key_unreadable cause=not_found", "key corrupt": "key_invalid", "key not readable": "key_unreadable cause=permission_denied",
	}
	cases := failures()
	if len(cases) != len(want) {
		t.Errorf("%d cases, %d lines", len(cases), len(want))
	}
	for _, name := range slices.Sorted(maps.Keys(cases)) {
		t.Run(name, func(t *testing.T) {
			bubble(t, func(t *testing.T) {
				e := disconnected(t)
				cases[name].setUp(e)
				e.log.reset()
				e.do("up", cases[name].code)
				got := e.log.lines()
				if line := "connect_failed " + want[name]; !slices.Contains(got, line) {
					t.Errorf("log %q, want %q", got, line)
				}
				e.nc.ResetErr = nil
				e.finish()
			})
		})
	}
}

// TestLogOfUnwantedAttempts ends attempts by down.
func TestLogOfUnwantedAttempts(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := newEnv(t)
		e.res.OnLookup = func(ctx context.Context, _ string) error { <-ctx.Done(); return ctx.Err() }
		e.begin()
		e.do("down", "OK")
		e.wantLog("daemon_started", "target_changed disconnect")
		e.send("up")
		e.wantLog("target_changed connect")
		e.pass(resolveTimeout)
		e.wantLog("connect_failed resolve cause=dns_timeout")
		e.finish()
		e.wantLog("daemon_stopped requested")
	})
	// The Reset of an attempt fails once that is not wanted any more.
	bubble(t, func(t *testing.T) {
		var g gate
		resetFails := error(nil)
		e := disconnected(t, func(e *env) {
			e.nc.OnReset = func(string) error { _ = g.pass(e.ctx); return resetFails }
		})
		e.nc.ConfigureErr, resetFails = errInjected, errInjected
		e.do("up", "TUNNEL_DOWN")
		g.close()
		e.pass(retryDelay)
		if g.waiting() != 1 {
			t.Fatal("no attempt to clean up")
		}
		down := e.send("down")
		g.open()
		down.want("INTERNAL_ERROR")
		for _, l := range e.log.lines() {
			if strings.HasPrefix(l, "connect_failed cleanup_pending") {
				t.Errorf("log has %q", l)
			}
		}
		resetFails = nil
		e.finish()
	})
}

// TestLogOfOpenTUN has the cause.
func TestLogOfOpenTUN(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := disconnected(t)
		e.openErr = fmt.Errorf("%w: %w", errInjected, syscall.EACCES)
		e.log.reset()
		e.do("up", "TUNNEL_DOWN")
		e.wantLog("target_changed connect", fmt.Sprintf("connect_failed interface_open cause=permission_denied errno=%d", syscall.EACCES))
		e.finish()
	})
}

// releaseLock calls a function when the lock is about to be released.
type releaseLock struct {
	port.InstanceLock
	before func()
}

func (l releaseLock) Acquire() (func(), error) {
	release, err := l.InstanceLock.Acquire()
	return func() { l.before(); release() }, err
}

// TestLogEnds has events of a device that is gone already.
func TestLogEnds(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := newEnv(t)
		released := false
		e.deps.Lock = releaseLock{e.lock, func() {
			released = true
			e.configs[0].Event(tunnel.EventTUNRead)
		}}
		e.begin()
		e.configs[0].Event(tunnel.EventSend)
		e.wantLog("daemon_started", "tunnel_up", "wireguard_send_failed")
		e.finish()
		if !released {
			t.Error("the lock was not released")
		}
		e.configs[0].Event(tunnel.EventTUNWrite)
		e.wantLog("tunnel_down stopping", "daemon_stopped requested")
	})
}

// TestLogOfAResolution has the flags of the DNS error.
func TestLogOfAResolution(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := disconnected(t)
		e.res.Hosts = nil
		e.log.reset()
		e.do("up", "TUNNEL_DOWN")
		e.wantLog("target_changed connect", "connect_failed resolve cause=dns_not_found")
		e.finish()
	})
}

func TestLogOfCleanups(t *testing.T) {
	coded := fmt.Errorf("%w: %w", errInjected, syscall.EACCES)
	denied := fmt.Sprintf(" cause=permission_denied errno=%d", syscall.EACCES)
	t.Run("down", func(t *testing.T) {
		bubble(t, func(t *testing.T) {
			e := connected(t)
			e.log.reset()
			e.nc.ResetErr = coded
			e.do("down", "INTERNAL_ERROR")
			e.do("down", "INTERNAL_ERROR")
			e.wantLog("target_changed disconnect", "tunnel_down disconnect", "cleanup_failed close"+denied)
			e.pass(time.Minute)
			e.do("down", "INTERNAL_ERROR")
			e.wantLog("cleanup_failed close" + denied + " suppressed=1")
			e.cancel()
			if err := e.returned(); !errors.Is(err, ErrCleanup) {
				t.Error(err)
			}
			e.wantLog("daemon_stopped cleanup_failed")
		})
	})
	t.Run("late success", func(t *testing.T) {
		bubble(t, func(t *testing.T) {
			e := newEnv(t)
			var g gate
			g.close()
			e.afterUp = func() error { _ = g.pass(e.ctx); return nil }
			first := true // only that one fails, so that no retry is logged
			e.nc.OnReset = func(string) error {
				if !first {
					return nil
				}
				first = false
				return coded
			}
			e.begin()
			down := e.send("down")
			e.log.reset()
			g.open()
			down.want("OK")
			e.wantLog("cleanup_failed close" + denied)
			e.finish()
		})
	})
	t.Run("interface", func(t *testing.T) {
		bubble(t, func(t *testing.T) {
			e := disconnected(t)
			e.nc.ConfigureErr, e.nc.ResetErr = coded, coded
			e.log.reset()
			e.do("up", "TUNNEL_DOWN")
			e.wantLog("target_changed connect", "connect_failed interface_configure"+denied, "cleanup_failed reset")
			e.pass(time.Minute + retryDelay) // now from the port itself
			lines := e.log.lines()
			if !slices.ContainsFunc(lines, func(s string) bool { return strings.HasPrefix(s, "cleanup_failed reset"+denied) }) ||
				!slices.ContainsFunc(lines, func(s string) bool { return strings.HasPrefix(s, "connect_failed cleanup_pending") }) {
				t.Errorf("log %q", lines)
			}
			e.nc.ConfigureErr, e.nc.ResetErr = nil, nil
			e.finish()
		})
	})
}

func TestLogOfTheControlChannel(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := newEnv(t)
		var fails error
		e.lis.OnAccept = func() error { return fails }
		e.begin()
		e.log.reset()
		for i := range 100 {
			c, _, err := e.lis.Dial(e.ctx, port.Identity{Kind: port.IdentityUID, Value: fmt.Sprint(600 + i)})
			if err != nil {
				t.Fatal(err)
			}
			_, _ = io.ReadAll(c)
		}
		e.wantLog("control_peer_refused not_allowed uid=600")
		e.pass(time.Minute)
		c, _, err := e.lis.Dial(e.ctx, port.Identity{Kind: port.IdentitySID, Value: "S-1-5-18"})
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.ReadAll(c)
		e.wantLog("control_peer_refused not_allowed sid=S-1-5-18 suppressed=99")
		e.pass(time.Minute)
		c, _, err = e.lis.Dial(e.ctx, port.Identity{Kind: port.IdentityUID, Value: "MARKER"})
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.ReadAll(c)
		e.wantLog("control_peer_refused not_allowed")

		fails = fmt.Errorf("%w: %w", errInjected, os.NewSyscallError("accept", syscall.EMFILE))
		_ = e.dial2(t)
		e.settle()
		e.pass(time.Second)
		number := fmt.Sprintf(" cause=system_error errno=%d", syscall.EMFILE)
		e.wantLog("control_accept_failed" + number)
		fails = net.ErrClosed
		e.pass(time.Second)
		if err := e.returned(); !errors.Is(err, net.ErrClosed) {
			t.Error(err)
		}
		e.wantLog("control_failed cause=connection_closed", "tunnel_down stopping", "daemon_stopped control_failed")
	})
}

func TestLogOfIdentification(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := newEnv(t)
		e.deps.Peers = &fake.PeerCred{Err: fmt.Errorf("%w: %w", errInjected, syscall.EACCES), Identity: employee}
		e.begin()
		e.log.reset()
		_, _ = io.ReadAll(e.dial2(t))
		e.wantLog(fmt.Sprintf("control_peer_refused identify_failed cause=permission_denied errno=%d", syscall.EACCES))
		e.finish()
	})
}

// TestLogOfCommands maps the events of the server.
func TestLogOfCommands(t *testing.T) {
	l, b, _ := newTestLogger()
	for _, kind := range []control.EventKind{control.EventHandlerFailed, control.EventHandlerPanicked, control.EventResultRejected} {
		l.control(control.Event{Kind: kind, Command: control.CmdUp, Err: errInjected})
	}
	l.control(control.Event{Kind: control.EventHandlerPanicked, Command: control.CmdDown})
	b.want(t, "command_failed error command=up", "command_failed panic command=up", "command_failed result command=up")
	b.check(t)
}

// panicClock panics when up takes its timer.
type panicClock struct {
	port.Clock
	v any
}

func (c panicClock) NewTimer(d time.Duration) port.Timer {
	if d == upBudget {
		panic(c.v)
	}
	return c.Clock.NewTimer(d)
}

func TestLogOfAPanic(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := newEnv(t)
		e.deps.Clock = panicClock{e.clock, fmt.Errorf("MARKER: %w", syscall.EACCES)}
		e.begin()
		e.log.reset()
		e.do("up", "INTERNAL_ERROR")
		e.wantLog("command_failed panic command=up")
		e.finish()
	})
}

// ---- the first handshake ----

func TestLogOfTheFirstHandshake(t *testing.T) {
	const line = "first_handshake handshake_at=2026-01-01T08:00:00.5Z"
	at := time.Date(2026, 1, 1, 10, 0, 0, 5e8, time.FixedZone("x", 2*3600))
	each(t, map[string]func(*env){
		"up":     func(e *env) { e.send("up") },
		"status": func(e *env) { e.status() },
		"poll":   func(e *env) { e.pass(pollInterval) },
	}, func(t *testing.T, see func(*env)) {
		e := connected(t)
		e.pass(pollInterval / 4)
		e.last().set(at, nil)
		e.wantLog(begun...)
		see(e)
		e.wantLog(line)
		e.pass(5 * time.Second)
		e.send("up")
		e.status()
		e.last().set(at.Add(time.Hour), nil)
		e.pass(time.Minute)
		e.wantLog()
		e.finish()
	})
}

func TestLogPollsEverySecond(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := connected(t)
		e.pass(10 * time.Second)
		if n := e.last().readCount(); n != 11 { // and the status of connected
			t.Errorf("%d reads", n)
		}
		e.last().set(e.clock.Now(), tunnel.ErrStats)
		e.pass(10 * time.Second)
		e.wantLog(begun...)
		e.last().set(e.clock.Now(), nil)
		e.pass(pollInterval)
		e.wantLog("first_handshake handshake_at=2026-01-01T00:00:20Z")
		n := e.last().readCount()
		e.pass(10 * time.Second)
		if got := e.last().readCount(); got != n {
			t.Errorf("%d more reads", got-n)
		}
		e.finish()
	})
}

// TestLogOfTwoHandshakes has two instances within a minute.
func TestLogOfTwoHandshakes(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := newEnv(t)
		e.handshake = e.clock.Now()
		e.begin()
		e.pass(pollInterval)
		e.lose()
		e.handshake = e.clock.Now()
		e.pass(retryDelay + pollInterval)
		var got []string
		for _, l := range e.log.lines() {
			if strings.HasPrefix(l, "first_handshake") {
				got = append(got, l)
			}
		}
		want := []string{"first_handshake handshake_at=2026-01-01T00:00:00Z", "first_handshake handshake_at=2026-01-01T00:00:01Z"}
		if !slices.Equal(got, want) {
			t.Errorf("log %q", got)
		}
		e.finish()
	})
}

// TestLogOfALateHandshake has reads that are running when the instance is
// retired.
func TestLogOfALateHandshake(t *testing.T) {
	bubble(t, func(t *testing.T) {
		var g gate
		e := connected(t, func(e *env) {
			e.newLink = func(l *testLink) { l.onStat = func() { _ = g.pass(e.ctx) } }
		})
		e.last().set(e.clock.Now(), nil)
		g.close()
		cl := e.dial(employee)
		answer := cl.send(`{"id":"1","cmd":"status"}`)
		e.pass(pollInterval)
		if g.waiting() != 2 { // of status and of the log
			t.Fatalf("%d reads", g.waiting())
		}
		e.do("down", "OK")
		e.wantLog("daemon_started", "tunnel_up", "target_changed disconnect", "tunnel_down disconnect")
		g.open()
		e.settle()
		if len(answer) != 1 {
			t.Error("no status")
		}
		_ = cl.conn.Close()
		e.wantLog("first_handshake handshake_at=2026-01-01T00:00:00Z")
		e.finish()
	})
}

// TestLogReadsDoNotAnswer keeps a read for the log out of the command whose
// time is up.
func TestLogReadsDoNotAnswer(t *testing.T) {
	bubble(t, func(t *testing.T) {
		var g gate
		e := connected(t, func(e *env) {
			e.newLink = func(l *testLink) { l.onStat = func() { _ = g.pass(e.ctx) } }
		})
		e.pass(pollInterval / 2) // so that the last read and a poll do not coincide
		c := e.send("up")
		e.pass(upBudget - pollInterval/4)
		g.close()
		e.pass(pollInterval / 4) // the last read is stuck
		c.want("")
		if g.waiting() != 1 {
			t.Fatalf("%d reads", g.waiting())
		}
		free := &gate{}
		e.last().onStat = func() { _ = free.pass(e.ctx) }
		e.last().set(e.clock.Now(), nil)
		e.pass(5 * time.Second)
		c.want("")
		g.open()
		c.want("NO_RECENT_HANDSHAKE")
		e.finish()
	})
}

// ---- errors of Run ----

// textError is an error whose value is its text.
type textError string

func (e textError) Error() string { return string(e) }

// TestRunErrorsShowNothing prints errors whose cause holds the key.
func TestRunErrorsShowNothing(t *testing.T) {
	var secrets fakehub.Secrets
	key := fakehub.NewKey(t)
	secrets.AddKey(key.Private)
	marker := textError(key.File())
	if !secrets.In(fakehub.Rendered(marker)) || !secrets.In(fakehub.Rendered(&struct{ err error }{marker})) {
		t.Fatal("the scan does not see a leak")
	}
	each(t, map[string]func(*env){
		"lock":    func(e *env) { e.lock.Err = marker },
		"state":   func(e *env) { e.fs.FailRead(e.files.State.Path, marker) },
		"cleanup": func(e *env) { e.lis.OnCleanup = func(context.Context) error { return marker } },
		"listen":  func(e *env) { e.lis.OnListen = func(context.Context) error { return marker } },
	}, func(t *testing.T, edit func(*env)) {
		e := newEnv(t)
		edit(e)
		e.begin()
		err := e.returned()
		if !errors.Is(err, error(marker)) {
			t.Errorf("no cause: %v", err)
		}
		if secrets.In(fakehub.Rendered(err)) || secrets.In(e.log.text()) {
			t.Error("the key shows")
		}
	})
}
