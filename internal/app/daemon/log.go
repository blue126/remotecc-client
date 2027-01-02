package daemon

import (
	"context"
	"errors"
	"io/fs"
	"log/slog"
	"net"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/blue126/remotecc-client/internal/core/codes"
	"github.com/blue126/remotecc-client/internal/core/control"
	"github.com/blue126/remotecc-client/internal/core/state"
	"github.com/blue126/remotecc-client/internal/core/tunnel"
	"github.com/blue126/remotecc-client/internal/core/update"
	"github.com/blue126/remotecc-client/internal/port"
)

// logWindow is the time within which a line is written once. [ASSUMPTION]
const logWindow = time.Minute

// Messages of the log, besides the events of core/tunnel. These and the
// reasons are all the text that is ever written.
const (
	msgStarted       = "daemon_started"
	msgStartFailed   = "daemon_start_failed"
	msgStopped       = "daemon_stopped"
	msgTarget        = "target_changed"
	msgTunnelUp      = "tunnel_up"
	msgTunnelDown    = "tunnel_down"
	msgHandshake     = "first_handshake"
	msgConnectFailed = "connect_failed"
	msgCleanupFailed = "cleanup_failed"
	msgPeer          = "control_peer_refused"
	msgAccept        = "control_accept_failed"
	msgControl       = "control_failed"
	msgCommand       = "command_failed"
	// Of routes and their hosts.
	msgRouteChanged       = "route_changed"
	msgRouteFailed        = "route_change_failed"
	msgRouteRestoreFailed = "route_restore_failed"
	// msgRouteHandshakeFailed is the handshake after a switch, which
	// stands.
	msgRouteHandshakeFailed = "route_handshake_failed"
	msgEndpointChanged      = "endpoint_changed"
	msgRefreshFailed        = "endpoint_refresh_failed"
	msgNetEvents            = "net_events_failed"
	// msgRouteCheckFailed: whether another interface occupies the addresses
	// of the tunnel could not be read. The tunnel stays.
	msgRouteCheckFailed = "route_check_failed"
	// Of joining 加速: the tunnel falls back to 普通, 加速 answers, probing it
	// has failed for joinLimit, and an endpoint could not be changed.
	msgRouteFallback       = "route_fallback"
	msgRouteJoined         = "route_joined"
	msgRouteJoinFailed     = "route_join_failed"
	msgRouteEndpointFailed = "route_endpoint_failed"
	// Of the automatic update check.
	msgAutoCheckChanged = "auto_check_changed"
	msgAutoCheckFailed  = "auto_check_change_failed"
	// Of updates: a check found nothing wrong, a new version waits to be
	// installed, a check failed, and what was left in staged/ was removed at
	// the start, or could not be.
	msgUpdateChecked   = "update_checked"
	msgUpdateStaged    = "update_staged"
	msgUpdateFailed    = "update_check_failed"
	msgUpdateDiscarded = "update_discarded"
	// Of apply-update: the new version was started for its trial run, that
	// passed, it did not, and the command has failed, whether there was a
	// trial run or not.
	msgTrialStarted = "update_trial_started"
	msgTrialPassed  = "update_trial_passed"
	msgTrialFailed  = "update_trial_failed"
	msgApplyFailed  = "update_apply_failed"
	// Of the switch: current points at the new version. Of the self-check of
	// the new version: it passed, it did not, and the employee disconnected
	// before. Then current points at the previous version again, or could not
	// be changed, or there is none. The previous version has rejected the new
	// one, or only recorded its first failure, or could record neither.
	msgUpdateSwitched  = "update_switched"
	msgSelfCheckPassed = "update_self_check_passed"
	msgSelfCheckFailed = "update_self_check_failed"
	msgSelfCheckEnded  = "update_self_check_ended"
	msgRolledBack      = "update_rolled_back"
	msgRollbackFailed  = "update_rollback_failed"
	msgUpdateRejected  = "update_rejected"
	msgUpdateSuspected = "update_suspected"
	msgRejectFailed    = "update_reject_failed"
	// msgSwitchRecordFailed: the record of the switch could not be written or
	// removed, or an old version not be removed.
	msgSwitchRecordFailed = "update_record_failed"
	// msgTempsFailed: temporary files of an earlier run could not be removed.
	msgTempsFailed = "temporary_files_failed"
)

// Reasons.
const (
	// Of msgStartFailed, along with those of fileReason.
	reasonLock     = "lock"
	reasonRoots    = "directories"
	reasonServer   = "control_setup"
	reasonEndpoint = "endpoint_cleanup"
	reasonListen   = "endpoint_listen"
	// reasonInstallUnsafe is a failed check of the install directory.
	reasonInstallUnsafe = "install_path_unsafe"
	// Of msgStopped.
	reasonRequested = "requested"
	reasonControl   = "control_failed"
	reasonCleanup   = "cleanup_failed"
	reasonRestart   = "restart"
	// Of msgTarget.
	reasonConnect    = "connect"
	reasonDisconnect = "disconnect"
	// Of msgTunnelDown, along with reasonDisconnect. reasonConflict is also
	// one of msgConnectFailed.
	reasonConflict   = "route_conflict"
	reasonDeviceLost = "device_lost"
	reasonStopping   = "stopping"
	reasonTrial      = "update_trial"
	// Of msgConnectFailed, along with those of fileReason and upReasons.
	reasonResolve     = "resolve"
	reasonNoAddress   = "no_usable_address"
	reasonInside      = "endpoint_inside_tunnel"
	reasonKeyRead     = "key_unreadable"
	reasonKeyInvalid  = "key_invalid"
	reasonKeyMismatch = "key_mismatch"
	reasonDevice      = "device_corrupt"
	reasonOpen        = "interface_open"
	reasonPending     = "cleanup_pending"
	// Of msgRouteFailed, along with reasonResolve, reasonNoAddress,
	// reasonInside and those of fileReason.
	reasonPersist = "persist"
	reasonApply   = "apply"
	// Of msgRouteHandshakeFailed: the tunnel was closed meanwhile, or the
	// WireGuard device could not send the initiation. reasonClosed is also one
	// of msgNetEvents: the events ended.
	reasonClosed = "closed"
	reasonSend   = "send"
	// Of msgEndpointChanged. msgRefreshFailed has those of msgRouteFailed
	// that can happen to it.
	reasonStale   = "stale_handshake"
	reasonWake    = "wake"
	reasonNetwork = "network_changed"
	reasonProbe   = "probe"
	// Of msgRouteFallback, along with reasonResolve, reasonNoAddress and
	// reasonInside. Also of msgSelfCheckFailed, along with reasonStarts: the
	// new version has started too often without passing.
	reasonNoHandshake = "no_handshake"
	reasonStarts      = "too_many_starts"
	// Of msgAutoCheckChanged. msgAutoCheckFailed has those of fileReason.
	reasonOn  = "on"
	reasonOff = "off"
	// Of msgTrialFailed, along with the result code that the new version
	// reported, in lower case: it could not be started, did not end in time,
	// wrote too much or its output did not end, gave no report, is of another
	// version, or reported success but did not exit with 0.
	reasonStart    = "start"
	reasonTimeout  = "timeout"
	reasonOutput   = "output"
	reasonNoReport = "no_report"
	reasonVersion  = "version_mismatch"
	reasonExit     = "exit_status"
	// Of msgUpdateDiscarded, along with those of updateReason, which are also
	// those of msgUpdateFailed and msgApplyFailed: the version is running
	// already, or was rejected.
	reasonNotNeeded = "not_needed"
	// Of msgCleanupFailed.
	reasonClose = "close"
	reasonReset = "reset"
	// Of msgPeer.
	reasonIdentify   = "identify_failed"
	reasonNotAllowed = "not_allowed"
	// Of msgCommand.
	reasonError  = "error"
	reasonPanic  = "panic"
	reasonResult = "result"
)

// cause is what may be logged about an error: a fixed name, or nothing.
type cause struct {
	name  string
	errno syscall.Errno // counts if numbered
	// numbered reports whether there is an errno.
	numbered bool
}

// Names of causes that no other error has.
var (
	dnsNotFound = cause{name: "dns_not_found"}
	dnsTimeout  = cause{name: "dns_timeout"}
)

// sentinels are the errors that have a name, in the order in which they are
// looked for.
var sentinels = []struct {
	err  error
	name string
}{
	{fs.ErrInvalid, "invalid"},
	{fs.ErrPermission, "permission_denied"},
	{fs.ErrExist, "already_exists"},
	{fs.ErrNotExist, "not_found"},
	{fs.ErrClosed, "closed"},
	{context.Canceled, "canceled"},
	{context.DeadlineExceeded, "deadline_exceeded"},
	{net.ErrClosed, "connection_closed"},
	{port.ErrRouteConflict, "route_conflict"},
	{port.ErrTooLarge, "too_large"},
	{port.ErrHTTPStatus, "http_status"},
	{port.ErrRedirect, "redirect_refused"},
}

// causeOf returns the cause of an error. It takes nothing from the error but
// what it knows itself.
func causeOf(err error) cause {
	if err == nil {
		return cause{}
	}
	var c cause
	known := port.Cause(err)
	if known == nil {
		known = err // it may still match one that only this package knows
	}
	if errno, ok := known.(syscall.Errno); ok {
		c = cause{name: "system_error", errno: errno, numbered: true}
	}
	for _, s := range sentinels {
		if errors.Is(known, s.err) {
			c.name = s.name
			break
		}
	}
	return c
}

// resolveCause is causeOf for an error of a resolver, or of a download.
func resolveCause(err error) cause {
	var dns *net.DNSError
	if errors.As(err, &dns) {
		switch {
		case dns.IsNotFound:
			return dnsNotFound
		case dns.IsTimeout:
			return dnsTimeout
		}
	}
	return causeOf(err)
}

// fileReason is the reason for an error of core/state with the file called
// name.
func fileReason(name string, err error) string {
	switch {
	case errors.Is(err, state.ErrNotInstalled):
		return name + "_missing"
	case errors.Is(err, state.ErrCorrupt):
		return name + "_corrupt"
	case errors.Is(err, state.ErrRead):
		return name + "_unreadable"
	}
	return name + "_failed"
}

// updateReason is the reason for an error of core/update: its result code in
// lower case.
func updateReason(err error) string {
	var e *update.Error
	switch {
	case errors.Is(err, update.ErrNotNeeded):
		return reasonNotNeeded
	case errors.As(err, &e):
		return strings.ToLower(string(e.Code))
	}
	return strings.ToLower(string(codes.InternalError))
}

// upReasons are the reasons for the errors of tunnel.Up.
var upReasons = []struct {
	err    error
	reason string
}{
	{tunnel.ErrConfig, "tunnel_config"},
	{tunnel.ErrInterface, "interface_name"},
	{tunnel.ErrConfigure, "interface_configure"},
	{tunnel.ErrMTU, "interface_mtu"},
	{tunnel.ErrSetup, "wireguard_setup"},
	{tunnel.ErrStart, "wireguard_start"},
	{tunnel.ErrDeviceLost, "wireguard_lost"},
}

func upReason(err error) string {
	for _, r := range upReasons {
		if errors.Is(err, r.err) {
			return r.reason
		}
	}
	return "tunnel_failed"
}

// splitUp takes an error of tunnel.Up apart: the failure itself, and that of
// the cleanup after it, if any. Each has a cause of its own.
func splitUp(err error) (stage error, left *tunnel.CleanupError) {
	stage = err
	if !errors.As(err, &left) {
		return stage, nil
	}
	if all, ok := err.(interface{ Unwrap() []error }); ok {
		for _, e := range all.Unwrap() {
			var c *tunnel.CleanupError
			if !errors.As(e, &c) {
				return e, left
			}
		}
	}
	return stage, left
}

// logger writes the log of one run. Lines of the same message and reason are
// written once per logWindow; the next one after it says how many were not.
// Changes of the target and the tunnel, and first handshakes, are not limited:
// the last one in the log has to be the state.
// The fields are behind mu, which is held while a line is written: lines
// come in order, and none after close. Whoever writes a line may hold other
// locks, so a handler must not call back into the daemon.
type logger struct {
	handler slog.Handler
	clock   port.Clock

	mu     sync.Mutex
	closed bool
	lines  map[line]*window
}

type line struct{ msg, reason string }

// window is what the limit knows about a line.
type window struct {
	written    time.Time
	suppressed int
}

func newLogger(l *slog.Logger, clock port.Clock) *logger {
	h := slog.Handler(slog.DiscardHandler)
	if l != nil {
		h = l.Handler()
	}
	return &logger{handler: h, clock: clock, lines: map[line]*window{}}
}

// close ends the log. Goroutines of wireguard-go can outlive their device.
func (l *logger) close() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.closed = true
}

// log writes a line unless it is suppressed. Every string in it must be one
// of a fixed set, or a valid account ID.
func (l *logger) log(level slog.Level, msg, reason string, attrs ...slog.Attr) {
	l.write(level, msg, reason, true, attrs)
}

// write writes a line. A line that is not limited is always written, and
// does not count for the limit.
func (l *logger) write(level slog.Level, msg, reason string, limited bool, attrs []slog.Attr) {
	ctx := context.Background()
	if !l.handler.Enabled(ctx, level) {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return
	}
	now := l.clock.Now()
	r := slog.NewRecord(now.UTC(), level, msg, 0)
	if reason != "" {
		r.AddAttrs(slog.String("reason", reason))
	}
	r.AddAttrs(attrs...)
	if limited {
		key := line{msg, reason}
		w := l.lines[key]
		if w == nil {
			w = &window{}
			l.lines[key] = w
		} else if age := now.Sub(w.written); 0 <= age && age < logWindow {
			w.suppressed++
			return
		}
		if w.suppressed > 0 {
			r.AddAttrs(slog.Int("suppressed", w.suppressed))
		}
		*w = window{written: now}
	}
	_ = l.handler.Handle(ctx, r) // there is nowhere to report it
}

func (l *logger) info(msg, reason string) { l.log(slog.LevelInfo, msg, reason) }

// failed writes a line about a failure.
func (l *logger) failed(level slog.Level, msg, reason string, c cause) {
	l.log(level, msg, reason, causeAttrs(c)...)
}

// unlimited does so without a limit, for a change of the route in use that
// the log has to show each time.
func (l *logger) unlimited(level slog.Level, msg, reason string, c cause) {
	l.write(level, msg, reason, false, causeAttrs(c))
}

func causeAttrs(c cause) []slog.Attr {
	var attrs []slog.Attr
	if c.name != "" {
		attrs = append(attrs, slog.String("cause", c.name))
	}
	if c.numbered {
		attrs = append(attrs, slog.Uint64("errno", uint64(c.errno)))
	}
	return attrs
}

// cleanup writes the line about a failed cleanup.
func (l *logger) cleanup(reason string, err error) {
	l.failed(slog.LevelError, msgCleanupFailed, reason, causeOf(err))
}

// change writes the line about a change of the target or the tunnel.
func (l *logger) change(msg, reason string) { l.write(slog.LevelInfo, msg, reason, false, nil) }

// handshake writes the line about the first handshake of a tunnel.
func (l *logger) handshake(at time.Time) {
	l.write(slog.LevelInfo, msgHandshake, "", false, []slog.Attr{slog.Time("handshake_at", at.UTC())})
}

// wireGuard is a tunnel.Config.Event.
func (l *logger) wireGuard(e tunnel.Event) { l.log(slog.LevelWarn, string(e), "") }

// control is a control.Config.Report.
func (l *logger) control(e control.Event) {
	command := func(reason string) {
		var attrs []slog.Attr
		if e.Command != "" {
			attrs = append(attrs, slog.String("command", e.Command))
		}
		l.log(slog.LevelError, msgCommand, reason, attrs...)
	}
	switch e.Kind {
	case control.EventIdentifyFailed:
		l.failed(slog.LevelWarn, msgPeer, reasonIdentify, causeOf(e.Err))
	case control.EventPeerRefused:
		var attrs []slog.Attr
		switch e.Peer.Kind {
		case port.IdentityUID:
			attrs = append(attrs, slog.String("uid", e.Peer.Value))
		case port.IdentitySID:
			attrs = append(attrs, slog.String("sid", e.Peer.Value))
		}
		l.log(slog.LevelWarn, msgPeer, reasonNotAllowed, attrs...)
	case control.EventAcceptFailed:
		l.failed(slog.LevelWarn, msgAccept, "", causeOf(e.Err))
	case control.EventHandlerFailed:
		command(reasonError)
	case control.EventHandlerPanicked:
		command(reasonPanic)
	case control.EventResultRejected:
		command(reasonResult)
	}
}
