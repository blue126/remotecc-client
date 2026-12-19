package tui

import (
	"fmt"
	"strings"
	"time"

	"charm.land/lipgloss/v2"

	"github.com/blue126/remotecc-client/internal/core/bundle"
	"github.com/blue126/remotecc-client/internal/core/codes"
	"github.com/blue126/remotecc-client/internal/core/control"
	"github.com/blue126/remotecc-client/internal/core/verify"
)

// The text of the screen that is not the copy of a result code.
const (
	title         = "remotecc"
	labelTunnel   = "连接状态"
	labelShake    = "最近握手"
	labelRoute    = "当前线路"
	labelEmployee = "员工ID"
	labelVersion  = "客户端版本"
	labelPending  = "待安装更新"
	labelAuto     = "自动检查更新"

	tunnelUp         = "已连接"
	tunnelDown       = "已断开"
	tunnelConnecting = "连接中"
	unknown          = "未知"
	loading          = "正在读取连接状态……"
	none             = "无"
	on               = "开"
	off              = "关"

	// stale and staleReasons follow the handshake while the tunnel is up
	// and the last handshake is too old or missing. The reasons are in the
	// order of the requirement (R7).
	stale        = "握手过期"
	staleReasons = "可能原因：设备被停用、超出配额、本机网络"

	// keys is the line of keys; while the screen offers to switch back,
	// keysBack goes in after its route key.
	keys     = keysRoute + " · a 开关自动检查 · r 刷新 · q 或 Esc 退出"
	keysHint = "请按下面的一个键；字母键没有反应时，请把输入法切换到英文（ABC）。"
	// needStatus answers a without a status: the value to switch to is not
	// known.
	needStatus = "还不知道自动检查更新现在是开还是关，请先按 r 刷新状态。"

	// The daemon took the connection but did not answer in time: it may
	// run and be busy, so neither DAEMON_NOT_RUNNING nor its recovery step.
	noAnswer = "守护进程没有及时回答；稍后自动刷新，也可以按 r 重试。"
	// The command was written and its answer got lost: the daemon may have
	// done it.
	outcomeUnknown = "结果未知：守护进程没有及时回答，下一次刷新的状态会显示结果。"
	// The daemon took the connection and did not answer before the command
	// was written.
	notSent = "守护进程没有及时回答，命令没有发出；请稍后再试。"

	// The names of the actions, in front of the copy of their answer.
	actionUp        = "连接"
	actionDown      = "断开"
	actionAutoCheck = "自动检查更新"

	waitingDown = "正在断开……"
	waitingAuto = "正在切换自动检查更新……"

	// The route switch (R9).
	keysRoute    = "回车 进入工作区 · c 连接 · d 断开 · s 换线路"
	actionRoute  = "换线路"
	actionBack   = "切回"
	waitingRoute = "正在换线路……"
	waitingBack  = "正在切回……"
	// current marks the route of the tunnel in the list.
	current = "（当前）"
	// listHint follows the list of routes.
	listHint = "按数字键选择线路，按 s 收起。"
	// needRoutes answers s without a status that lists the routes.
	needRoutes = "还不知道这台设备有哪些线路，请先按 r 刷新状态。"
	// notUp follows ROUTE_CHANGED when the tunnel was not up: the route
	// takes effect with the next connection. %s is the route.
	notUp = "已选“%s”：隧道现在没有连接，下次连接时使用这条线路。"
	// prompt shows when no handshake came within watchTime of a switch to
	// the route accelerated on a tunnel that was up; the text is that of
	// FR-21.
	prompt = "加速线路需要在个人页确认网络已接入"
	// noHandshake shows instead of prompt for a switch to any other route;
	// %s is that route.
	noHandshake = "换到“%s”后 30 秒内还没有握手。"
	// backHint follows prompt, keysBack is its part of the line of keys;
	// %s is the route before the switch.
	backHint = "按 b 切回“%s”。"
	keysBack = "b 切回“%s”"
)

// notUpText is the line after ROUTE_CHANGED for route while the tunnel was
// not up.
func notUpText(route string) string { return fmt.Sprintf(notUp, route) }

// noHandshakeText is the line after a switch to route, not accelerated,
// that no handshake followed.
func noHandshakeText(route string) string { return fmt.Sprintf(noHandshake, route) }

// keyLine is the line of keys, with b when back is set.
func keyLine(back string) string {
	if back == "" {
		return keys
	}
	return keysRoute + " · " + fmt.Sprintf(keysBack, back) + strings.TrimPrefix(keys, keysRoute)
}

// waitingUp says that up runs, and how long the screen waits for its
// answer, in whole minutes.
var waitingUp = fmt.Sprintf("正在连接，最长等待 %d 分钟……", control.CommandTimeout.Round(time.Minute)/time.Minute)

// labelWidth is the width of the label column, in terminal cells.
const labelWidth = 14

// outcome is the answer to an action.
type outcome struct {
	action string
	code   codes.Code // of the answer, unless late is set
	late   bool       // no answer in time
	sent   bool       // with late: the command was written
	// after, when set, is a line of the screen after the copy.
	after string
}

// view is everything the screen shows. render makes the text of it.
type view struct {
	// status is the answer to the last status query, nil when it failed
	// with failure, when it got no answer in time (late), or before the
	// first answer, when failure is empty.
	status  *control.StatusData
	failure codes.Code
	late    bool
	// done is the answer to the action of the last key line, if any.
	done *outcome
	// note, when set, is a line about the last key: the hint about the
	// keys, or that a needs a status.
	note string
	// waiting, when set, says which action runs.
	waiting string
	// now is the time of the status, loc the zone of the times shown.
	now time.Time
	loc *time.Location
	// version is the version of this program.
	version string
	// recovery, when set, replaces the next step of DAEMON_NOT_RUNNING.
	recovery string
	// listing: the list of the routes of status shows.
	listing bool
	// back, when set, is the route to switch back to: the screen shows
	// prompt, the line that no handshake followed the switch, and the key b.
	back, prompt string
}

// render returns the screen, which ends with the line of keys.
func render(v view) string {
	var b strings.Builder
	line := func(s string) {
		b.WriteString(s)
		b.WriteByte('\n')
	}
	row := func(label, value string) { line(padded(label) + value) }

	line(title)
	if s := v.status; s != nil {
		row(labelTunnel, tunnelText(s.Tunnel))
		at, known := handshake(s)
		if known {
			row(labelShake, at.In(location(v.loc)).Format(time.DateTime)+"（"+age(v.now.Sub(at))+"）")
		} else {
			row(labelShake, none)
		}
		if isStale(s, v.now) {
			row(stale, staleReasons)
		}
		row(labelRoute, orNone(s.Route))
		row(labelEmployee, employeeID(s))
		version := v.version
		if s.Version != v.version {
			version += "（守护进程 " + s.Version + "）"
		}
		row(labelVersion, version)
		row(labelPending, orNone(s.PendingUpdate))
		auto := off
		if s.AutoCheck {
			auto = on
		}
		row(labelAuto, auto)
	} else if v.late {
		line(noAnswer)
		row(labelVersion, v.version)
	} else if v.failure == "" {
		line(loading) // no answer yet
		row(labelVersion, v.version)
	} else {
		line(copyOf(v.failure))
		line(nextStep(v.failure, v.recovery))
		row(labelVersion, v.version)
	}
	if v.done != nil || v.back != "" {
		line("")
	}
	if d := v.done; d != nil {
		switch {
		case d.late && d.sent:
			line(d.action + "：" + outcomeUnknown)
		case d.late:
			line(d.action + "：" + notSent)
		default:
			line(d.action + "：" + copyOf(d.code))
			if !d.code.Success() {
				line(nextStep(d.code, v.recovery))
			}
		}
		if d.after != "" {
			line(d.after)
		}
	}
	if v.back != "" {
		line(v.prompt)
		line(fmt.Sprintf(backHint, v.back))
	}
	if v.waiting != "" {
		line("")
		line(v.waiting)
	}
	if routes := routesOf(v.status); v.listing && len(routes) > 0 {
		line("")
		for i, r := range routes {
			if v.status.Route != nil && *v.status.Route == r {
				r += current
			}
			line(fmt.Sprintf("%d %s", i+1, r))
		}
		line(listHint)
	}
	line("")
	if v.note != "" {
		line(v.note)
	}
	b.WriteString(keyLine(v.back))
	return b.String()
}

// routesOf returns the routes of the device of s; none without s.
func routesOf(s *control.StatusData) []string {
	if s == nil || s.Routes == nil {
		return nil
	}
	return *s.Routes
}

// copyOf is the label of a result code, and the code: 成功（OK）.
func copyOf(c codes.Code) string {
	e, ok := codes.Lookup(c)
	if !ok {
		e, _ = codes.Lookup(codes.InternalError)
	}
	return e.Label + "（" + string(e.Code) + "）"
}

// nextStep is the next step of the registry for a result code; for
// DAEMON_NOT_RUNNING, recovery if it is set.
func nextStep(c codes.Code, recovery string) string {
	if c == codes.DaemonNotRunning && recovery != "" {
		return recovery
	}
	e, ok := codes.Lookup(c)
	if !ok {
		e, _ = codes.Lookup(codes.InternalError)
	}
	return e.NextStep
}

func tunnelText(t control.TunnelState) string {
	switch t {
	case control.TunnelStateUp:
		return tunnelUp
	case control.TunnelStateDown:
		return tunnelDown
	case control.TunnelStateConnecting:
		return tunnelConnecting
	}
	return unknown
}

// handshake returns the time of the last handshake, if it is known.
func handshake(s *control.StatusData) (time.Time, bool) {
	if s.LastHandshake == nil {
		return time.Time{}, false
	}
	at, err := time.Parse(time.RFC3339, *s.LastHandshake)
	return at, err == nil
}

// isStale reports whether the tunnel is up without a handshake within
// verify.HandshakeWindow: none, one not known, or an older one, as verify
// counts it.
func isStale(s *control.StatusData, now time.Time) bool {
	if s.Tunnel != control.TunnelStateUp {
		return false
	}
	at, known := handshake(s)
	return !known || now.Sub(at) > verify.HandshakeWindow
}

// age says how long ago something happened.
func age(d time.Duration) string {
	d = max(d, 0)
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%d 秒前", int(d/time.Second))
	case d < time.Hour:
		return fmt.Sprintf("%d 分钟前", int(d/time.Minute))
	case d < 24*time.Hour:
		return fmt.Sprintf("%d 小时前", int(d/time.Hour))
	}
	return fmt.Sprintf("%d 天前", int(d/(24*time.Hour)))
}

// employeeID is the vm_hostname of the device without its prefix, as in
// the name of the workspace.
func employeeID(s *control.StatusData) string {
	if s.VMHostname == nil {
		return unknown
	}
	id, ok := strings.CutPrefix(*s.VMHostname, bundle.SSHAliasPrefix)
	if !ok || id == "" {
		return unknown
	}
	return id
}

func orNone(s *string) string {
	if s == nil || *s == "" {
		return none
	}
	return *s
}

func location(loc *time.Location) *time.Location {
	if loc == nil {
		return time.UTC
	}
	return loc
}

// padded is label followed by spaces up to labelWidth cells, at least one.
func padded(label string) string {
	return label + strings.Repeat(" ", max(labelWidth-lipgloss.Width(label), 1))
}
