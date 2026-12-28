package tui

import (
	"fmt"
	"path/filepath"
	"slices"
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
	title      = "remotecc"
	labelShake = "最近握手"
	// The groups of the card: the route, the employee, and the update with
	// its two values.
	groupRoute    = "线路"
	groupEmployee = "员工"
	groupUpdate   = "更新"
	labelPending  = "待安装"
	labelAuto     = "自动检查"
	// daemonVersion follows the version of this program in the title when
	// the daemon runs another one; %s is that version.
	daemonVersion = "（守护进程 %s）"

	tunnelUp         = "已连接"
	tunnelDown       = "已断开"
	tunnelConnecting = "连接中"
	unknown          = "未知"
	loading          = "正在读取连接状态……"
	none             = "无"
	on               = "开"
	off              = "关"

	// stale replaces the state of the tunnel while it is up and the last
	// handshake is too old or missing; staleReasons follows on the next
	// line. The reasons are in the order of the requirement (R7).
	stale        = "握手过期"
	staleReasons = "可能原因：设备被停用、超出配额、本机网络"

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
	actionRoute  = "换线路"
	actionBack   = "切回"
	waitingRoute = "正在换线路……"
	waitingBack  = "正在切回……"
	// current marks the route of the tunnel in the list, and in the row of
	// the routes on a terminal without colours.
	current = "（当前）"
	// listHint is the line under the list of routes.
	listHint = "↑↓ 选择线路 · 回车 确认 · 数字键直接选 · Esc 收起"
	// needRoutes answers s without a status that lists the routes.
	needRoutes = "还不知道这台设备有哪些线路，请先按 r 刷新状态。"
	// notUp follows ROUTE_CHANGED when the tunnel was not up: the route
	// takes effect with the next connection. %s is the route.
	notUp = "已选“%s”：隧道现在没有连接，下次连接时使用这条线路。"
	// prompt shows when no handshake came within watchTime of a switch to
	// the route 加速 on a tunnel that was up, with a daemon that does not
	// report how far it is with joining; the text is that of FR-21.
	prompt = "加速线路需要在个人页确认网络已接入"
	// noHandshake shows instead of prompt for a switch to any other route;
	// %s is that route.
	noHandshake = "换到“%s”后 30 秒内还没有握手。"
	// backHint follows prompt, keyBack is the label of b in the menu; %s
	// is the route before the switch.
	backHint = "按 b 切回“%s”。"
	keyBack  = "切回“%s”"

	// The switch of 加速 (R3), in place of the list of routes on a device
	// with 加速 and 普通 (see accelSwitch): the labels of its item, which
	// also name the action, and the lines while it runs.
	menuAccelOn     = "打开加速"
	menuAccelOff    = "关闭加速"
	waitingAccelOn  = "正在打开加速……"
	waitingAccelOff = "正在关闭加速……"
	// fallenBack follows 普通 in the row of the routes while 加速 is on and
	// does not work; the daemon returns to it by itself.
	fallenBack = "（加速暂时不通，恢复后自动切换）"
	// switching is the row of the routes from a switch until a handshake
	// shows that the new route works; %s is that route.
	switching = "正在切换到%s……"
	// needTunnel answers s while the switch does not show: without a tunnel
	// the daemon does not say whether 加速 is on.
	needTunnel = "连接后才能打开或关闭加速。"

	// The desktop of the workspace (R10): the lines while its certificate is
	// checked, the workspace starts it, as it does not start with the
	// workspace, and the browser starts, and those about how it went. A
	// certificate that differs has the copy of TLS_PIN_FAILED; one that
	// cannot be read does not, as that copy speaks of a hijacked connection.
	waitingPin         = "正在核对证书……"
	waitingDesktop     = "正在准备工作区桌面……"
	waitingBrowser     = "正在打开浏览器……"
	desktopOpened      = "浏览器会警告自签名证书，指纹已核对，可以继续"
	desktopUnreachable = "连不上工作区桌面，没有打开浏览器；请稍后再试。"
	desktopNotStarted  = "工作区桌面没有启动，没有打开浏览器。请稍后再试；要看原因，请进入工作区运行 workspace-desktop start。"
	// browserFailed is followed by the address on a line of its own.
	browserFailed = "浏览器没有打开。指纹已核对，可以自己在浏览器里打开这个地址："
	// needDesktop answers o while the item does not show.
	needDesktop = "连接后才能打开工作区桌面。"

	// The update that waits to be installed: the line on top of the card,
	// the label of its item, which also names the action, and the line
	// while it runs. %s is the version.
	updateReady = "v%s 已下载并验签，可安装"
	menuInstall = "安装 v%s"
	installing  = "正在安装 v%s，最长等待 %d 分钟……"
	// confirmInstall is above the answers to the question whether to
	// install, confirmHint under them.
	confirmInstall = "安装 v%s 时连接会断开，通常几秒，最长约 4 分钟；不成功会自动用回当前版本。"
	confirmHint    = "↑↓ 选择 · 回车 确认 · 数字键直接选 · Esc 收起"
	// updated is the answer OK. It stays while the daemon restarts and
	// cannot be reached.
	updated = "已换到 v%s，守护进程正在重启；退出后重新运行 remotecc 使用新版本"
	// updatedRuns replaces updated once a status shows the new version.
	updatedRuns = "已换到 v%s；退出后重新运行 remotecc 使用新版本"
	// updateChanged says why the question has closed.
	updateChanged = "待安装的版本已变化。"
	// updateUnknown stands for outcomeUnknown: the update may go on.
	updateUnknown = "没有等到守护进程的回答，更新可能仍在进行；请稍后看上面的状态。"
	// These answer u without an update that waits, or without a status.
	noUpdate         = "没有待安装的更新。"
	needUpdateStatus = "还不知道有没有待安装的更新，请先按 r 刷新状态。"

	// The menu under the card (R11): the labels of its items, the arrow
	// between the current and the other route in the value of menuRoute,
	// and the line under it.
	menuEnter   = "进入工作区"
	menuDesktop = "打开工作区桌面"
	menuRoute   = "换线路"
	menuUp      = "连接"
	menuDown    = "断开连接"
	menuAutoOn  = "打开自动检查更新"
	menuAutoOff = "关闭自动检查更新"
	menuQuit    = "退出"
	routeArrow  = " → "
	menuHint    = "↑↓ 选择 · 回车 确认 · r 刷新"
	// keyEnter is the name of Enter in the column of keys of the menu.
	keyEnter = "回车"
	// marker marks the selected item of the menu and the route under the
	// cursor of the list.
	marker = "▸"
)

// notUpText is the line after ROUTE_CHANGED for route while the tunnel was
// not up.
func notUpText(route string) string { return fmt.Sprintf(notUp, route) }

// noHandshakeText is the line after a switch to route, not accelerated,
// that no handshake followed.
func noHandshakeText(route string) string { return fmt.Sprintf(noHandshake, route) }

// The answers to the question whether to install an update, by index.
const (
	chooseInstall = iota
	chooseLater
)

var confirmChoices = []string{chooseInstall: "现在安装", chooseLater: "以后再说"}

// installText is the label of the item that installs version.
func installText(version string) string { return fmt.Sprintf(menuInstall, version) }

// installingText is the line while version is being installed, with the time
// the screen waits for the answer, in whole minutes.
func installingText(version string) string {
	return fmt.Sprintf(installing, version, control.UpdateTimeout/time.Minute)
}

// updatedText is the line once version has been installed.
func updatedText(version string) string { return fmt.Sprintf(updated, version) }

// pendingOf is the version of the update that waits to be installed, empty
// without one or without a status.
func pendingOf(s *control.StatusData) string {
	if s == nil || s.PendingUpdate == nil {
		return ""
	}
	return *s.PendingUpdate
}

// item is an item of the menu: id stays the same while its label
// changes (连接 and 断开连接), key is the key whose action it runs, value
// a muted text after the label.
type item struct{ id, key, label, value string }

// The identities of the items of the menu.
const (
	itemBack    = "back"
	itemEnter   = "enter"
	itemDesktop = "desktop"
	itemRoute   = "route"
	itemConnect = "connect"
	itemUpdate  = "update"
	itemAuto    = "auto"
	itemQuit    = "quit"
)

// menuItems are the items of the menu for the status s, with the switch
// back to back first when back is set: 切回, 进入工作区 with a status, 打开工作区
// 桌面 when browser is set and the status has a desktop to open, 打开加速 or
// 关闭加速 on a device with that switch, else 换线路 with routes, 连接 or
// 断开连接, 安装 with an update that waits, the auto check with a status, 退出.
func menuItems(s *control.StatusData, back string, browser bool) []item {
	var items []item
	if back != "" {
		items = append(items, item{itemBack, "b", fmt.Sprintf(keyBack, back), ""})
	}
	if s != nil {
		items = append(items, item{itemEnter, "enter", menuEnter, ""})
	}
	if _, ok := desktopOf(s); ok && browser {
		items = append(items, item{itemDesktop, "o", menuDesktop, ""})
	}
	switch {
	case accelSwitch(s):
		if s.Route != nil {
			label, _ := accelToggle(s)
			items = append(items, item{itemRoute, "s", label, ""})
		}
	case len(routesOf(s)) > 0:
		items = append(items, item{itemRoute, "s", menuRoute, routeValue(s)})
	}
	connect := item{itemConnect, "c", menuUp, ""}
	if s != nil && (s.Tunnel == control.TunnelStateUp || s.Tunnel == control.TunnelStateConnecting) {
		connect.key, connect.label = "d", menuDown
	}
	items = append(items, connect)
	if v := pendingOf(s); v != "" {
		items = append(items, item{itemUpdate, "u", installText(v), ""})
	}
	if s != nil {
		auto := item{itemAuto, "a", menuAutoOn, ""}
		if s.AutoCheck {
			auto.label = menuAutoOff
		}
		items = append(items, auto)
	}
	return append(items, item{itemQuit, "q", menuQuit, ""})
}

// desktop is the desktop of the workspace, all from one status.
type desktop struct {
	// address is the one to open, and pin that of its certificate.
	address, pin string
	// stateDir has the ssh_config that reaches the workspace, vmHostname.
	stateDir, vmHostname string
}

// desktopOf returns the desktop of the workspace; false unless the tunnel is
// up and s has all of it.
func desktopOf(s *control.StatusData) (desktop, bool) {
	if s == nil || s.Tunnel != control.TunnelStateUp || s.DesktopURL == nil || *s.DesktopURL == "" || s.TLSCertificateSHA256 == nil ||
		s.VMHostname == nil || *s.VMHostname == "" || !filepath.IsAbs(s.EmployeeStateDir) {
		return desktop{}, false
	}
	return desktop{address: *s.DesktopURL, pin: *s.TLSCertificateSHA256, stateDir: s.EmployeeStateDir, vmHostname: *s.VMHostname}, true
}

// unjoined reports whether the daemon is joining 加速, or has failed to. A
// daemon that does not report it never is.
func unjoined(s *control.StatusData) bool {
	return s != nil && (s.AccelJoin == control.AccelJoinJoining || s.AccelJoin == control.AccelJoinFailed)
}

// dialling reports whether the tunnel uses 加速 and waits for a handshake
// there, for some seconds until the daemon falls back.
func dialling(s *control.StatusData) bool {
	return s != nil && s.AccelJoin == control.AccelJoinJoining && s.RouteActive != nil && *s.RouteActive == bundle.RouteAccelerated
}

// accelSwitch reports whether 加速 is a switch on the screen: the device has
// the routes 加速 and 普通 and no other, and the daemon falls back from the
// one to the other by itself. Otherwise the routes are a list to pick from.
func accelSwitch(s *control.StatusData) bool {
	routes := routesOf(s)
	return joinReported(s) && len(routes) == 2 &&
		slices.Contains(routes, bundle.RouteAccelerated) && slices.Contains(routes, bundle.RouteDirect)
}

// accelToggle is the label of the switch of 加速 for the selected route of s,
// and the route that it selects.
func accelToggle(s *control.StatusData) (label, route string) {
	if s.Route != nil && *s.Route == bundle.RouteAccelerated {
		return menuAccelOff, bundle.RouteDirect
	}
	return menuAccelOn, bundle.RouteAccelerated
}

// routeValue is the value of the item 换线路: the current route and the
// other one when the device has two and the current one is of them, else
// the current route, or nothing.
func routeValue(s *control.StatusData) string {
	cur, routes := orNone(s.Route), routesOf(s)
	switch {
	case cur == none:
		return ""
	case len(routes) == 2 && slices.Contains(routes, cur):
		other := routes[0]
		if other == cur {
			other = routes[1]
		}
		return cur + routeArrow + other
	}
	return cur
}

// highlight is the index of the selected item of items: the one with the
// identity sel; without it, with a status known, the item at index, kept
// in the list; else none, -1.
func highlight(items []item, sel string, index int, known bool) int {
	if i := slices.IndexFunc(items, func(it item) bool { return it.id == sel }); i >= 0 {
		return i
	}
	if !known || len(items) == 0 {
		return -1
	}
	return clamp(index, 0, len(items)-1)
}

// clamp is i kept within lo and hi.
func clamp(i, lo, hi int) int { return max(lo, min(i, hi)) }

// waitingUp says that up runs, and how long the screen waits for its
// answer, in whole minutes.
var waitingUp = fmt.Sprintf("正在连接，最长等待 %d 分钟……", control.CommandTimeout.Round(time.Minute)/time.Minute)

// Widths, in terminal cells.
const (
	// labelWidth is the width of the label column of the rows.
	labelWidth = 10
	// stateWidth is the width of the state of the tunnel, before the
	// handshake.
	stateWidth = 12
	// The outer width of the card, borders included, before the window
	// narrows it.
	cardMin, cardMax = 56, 80
	// cardPadding is the space between the side borders and the text.
	cardPadding = 3
	// indent is the margin of the lines under the card.
	indent = 2
	// menuLabelWidth is the width of the label of an item of the menu
	// that has a value.
	menuLabelWidth = 18
	// keyGap is the least space between the text of an item of the menu
	// and the column of its keys.
	keyGap = 3
)

// The styles of the screen. The colours are ANSI 16 indices, so that they
// follow the theme of the terminal; the program drops them on a terminal
// without colours, and keeps the bold.
var (
	green   = lipgloss.NewStyle().Foreground(lipgloss.Green)
	yellow  = lipgloss.NewStyle().Foreground(lipgloss.Yellow)
	red     = lipgloss.NewStyle().Foreground(lipgloss.Red)
	muted   = lipgloss.NewStyle().Foreground(lipgloss.BrightBlack)
	accent  = lipgloss.NewStyle().Foreground(lipgloss.Cyan).Bold(true)
	bold    = lipgloss.NewStyle().Bold(true)
	cardBox = lipgloss.NewStyle().Border(lipgloss.RoundedBorder(), false, true, true, true).BorderForeground(lipgloss.BrightBlack)
)

// dot is the mark in front of the state; its colour is the state's.
const dot = "●"

// outcome is the answer to an action.
type outcome struct {
	action string
	code   codes.Code // of the answer, unless late is set
	late   bool       // no answer in time
	sent   bool       // with late: the command was written
	// after, when set, is a line of the screen after the copy.
	after string
	// lines, when set, are the whole answer, one that has no result code;
	// action, code and late are not used then.
	lines []string
	// updated, when set, is the version that was installed (see
	// settleUpdated).
	updated string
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
	// listing: the list of the routes of status shows, in place of the
	// menu, with the cursor on the route of that index.
	listing bool
	cursor  int
	// confirming, when set, is the version of the update that the screen
	// asks about, in place of the menu, with the cursor on the answer of the
	// index choice.
	confirming string
	choice     int
	// browser: the program can open the desktop of the workspace.
	browser bool
	// sel is the identity of the selected item of the menu, selIndex the
	// index it had (see highlight).
	sel      string
	selIndex int
	// back, when set, is the route to switch back to: the screen shows
	// prompt, the line that no handshake followed the switch, and the item
	// that switches back.
	back, prompt string
	// toDirect: 加速 was turned off, and no handshake over 普通 has shown yet.
	toDirect bool
	// width and height are the size of the window in cells, 0 while it is
	// not known: nothing is wrapped to the window and nothing cut.
	width, height int
	// colorless: the terminal shows no colours, so the current route is
	// marked with text.
	colorless bool
}

// line is a line of the card before it is wrapped: head, then text; a
// line that wraps goes on under text. measure, when set, stands for text
// in the natural width of the card.
type line struct{ head, text, measure string }

// widestShake is the widest value of the handshake: the status line is
// measured with it, so that the card keeps its width while the age of the
// handshake grows, and from one state with a status to another.
var widestShake = time.DateTime + "（" + age(59*time.Minute) + "）"

// render returns the screen: the card, the lines about the last key or
// action under it, the menu or the list of routes, the note, and the line
// under the menu or the list last.
func render(v view) string {
	top := card(v)
	var blocks [][]string
	if d := v.done; d != nil {
		blocks = append(blocks, outcomeLines(d, v.recovery))
	}
	if v.back != "" {
		blocks = append(blocks, []string{yellow.Render(v.prompt), fmt.Sprintf(backHint, v.back)})
	}
	if v.waiting != "" {
		blocks = append(blocks, []string{muted.Render(v.waiting)})
	}
	for _, block := range blocks {
		top = append(top, "")
		for _, l := range block {
			top = append(top, under(l, v.width)...)
		}
	}
	top = append(top, "")
	rows, hint := bottomRows(v)
	var note []string
	if v.note != "" && v.note != hint {
		note = under(v.note, v.width)
	}
	return strings.Join(fit(top, rows, note, under(muted.Render(hint), v.width), v.width, v.height), "\n")
}

// bottomRows are the rows under the card, and the line under them: the
// question about an update, the list of the routes, or the menu.
func bottomRows(v view) (rows []string, hint string) {
	switch {
	case v.confirming != "":
		return confirmLines(v), confirmHint
	case v.listing && len(routesOf(v.status)) > 0:
		return listLines(v), listHint
	}
	return menuLines(v), menuHint
}

// outcomeLines are the lines of the answer to an action: the copy of its
// code, green on success and red otherwise, with the next step of a
// failure, then the line after it.
func outcomeLines(d *outcome, recovery string) []string {
	var lines []string
	switch {
	case len(d.lines) > 0:
		return d.lines
	case d.late && d.sent:
		lines = append(lines, d.action+"："+outcomeUnknown)
	case d.late:
		lines = append(lines, d.action+"："+notSent)
	case d.code.Success():
		lines = append(lines, d.action+"："+green.Render(copyOf(d.code)))
	default:
		lines = append(lines, d.action+"："+red.Render(copyOf(d.code)), nextStep(d.code, recovery))
	}
	if d.after != "" {
		lines = append(lines, d.after)
	}
	return lines
}

// card returns the lines of the card: the title in its top border, the
// state of the tunnel, and the rows.
func card(v view) []string {
	body := cardLines(v)
	version := v.version
	if s := v.status; s != nil && s.Version != v.version {
		version += fmt.Sprintf(daemonVersion, s.Version)
	}

	// The natural width fits the longest line and the title with the
	// version; the window narrows it.
	natural := lipgloss.Width("╭─ "+title+"  "+version+" ─╮") + 1
	for _, l := range body {
		text := l.text
		if l.measure != "" {
			text = l.measure
		}
		natural = max(natural, lipgloss.Width(l.head)+lipgloss.Width(text)+2*cardPadding+2)
	}
	width := min(max(natural, cardMin), cardMax)
	if v.width > 0 {
		width = min(width, v.width)
	}
	width = max(width, 4)
	padding := min(max((width-3)/2, 0), cardPadding)
	inner := width - 2 - 2*padding

	var text []string
	for _, l := range body {
		text = append(text, wrapped(l, inner)...)
	}
	box := cardBox.Padding(1, padding).Width(width).Render(strings.Join(text, "\n"))
	return append([]string{titleLine(version, width)}, strings.Split(box, "\n")...)
}

// titleLine is the top border of a card width cells wide, with the name
// of the program on the left and version on the right; without version
// when both do not fit, and without either when the name does not fit.
func titleLine(version string, width int) string {
	left := muted.Render("╭─ ") + bold.Render(title) + " "
	right := " " + version + muted.Render(" ─╮")
	fill := width - lipgloss.Width(left) - lipgloss.Width(right)
	if fill < 1 {
		right = muted.Render("╮")
		fill = width - lipgloss.Width(left) - lipgloss.Width(right)
	}
	if fill < 1 {
		return muted.Render("╭" + strings.Repeat("─", max(width-2, 0)) + "╮")
	}
	return left + muted.Render(strings.Repeat("─", fill)) + right
}

// cardLines are the lines in the card: the update that waits, the state with its dot, or the
// problem that keeps the daemon from connecting with its next step, and the
// rows of a status; the copy of a failure and its next step without one.
func cardLines(v view) []line {
	mark := func(style lipgloss.Style) string { return style.Render(dot) + " " }
	s := v.status
	switch {
	case s == nil && v.late:
		return []line{{head: mark(yellow), text: noAnswer}}
	case s == nil && v.failure == "":
		return []line{{head: mark(muted), text: loading}} // no answer yet
	case s == nil:
		return []line{{head: mark(red), text: copyOf(v.failure)}, {head: "  ", text: nextStep(v.failure, v.recovery)}}
	}

	state, style := tunnelText(s.Tunnel), red
	switch s.Tunnel {
	case control.TunnelStateUp:
		style = green
	case control.TunnelStateConnecting:
		style = yellow
	}
	old := isStale(s, v.now)
	if old {
		state, style = stale, yellow
	}
	problem := verify.Problem(*s)
	if problem != "" {
		e, _ := codes.Lookup(problem)
		state, style = e.Label, red
	}
	shake := none
	if at, known := handshake(s); known {
		shake = at.In(location(v.loc)).Format(time.DateTime) + "（" + age(v.now.Sub(at)) + "）"
	}
	lead := padTo(state, stateWidth) + labelShake + " "
	var lines []line
	if p := pendingOf(s); p != "" {
		lines = append(lines, line{text: accent.Render(fmt.Sprintf(updateReady, p))}, line{})
	}
	lines = append(lines, line{mark(style), padTo(state, stateWidth) + muted.Render(labelShake) + " " + shake, lead + widestShake})
	if old {
		lines = append(lines, line{head: "  ", text: yellow.Render(staleReasons)})
	}
	if problem != "" {
		lines = append(lines, line{head: "  ", text: nextStep(problem, v.recovery)})
	}
	auto := off
	if s.AutoCheck {
		auto = green.Render(on)
	}
	sep := muted.Render(" · ")
	row := func(label, value string) line { return line{head: muted.Render(padded(label)), text: value} }
	lines = append(lines,
		line{},
		row(groupRoute, routeRow(s, v.colorless, v.toDirect)),
		row(groupEmployee, employeeID(s)),
		row(groupUpdate, muted.Render(labelPending)+" "+orNone(s.PendingUpdate)+sep+muted.Render(labelAuto)+" "+auto),
	)
	if p := verify.UpdateProblem(*s); p != "" {
		lines = append(lines, line{head: padded(""), text: yellow.Render(copyOf(p))})
	}
	return lines
}

// routeRow is the value of the row of the routes. With the switch of 加速,
// and while the daemon has fallen back, it is the route that carries the
// traffic alone, with fallenBack in the second case, or switching while no
// handshake has shown that it works. Else the routes of the
// device with the current one in the accent and the others muted, marked
// with current on a terminal without colours. Without a current route, or
// with one the device does not list, the current route alone, or none.
func routeRow(s *control.StatusData, colorless, toDirect bool) string {
	cur, routes := orNone(s.Route), routesOf(s)
	if cur == none {
		return none
	}
	if fallen := unjoined(s) && s.RouteActive != nil && *s.RouteActive != cur; fallen || accelSwitch(s) {
		if s.RouteActive != nil {
			cur = *s.RouteActive
		}
		switch {
		case toDirect:
			return yellow.Render(fmt.Sprintf(switching, bundle.RouteDirect))
		case dialling(s):
			return yellow.Render(fmt.Sprintf(switching, bundle.RouteAccelerated))
		}
		if fallen {
			return accent.Render(cur) + fallenBack
		}
		return accent.Render(cur)
	}
	if !slices.Contains(routes, cur) {
		return accent.Render(cur)
	}
	parts := make([]string, len(routes))
	for i, r := range routes {
		parts[i] = muted.Render(r)
		if r == cur {
			parts[i] = accent.Render(r)
			if colorless {
				parts[i] += current
			}
		}
	}
	return strings.Join(parts, muted.Render(" · "))
}

// wrapped returns l wrapped to width cells, the lines after the first
// under its text; l whole when its text would have too little room.
func wrapped(l line, width int) []string {
	head := lipgloss.Width(l.head)
	if width-head < 8 || head+lipgloss.Width(l.text) <= width {
		return []string{l.head + l.text}
	}
	lines := strings.Split(wrap(l.text, width-head), "\n")
	for i := range lines {
		if i == 0 {
			lines[i] = l.head + lines[i]
		} else {
			lines[i] = strings.Repeat(" ", head) + lines[i]
		}
	}
	return lines
}

// under returns the lines of s under the card: indented, and wrapped to
// width when it is known.
func under(s string, width int) []string {
	margin := strings.Repeat(" ", indent)
	if width-indent < 1 || lipgloss.Width(s)+indent <= width {
		return []string{margin + s}
	}
	lines := strings.Split(wrap(s, width-indent), "\n")
	for i := range lines {
		lines[i] = margin + lines[i]
	}
	return lines
}

// menuLines returns the menu: an item a line, the selected one marked
// and in the accent, the key of each item muted in a column on the right;
// all of it muted while an action runs (waiting). When the window is too
// narrow for the column, the keys go before any label wraps.
func menuLines(v view) []string {
	items := menuItems(v.status, v.back, v.browser)
	sel := highlight(items, v.sel, v.selIndex, v.status != nil)
	heads, texts, keys := make([]string, len(items)), make([]string, len(items)), make([]string, len(items))
	textWidth, keyWidth := 0, 0
	for i, it := range items {
		mark, label, value := "  ", it.label, muted.Render(it.value)
		switch {
		case v.waiting != "":
			if i == sel {
				mark = muted.Render(marker) + " "
			}
			label = muted.Render(label)
		case i == sel:
			mark, label = accent.Render(marker)+" ", accent.Render(label)
		}
		text := label
		if it.value != "" {
			text = padTo(label, menuLabelWidth) + value
		}
		heads[i], texts[i], keys[i] = strings.Repeat(" ", indent)+mark, text, it.key
		if keys[i] == "enter" {
			keys[i] = keyEnter
		}
		textWidth = max(textWidth, lipgloss.Width(heads[i])+lipgloss.Width(text))
		keyWidth = max(keyWidth, lipgloss.Width(keys[i]))
	}
	withKeys := v.width <= 0 || textWidth+keyGap+keyWidth <= v.width
	var lines []string
	for i := range items {
		if !withKeys {
			lines = append(lines, wrapped(line{head: heads[i], text: texts[i]}, v.width)...)
			continue
		}
		used := lipgloss.Width(heads[i]) + lipgloss.Width(texts[i])
		pad := textWidth - used + keyGap + keyWidth - lipgloss.Width(keys[i])
		lines = append(lines, heads[i]+texts[i]+strings.Repeat(" ", pad)+muted.Render(keys[i]))
	}
	return lines
}

// listLines returns the list of the routes of the status, the route of the
// tunnel marked current.
func listLines(v view) []string {
	routes := routesOf(v.status)
	texts := slices.Clone(routes)
	for i, r := range routes {
		if v.status.Route != nil && *v.status.Route == r {
			texts[i] += current
		}
	}
	return numbered(texts, clamp(v.cursor, 0, len(routes)-1), v.width)
}

// confirmLines returns the question about an update: what installing it does
// to the connection, then the answers. They are one block, so that a short
// window keeps the first as long as it can.
func confirmLines(v view) []string {
	lines := append(under(fmt.Sprintf(confirmInstall, v.confirming), v.width), "")
	return append(lines, numbered(confirmChoices, v.choice, v.width)...)
}

// numbered returns texts as the lines of a list, numbered from 1, the one at
// cursor marked and in the accent.
func numbered(texts []string, cursor, width int) []string {
	var lines []string
	for i, t := range texts {
		mark, text := "  ", fmt.Sprintf("%d %s", i+1, t)
		if i == cursor {
			mark, text = accent.Render(marker)+" ", accent.Render(text)
		}
		lines = append(lines, wrapped(line{head: strings.Repeat(" ", indent) + mark, text: text}, width)...)
	}
	return lines
}

// fit returns top, then rows (the menu or the list), a blank line, note
// and hint, each line wrapped to width when it is known. When height is
// known and the lines do not fit, lines of top are cut from its end, so
// that rows and hint stay at the bottom of the window; when even those do
// not fit, the note goes, then the blank line, then lines from the top of
// rows.
func fit(top, rows, note, hint []string, width, height int) []string {
	wrap := func(lines []string) []string {
		if width <= 0 {
			return lines
		}
		var out []string
		for _, l := range lines {
			if lipgloss.Width(l) <= width {
				out = append(out, l)
				continue
			}
			out = append(out, strings.Split(wrap(l, width), "\n")...)
		}
		return out
	}
	top, rows, note, hint = wrap(top), wrap(rows), wrap(note), wrap(hint)
	gap := []string{""}
	if height > 0 && len(rows)+len(gap)+len(note)+len(hint) > height {
		note = nil
		if len(rows)+len(gap)+len(hint) > height {
			gap = nil
		}
	}
	bottom := slices.Concat(rows, gap, note, hint)
	if height > 0 && len(top)+len(bottom) > height {
		if len(bottom) >= height {
			return bottom[len(bottom)-height:]
		}
		top = top[:height-len(bottom)]
	}
	return append(top, bottom...)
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
func padded(label string) string { return padTo(label, labelWidth) }

// padTo is s followed by spaces up to width cells, at least one.
func padTo(s string, width int) string {
	return s + strings.Repeat(" ", max(width-lipgloss.Width(s), 1))
}
