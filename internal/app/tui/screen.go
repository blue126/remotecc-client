package tui

import (
	"fmt"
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
	// backHint follows prompt, keyBack is the label of b in the line of
	// keys; %s is the route before the switch.
	backHint = "按 b 切回“%s”。"
	keyBack  = "切回“%s”"
)

// notUpText is the line after ROUTE_CHANGED for route while the tunnel was
// not up.
func notUpText(route string) string { return fmt.Sprintf(notUp, route) }

// noHandshakeText is the line after a switch to route, not accelerated,
// that no handshake followed.
func noHandshakeText(route string) string { return fmt.Sprintf(noHandshake, route) }

// keyItem is a key of the line of keys and what it does. A key of two
// names joins them with keyOr: each name has its own keycap.
type keyItem struct{ key, label string }

const keyOr = " 或 "

var (
	// keysRoute are the keys up to s; while the screen offers to switch
	// back, b goes in after them, then keysRest.
	keysRoute = []keyItem{{"回车", "进入工作区"}, {"c", "连接"}, {"d", "断开"}, {"s", "换线路"}}
	keysRest  = []keyItem{{"a", "开关自动检查"}, {"r", "刷新"}, {"q" + keyOr + "Esc", "退出"}}
)

// keyItems are the keys of the line of keys, with b when back is set.
func keyItems(back string) []keyItem {
	items := slices.Clone(keysRoute)
	if back != "" {
		items = append(items, keyItem{"b", fmt.Sprintf(keyBack, back)})
	}
	return append(items, keysRest...)
}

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
	// keyGap is the space between two keys of the line of keys.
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
	keycap  = lipgloss.NewStyle().Bold(true).Padding(0, 1).Background(lipgloss.White).Foreground(lipgloss.Black)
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
// action under it, and the line of keys last.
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
	if routes := routesOf(v.status); v.listing && len(routes) > 0 {
		var list []string
		for i, r := range routes {
			if v.status.Route != nil && *v.status.Route == r {
				r = accent.Render(r) + current
			}
			list = append(list, fmt.Sprintf("%d %s", i+1, r))
		}
		blocks = append(blocks, append(list, listHint))
	}
	for _, block := range blocks {
		top = append(top, "")
		for _, l := range block {
			top = append(top, under(l, v.width)...)
		}
	}
	if len(blocks) > 0 || v.note != "" {
		top = append(top, "")
	}
	var bottom []string
	if v.note != "" {
		bottom = under(v.note, v.width)
	}
	bottom = append(bottom, keyLines(v.back, v.width)...)
	return strings.Join(fit(top, bottom, v.width, v.height), "\n")
}

// outcomeLines are the lines of the answer to an action: the copy of its
// code, green on success and red otherwise, with the next step of a
// failure, then the line after it.
func outcomeLines(d *outcome, recovery string) []string {
	var lines []string
	switch {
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

// cardLines are the lines in the card: the state with its dot, and the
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
	shake := none
	if at, known := handshake(s); known {
		shake = at.In(location(v.loc)).Format(time.DateTime) + "（" + age(v.now.Sub(at)) + "）"
	}
	lead := padTo(state, stateWidth) + labelShake + " "
	lines := []line{{mark(style), padTo(state, stateWidth) + muted.Render(labelShake) + " " + shake, lead + widestShake}}
	if old {
		lines = append(lines, line{head: "  ", text: yellow.Render(staleReasons)})
	}
	auto := off
	if s.AutoCheck {
		auto = green.Render(on)
	}
	sep := muted.Render(" · ")
	row := func(label, value string) line { return line{head: muted.Render(padded(label)), text: value} }
	return append(lines,
		line{},
		row(groupRoute, routeRow(s, v.colorless)),
		row(groupEmployee, employeeID(s)),
		row(groupUpdate, muted.Render(labelPending)+" "+orNone(s.PendingUpdate)+sep+muted.Render(labelAuto)+" "+auto),
	)
}

// routeRow is the value of the row of the routes: the routes of the
// device with the current one in the accent and the others muted, marked
// with current on a terminal without colours. Without a current route, or
// with one the device does not list, the current route alone, or none.
func routeRow(s *control.StatusData, colorless bool) string {
	cur, routes := orNone(s.Route), routesOf(s)
	if cur == none {
		return none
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

// keyLines returns the line of keys, with b when back is set, wrapped
// between two keys to width when it is known, never inside one.
func keyLines(back string, width int) []string {
	margin := strings.Repeat(" ", indent)
	gap := strings.Repeat(" ", keyGap)
	var lines []string
	cur, used := margin, indent
	for _, item := range keyItems(back) {
		caps := strings.Split(item.key, keyOr)
		for i := range caps {
			caps[i] = keycap.Render(caps[i])
		}
		text := strings.Join(caps, keyOr) + " " + item.label
		w := lipgloss.Width(text)
		switch {
		case used == indent:
		case width > 0 && used+keyGap+w > width:
			lines = append(lines, cur)
			cur, used = margin, indent
		default:
			cur += gap
			used += keyGap
		}
		cur += text
		used += w
	}
	return append(lines, cur)
}

// fit returns top then bottom, each line wrapped to width when it is
// known; when height is known and the lines do not fit, lines of top are
// cut from its end, so that bottom, which ends with the line of keys,
// stays at the bottom of the window.
func fit(top, bottom []string, width, height int) []string {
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
	top, bottom = wrap(top), wrap(bottom)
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
