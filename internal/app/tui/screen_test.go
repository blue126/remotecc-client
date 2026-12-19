package tui

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"charm.land/lipgloss/v2"

	"github.com/blue126/remotecc-client/internal/core/codes"
	"github.com/blue126/remotecc-client/internal/core/control"
)

var update = flag.Bool("update", false, "write the golden files of testdata")

var (
	// fxNow is the time of the tests, fxZone the zone in which it is shown:
	// 2026-12-18 10:00:40 there.
	fxNow  = time.Date(2026, 12, 18, 2, 0, 40, 0, time.UTC)
	fxZone = time.FixedZone("CST", 8*3600)
)

const fxRecovery = "到“系统设置 → 通用 → 登录项与扩展”重新打开 remotecc；无效时重新运行安装。"

func ptr[T any](v T) *T { return &v }

// upStatus is the status of a tunnel that is up, with a handshake 35 s
// before fxNow.
func upStatus() control.StatusData {
	return control.StatusData{
		Version: "1.2.3", DeviceID: ptr("alice"), AutoCheck: true, Tunnel: control.TunnelStateUp,
		Route: ptr("加速"), LastHandshake: ptr(fxNow.Add(-35 * time.Second).Format(time.RFC3339)),
		EmployeeStateDir: "/Users/alice/EmployeeWorkspace/remotecc/alice", VMHostname: ptr("oci-hub-alice"),
		TLSCertificateSHA256: ptr(strings.Repeat("0a", 32)), DesktopURL: ptr("https://192.0.2.10:8443/"),
		Routes: &[]string{"加速", "普通"},
	}
}

func fxView(s *control.StatusData) view {
	return view{status: s, now: fxNow, loc: fxZone, version: "1.2.3", recovery: fxRecovery}
}

// sgr matches an SGR sequence, the colours and the bold of the screen.
var sgr = regexp.MustCompile(`\x1b\[[0-9;:]*m`)

func stripSGR(s string) string { return sgr.ReplaceAllString(s, "") }

// plain is the text of a screen without its colours and its frame, so that
// the tests read its messages: the title is the name and the version, the
// bottom border and the empty lines of the card go, and each line has its
// runs of spaces made one space and no margin.
func plain(s string) string {
	var out []string
	for _, l := range strings.Split(stripSGR(s), "\n") {
		t := strings.TrimSpace(l)
		switch {
		case strings.HasPrefix(t, "╰"):
			continue
		case strings.HasPrefix(t, "╭"):
			t = strings.NewReplacer("╭", " ", "╮", " ", "─", " ").Replace(t)
		case strings.HasPrefix(t, "│"):
			t = strings.TrimSuffix(strings.TrimPrefix(t, "│"), "│")
			if strings.TrimSpace(t) == "" {
				continue
			}
		}
		out = append(out, strings.Join(strings.Fields(t), " "))
	}
	return strings.Join(out, "\n")
}

// flat is s without any space or line break: a text the card wrapped is
// found in it whole.
func flat(s string) string {
	return strings.Join(strings.Fields(plain(s)), "")
}

// keysText is the line of keys, with b when back is set, as plain shows it.
func keysText(back string) string { return plain(strings.Join(keyLines(back, 0), "\n")) }

// R7: the card of a tunnel that is up, as in the plan.
func TestRenderUp(t *testing.T) {
	s := upStatus()
	want := strings.Join([]string{
		"remotecc 1.2.3",
		"● 已连接 最近握手 2026-12-18 10:00:05（35 秒前）",
		"线路 加速 · 普通",
		"员工 alice",
		"更新 待安装 无 · 自动检查 开",
		"回车 进入工作区 c 连接 d 断开 s 换线路 a 开关自动检查 r 刷新 q 或 Esc 退出",
	}, "\n")
	got := render(fxView(&s))
	if plain(got) != want {
		t.Errorf("screen\n%s\nwant\n%s", plain(got), want)
	}
	for name, want := range map[string]string{
		"green dot": green.Render(dot), "current route": accent.Render("加速"), "other route": muted.Render("普通"),
		"on": green.Render(on), "label": muted.Render(padded(groupRoute)),
	} {
		if !strings.Contains(got, want) {
			t.Errorf("%s: no %q in %q", name, want, got)
		}
	}
	s.AutoCheck = false
	if got := plain(render(fxView(&s))); !strings.Contains(got, "\n更新 待安装 无 · 自动检查 关\n") {
		t.Errorf("screen\n%s", got)
	}
}

// R7: an update that waits, and a daemon of another version in the title.
func TestRenderPendingUpdate(t *testing.T) {
	s := upStatus()
	s.PendingUpdate = ptr("1.3.0")
	s.Version = "1.2.4"
	got := plain(render(fxView(&s)))
	for _, want := range []string{"\n更新 待安装 1.3.0 · 自动检查 开\n", "remotecc 1.2.3（守护进程 1.2.4）\n"} {
		if !strings.Contains(got, want) {
			t.Errorf("screen lacks %q:\n%s", want, got)
		}
	}
}

// R7: 握手过期 while up, beyond 180 s or without a handshake, in yellow
// with the reasons in their order on the next line.
func TestRenderStale(t *testing.T) {
	at := func(d time.Duration) *string { return ptr(fxNow.Add(-d).Format(time.RFC3339)) }
	for name, tc := range map[string]struct {
		tunnel    control.TunnelState
		handshake *string
		stale     bool
		shown     string
	}{
		"35 s":          {control.TunnelStateUp, at(35 * time.Second), false, "2026-12-18 10:00:05（35 秒前）"},
		"180 s":         {control.TunnelStateUp, at(180 * time.Second), false, "2026-12-18 09:57:40（3 分钟前）"},
		"181 s":         {control.TunnelStateUp, at(181 * time.Second), true, "2026-12-18 09:57:39（3 分钟前）"},
		"hours":         {control.TunnelStateUp, at(5 * time.Hour), true, "2026-12-18 05:00:40（5 小时前）"},
		"days":          {control.TunnelStateUp, at(50 * time.Hour), true, "2026-12-16 08:00:40（2 天前）"},
		"none":          {control.TunnelStateUp, nil, true, "无"},
		"unreadable":    {control.TunnelStateUp, ptr("yesterday"), true, "无"},
		"in the future": {control.TunnelStateUp, at(-2 * time.Second), false, "（0 秒前）"},
		"down":          {control.TunnelStateDown, nil, false, "无"},
		"down, old":     {control.TunnelStateDown, at(time.Hour), false, "（1 小时前）"},
		"connecting":    {control.TunnelStateConnecting, nil, false, "无"},
	} {
		t.Run(name, func(t *testing.T) {
			s := upStatus()
			s.Tunnel, s.LastHandshake = tc.tunnel, tc.handshake
			raw := render(fxView(&s))
			got := plain(raw)
			if !strings.Contains(got, " 最近握手 ") || !strings.Contains(got, tc.shown) {
				t.Errorf("handshake not %q:\n%s", tc.shown, got)
			}
			if strings.Contains(got, "握手过期") != tc.stale {
				t.Errorf("stale %v:\n%s", tc.stale, got)
			}
			if tc.stale {
				if !strings.Contains(got, "● 握手过期 最近握手 "+tc.shown+"\n"+staleReasons+"\n") {
					t.Errorf("not stale on the first line, reasons on the next:\n%s", got)
				}
				i, j, k := strings.Index(got, "设备被停用"), strings.Index(got, "超出配额"), strings.Index(got, "本机网络")
				if !(strings.Index(got, "握手过期") < i && i < j && j < k) {
					t.Errorf("reasons out of order:\n%s", got)
				}
				for _, want := range []string{yellow.Render(dot), yellow.Render(staleReasons)} {
					if !strings.Contains(raw, want) {
						t.Errorf("not yellow: %q in %q", want, raw)
					}
				}
			} else if strings.Contains(got, "可能原因") {
				t.Errorf("reasons without 握手过期:\n%s", got)
			}
		})
	}
}

// R7: the state of the tunnel and the colour of its dot; an unknown state
// is 未知.
func TestRenderTunnel(t *testing.T) {
	for tunnel, tc := range map[control.TunnelState]struct {
		text  string
		style lipgloss.Style
	}{
		control.TunnelStateUp: {"已连接", green}, control.TunnelStateDown: {"已断开", red},
		control.TunnelStateConnecting: {"连接中", yellow}, "broken": {"未知", red},
	} {
		s := upStatus()
		s.Tunnel = tunnel
		raw := render(fxView(&s))
		if got := plain(raw); !strings.Contains(got, "\n● "+tc.text+" 最近握手 ") {
			t.Errorf("%s:\n%s", tunnel, got)
		}
		if !strings.Contains(raw, tc.style.Render(dot)+" "+tc.text) {
			t.Errorf("%s: dot not %v:\n%q", tunnel, tc.style.GetForeground(), raw)
		}
	}
}

// Before install, the status has no device and no route.
func TestRenderWithoutDevice(t *testing.T) {
	s := control.StatusData{Version: "1.2.3", Tunnel: control.TunnelStateConnecting}
	got := plain(render(fxView(&s)))
	for _, want := range []string{"\n线路 无\n", "\n员工 未知\n", " 最近握手 无\n"} {
		if !strings.Contains(got, want) {
			t.Errorf("screen lacks %q:\n%s", want, got)
		}
	}
	s.VMHostname = ptr("alice") // not a name of a workspace
	if got := plain(render(fxView(&s))); !strings.Contains(got, "\n员工 未知\n") {
		t.Errorf("screen\n%s", got)
	}
}

// R7: the row of the routes: the current one in the accent; with text on a
// terminal without colours; alone when the device does not list it; none
// without one.
func TestRenderRouteRow(t *testing.T) {
	s := upStatus()
	v := fxView(&s)
	v.colorless = true
	if got := plain(render(v)); !strings.Contains(got, "\n线路 加速（当前） · 普通\n") {
		t.Errorf("colourless:\n%s", got)
	}
	s.Route = ptr("普通")
	if got := render(v); !strings.Contains(plain(got), "\n线路 加速 · 普通（当前）\n") || !strings.Contains(got, accent.Render("普通")) {
		t.Errorf("colourless on 普通:\n%q", got)
	}
	s.Route = ptr("备用")
	if got := render(fxView(&s)); !strings.Contains(plain(got), "\n线路 备用\n") || !strings.Contains(got, accent.Render("备用")) {
		t.Errorf("a route not listed:\n%q", got)
	}
	s.Route = nil
	if got := plain(render(v)); !strings.Contains(got, "\n线路 无\n") {
		t.Errorf("no route:\n%s", got)
	}
}

// R7: without a daemon, a red dot, its code and the recovery of the system;
// other codes with the next step of the registry.
func TestRenderFailure(t *testing.T) {
	v := fxView(nil)
	v.failure = codes.DaemonNotRunning
	raw := render(v)
	got := plain(raw)
	if !strings.Contains(got, "\n● 守护进程未运行（DAEMON_NOT_RUNNING）\n") || !strings.Contains(flat(raw), flat("守护进程未运行（DAEMON_NOT_RUNNING）"+fxRecovery+"回车")) {
		t.Errorf("screen\n%s", got)
	}
	if !strings.Contains(raw, red.Render(dot)) {
		t.Errorf("dot not red:\n%q", raw)
	}
	if strings.Contains(got, "最近握手") || strings.Contains(got, "\n线路 ") {
		t.Errorf("a state without a status:\n%s", got)
	}
	if !strings.HasPrefix(got, "remotecc 1.2.3\n") {
		t.Errorf("no version:\n%s", got)
	}
	v.recovery = ""
	entry, _ := codes.Lookup(codes.DaemonNotRunning)
	if got := plain(render(v)); !strings.Contains(got, "（DAEMON_NOT_RUNNING）\n"+entry.NextStep+"\n") {
		t.Errorf("screen\n%s", got)
	}
	for _, c := range []codes.Code{codes.NotAuthorized, codes.ControlBusy, codes.ProtocolMismatch} {
		v := fxView(nil)
		v.failure = c
		e, _ := codes.Lookup(c)
		if got := plain(render(v)); !strings.Contains(got, "\n● "+e.Label+"（"+string(c)+"）\n"+e.NextStep+"\n") {
			t.Errorf("%s:\n%s", c, got)
		}
	}
}

// R11: the answer to an action under the card, green on success, red with
// the next step otherwise.
func TestRenderOutcome(t *testing.T) {
	s := upStatus()
	v := fxView(&s)
	v.done = &outcome{action: "断开", code: codes.OK}
	got := render(v)
	if !strings.Contains(plain(got), "\n\n断开：成功（OK）\n\n"+keysText("")) || !strings.Contains(got, "断开："+green.Render("成功（OK）")) {
		t.Errorf("screen\n%q", got)
	}
	v.done = &outcome{action: "连接", code: codes.NoRecentHandshake}
	e, _ := codes.Lookup(codes.NoRecentHandshake)
	got = render(v)
	if !strings.Contains(plain(got), "\n连接：握手超时（NO_RECENT_HANDSHAKE）\n"+e.NextStep+"\n") || !strings.Contains(got, "连接："+red.Render("握手超时（NO_RECENT_HANDSHAKE）")) {
		t.Errorf("screen\n%q", got)
	}
	v.done = &outcome{action: "断开", code: codes.DaemonNotRunning}
	if got := plain(render(v)); !strings.Contains(got, "\n断开：守护进程未运行（DAEMON_NOT_RUNNING）\n"+fxRecovery+"\n") {
		t.Errorf("screen\n%s", got)
	}
}

// A note alone keeps its blank line after the card, as when another block
// shows (Design Notes → Layout).
func TestRenderHint(t *testing.T) {
	s := upStatus()
	v := fxView(&s)
	v.note = keysHint
	if got := plain(render(v)); !strings.HasSuffix(got, "\n更新 待安装 无 · 自动检查 开\n\n请按下面的一个键；字母键没有反应时，请把输入法切换到英文（ABC）。\n"+keysText("")) {
		t.Errorf("screen\n%s", got)
	}
	for _, note := range []string{keysHint, needStatus, needRoutes} {
		v := fxView(nil)
		v.note = note
		lines := strings.Split(stripSGR(render(v)), "\n")
		i := slices.IndexFunc(lines, func(l string) bool { return strings.HasPrefix(l, "╰") })
		if i < 0 || i+2 >= len(lines) || lines[i+1] != "" || strings.TrimSpace(lines[i+2]) != note {
			t.Errorf("%q not one blank line after the card:\n%s", note, strings.Join(lines, "\n"))
		}
	}
}

// The card keeps its width while the age of the handshake grows, and from
// one state with a status to another: its right border does not move on a
// refresh (Design Notes → Size).
func TestRenderCardWidth(t *testing.T) {
	widths := map[int]string{} // a case of each width
	for _, d := range []time.Duration{0, 5 * time.Second, 35 * time.Second, 59 * time.Second, time.Minute, 3 * time.Minute,
		59 * time.Minute, time.Hour, 23 * time.Hour, 50 * time.Hour, 400 * 24 * time.Hour, -1} {
		for _, tunnel := range []control.TunnelState{control.TunnelStateUp, control.TunnelStateDown, control.TunnelStateConnecting, "broken"} {
			s := upStatus()
			s.Tunnel, s.LastHandshake = tunnel, at(-d)
			if d < 0 {
				s.LastHandshake = nil
			}
			lines := strings.Split(render(fxView(&s)), "\n")
			for _, l := range lines[:len(lines)-1] { // all but the keys
				if strings.HasPrefix(stripSGR(l), "╭") || strings.HasPrefix(stripSGR(l), "╰") || strings.HasPrefix(stripSGR(l), "│") {
					w := lipgloss.Width(l)
					if _, seen := widths[w]; !seen {
						widths[w] = fmt.Sprintf("%s, handshake %v ago", tunnel, d)
					}
				}
			}
		}
	}
	if len(widths) != 1 {
		t.Errorf("card widths %v", widths)
	}
}

// The words of the keys, with b after s while the screen offers it; each
// key in a keycap.
func TestKeyLine(t *testing.T) {
	if got, want := keysText(""), "回车 进入工作区 c 连接 d 断开 s 换线路 a 开关自动检查 r 刷新 q 或 Esc 退出"; got != want {
		t.Errorf("keys %q, want %q", got, want)
	}
	if got, want := keysText("普通"), "回车 进入工作区 c 连接 d 断开 s 换线路 b 切回“普通” a 开关自动检查 r 刷新 q 或 Esc 退出"; got != want {
		t.Errorf("keys %q, want %q", got, want)
	}
	line := strings.Join(keyLines("", 0), "\n")
	for _, k := range []string{"回车", "c", "d", "s", "a", "r", "q", "Esc"} {
		if !strings.Contains(line, keycap.Render(k)) {
			t.Errorf("no keycap %q in %q", k, line)
		}
	}
}

// A daemon that took the connection but did not answer in time: a yellow
// dot, no DAEMON_NOT_RUNNING and no recovery step, for a query and for an
// action.
func TestRenderNoAnswer(t *testing.T) {
	v := fxView(nil)
	v.late = true
	raw := render(v)
	if got := plain(raw); !strings.HasPrefix(got, "remotecc 1.2.3\n● "+noAnswer+"\n") || !strings.Contains(raw, yellow.Render(dot)) {
		t.Errorf("screen\n%s", got)
	}
	s := upStatus()
	for _, tc := range []struct {
		sent bool
		want string
	}{{true, "\n连接：结果未知：守护进程没有及时回答，下一次刷新的状态会显示结果。\n\n"}, {false, "\n连接：守护进程没有及时回答，命令没有发出；请稍后再试。\n\n"}} {
		v := fxView(&s)
		v.done = &outcome{action: "连接", late: true, sent: tc.sent}
		if got := plain(render(v)); !strings.Contains(got, tc.want) {
			t.Errorf("sent %v: screen\n%s", tc.sent, got)
		}
	}
	for _, text := range []string{noAnswer, outcomeUnknown, notSent} {
		if strings.Contains(text, "DAEMON_NOT_RUNNING") || strings.Contains(text, "登录项") {
			t.Errorf("%q", text)
		}
	}
}

// R7: before the first answer, a muted dot and that the screen reads the
// status.
func TestRenderLoading(t *testing.T) {
	raw := render(fxView(nil))
	if got := plain(raw); got != "remotecc 1.2.3\n● "+loading+"\n"+keysText("") || !strings.Contains(raw, muted.Render(dot)) {
		t.Errorf("screen\n%q", raw)
	}
}

// R11: the action that runs, muted, before the keys.
func TestRenderWaiting(t *testing.T) {
	s := upStatus()
	v := fxView(&s)
	v.waiting = waitingUp
	got := render(v)
	if !strings.HasSuffix(plain(got), "\n\n正在连接，最长等待 2 分钟……\n\n"+keysText("")) || !strings.Contains(got, muted.Render(waitingUp)) {
		t.Errorf("screen\n%s", got)
	}
}

func TestPadded(t *testing.T) {
	for label, want := range map[string]string{
		"线路": "线路      ", "员工": "员工      ", "更新": "更新      ", "一二三四五": "一二三四五 ",
	} {
		if got := padded(label); got != want {
			t.Errorf("%q: %q", label, got)
		}
	}
}

// R9: the list of routes under the card, in the order of the status, the
// route of the tunnel marked; none without a tunnel.
func TestRenderRoutes(t *testing.T) {
	s := upStatus()
	v := fxView(&s)
	v.listing = true
	if got := plain(render(v)); !strings.HasSuffix(got, "\n更新 待安装 无 · 自动检查 开\n\n1 加速（当前）\n2 普通\n按数字键选择线路，按 s 收起。\n\n"+keysText("")) {
		t.Errorf("screen\n%s", got)
	}
	s.Tunnel, s.Route = control.TunnelStateDown, nil
	if got := plain(render(v)); !strings.Contains(got, "\n1 加速\n2 普通\n") {
		t.Errorf("down: screen\n%s", got)
	}
	s.Routes = nil
	if got := plain(render(v)); strings.Contains(got, listHint) {
		t.Errorf("a list without routes:\n%s", got)
	}
}

// R9: ROUTE_CHANGED has no next step; a failure has the one of the
// registry; the line after the copy follows it.
func TestRenderRouteOutcome(t *testing.T) {
	s := upStatus()
	v := fxView(&s)
	v.done = &outcome{action: actionRoute, code: codes.RouteChanged, after: notUpText("普通")}
	if got := plain(render(v)); !strings.HasSuffix(got, "\n\n换线路：线路已切换（ROUTE_CHANGED）\n已选“普通”：隧道现在没有连接，下次连接时使用这条线路。\n\n"+keysText("")) {
		t.Errorf("screen\n%s", got)
	}
	for _, c := range []codes.Code{codes.RouteApplyFailed, codes.CommandRejected} {
		v.done = &outcome{action: actionRoute, code: c}
		e, _ := codes.Lookup(c)
		if got := plain(render(v)); !strings.Contains(got, "\n换线路："+e.Label+"（"+string(c)+"）\n"+e.NextStep+"\n") {
			t.Errorf("%s: screen\n%s", c, got)
		}
	}
}

// R9: the prompt of FR-21, yellow, after the answer to a switch to 加速,
// and b in the line of keys.
func TestRenderPrompt(t *testing.T) {
	s := onRoute("加速", at(-35*time.Second))
	v := fxView(&s)
	v.done = &outcome{action: actionRoute, code: codes.RouteChanged}
	v.back, v.prompt = "普通", prompt
	want := "\n\n换线路：线路已切换（ROUTE_CHANGED）\n\n加速线路需要在个人页确认网络已接入\n按 b 切回“普通”。\n\n" +
		"回车 进入工作区 c 连接 d 断开 s 换线路 b 切回“普通” a 开关自动检查 r 刷新 q 或 Esc 退出"
	got := render(v)
	if !strings.HasSuffix(plain(got), want) || !strings.Contains(got, yellow.Render(prompt)) {
		t.Errorf("screen\n%s", plain(got))
	}
	v.done = nil
	if got := plain(render(v)); !strings.Contains(got, "\n更新 待安装 无 · 自动检查 开\n\n"+prompt+"\n") {
		t.Errorf("without an outcome: screen\n%s", got)
	}
}

// R9: the neutral line after a switch to another route, with the same b.
func TestRenderNoHandshake(t *testing.T) {
	s := onRoute("普通", at(-35*time.Second))
	v := fxView(&s)
	v.done = &outcome{action: actionRoute, code: codes.RouteChanged}
	v.back, v.prompt = "加速", noHandshakeText("普通")
	want := "\n\n换线路：线路已切换（ROUTE_CHANGED）\n\n换到“普通”后 30 秒内还没有握手。\n按 b 切回“加速”。\n\n" +
		"回车 进入工作区 c 连接 d 断开 s 换线路 b 切回“加速” a 开关自动检查 r 刷新 q 或 Esc 退出"
	if got := plain(render(v)); !strings.HasSuffix(got, want) || strings.Contains(got, prompt) {
		t.Errorf("screen\n%s", got)
	}
	if watchTime != 30*time.Second {
		t.Errorf("the line says 30 s, the watch waits %v", watchTime)
	}
}

// R7: a window narrower than the card: no line is wider than the window,
// the card shrinks with its text wrapped, every key and message stays, and
// the title keeps the name.
func TestRenderNarrow(t *testing.T) {
	s := upStatus()
	s.Version = "1.2.4"
	s.LastHandshake = nil
	for _, width := range []int{20, 24, 30, 36, 40, 50, 56, 60, 100} {
		v := fxView(&s)
		v.width = width
		v.listing = true
		v.done = &outcome{action: "连接", code: codes.NoRecentHandshake}
		v.note = keysHint
		got := render(v)
		for _, l := range strings.Split(got, "\n") {
			if lipgloss.Width(l) > width {
				t.Errorf("width %d: line of %d cells: %q", width, lipgloss.Width(l), stripSGR(l))
			}
		}
		if top := strings.Split(stripSGR(got), "\n")[0]; !strings.HasPrefix(top, "╭─ remotecc ") || !strings.HasSuffix(top, "╮") {
			t.Errorf("width %d: title %q", width, top)
		}
		e, _ := codes.Lookup(codes.NoRecentHandshake)
		for _, want := range []string{"握手过期", staleReasons, "连接：握手超时（NO_RECENT_HANDSHAKE）", e.NextStep, "1加速（当前）", listHint, keysHint, keysText("")} {
			if !strings.Contains(flat(got), flat(want)) {
				t.Errorf("width %d: %q missing:\n%s", width, want, stripSGR(got))
			}
		}
		if lines := strings.Split(got, "\n"); !strings.HasSuffix(flat(strings.Join(lines[len(lines)-len(keyLines("", width)):], "\n")), flat(keysText(""))) {
			t.Errorf("width %d: keys not last:\n%s", width, stripSGR(got))
		}
	}
}

// R7: a window too short for the screen cuts the lines above the note and
// the line of keys, which stay at the bottom.
func TestRenderShort(t *testing.T) {
	s := upStatus()
	v := fxView(&s)
	v.width, v.listing, v.note = 36, true, keysHint
	v.done = &outcome{action: "连接", code: codes.NoRecentHandshake}
	full := strings.Split(render(v), "\n")
	keys := keyLines("", 36)
	for _, height := range []int{1, 2, 5, 10, len(full) - 1, len(full), len(full) + 5} {
		v.height = height
		got := strings.Split(render(v), "\n")
		if len(got) > height || len(got) < min(height, len(full)) {
			t.Errorf("height %d: %d lines", height, len(got))
		}
		tail := keys
		if len(tail) > height {
			tail = tail[len(tail)-height:]
		}
		if strings.Join(got[len(got)-len(tail):], "\n") != strings.Join(tail, "\n") {
			t.Errorf("height %d: keys not last:\n%s", height, stripSGR(strings.Join(got, "\n")))
		}
		if height >= len(keys)+2 && !strings.Contains(stripSGR(strings.Join(got, "\n")), "请按下面的一个键") {
			t.Errorf("height %d: note cut:\n%s", height, stripSGR(strings.Join(got, "\n")))
		}
	}
}

// The wrap of the screen: at a space or after the end of a phrase first,
// between wide characters next, never wider than asked; styles go on on
// the next line.
func TestWrap(t *testing.T) {
	for _, tc := range []struct {
		in    string
		width int
		want  string
	}{
		{"检查本机能否上网，换一条线路或换一个网络后重试；持续出现时联系管理员。", 34, "检查本机能否上网，\n换一条线路或换一个网络后重试；\n持续出现时联系管理员。"},
		{"连接：握手超时（NO_RECENT_HANDSHAKE）", 34, "连接：\n握手超时（NO_RECENT_HANDSHAKE）"},
		{"待安装 无 · 自动检查 开", 18, "待安装 无\n· 自动检查 开"},
		{"一二三四五六七八九十", 7, "一二三\n四五六\n七八九\n十"},
		{"abcdefghij", 4, "abcd\nefgh\nij"},
		{"fits", 4, "fits"},
		{"一二（三四）", 6, "一二\n（三\n四）"},
	} {
		got := wrap(tc.in, tc.width)
		for _, l := range strings.Split(got, "\n") {
			if lipgloss.Width(l) > tc.width {
				t.Errorf("%q at %d: line %q too wide", tc.in, tc.width, l)
			}
		}
		if tc.want != "" && got != tc.want {
			t.Errorf("%q at %d:\n%s\nwant\n%s", tc.in, tc.width, got, tc.want)
		}
	}
	got := wrap(red.Render("一二三四")+" 五", 4)
	if want := red.Render("一二") + "\n" + red.Render("三四") + "\n五"; stripSGR(got) != stripSGR(want) || !strings.HasPrefix(strings.Split(got, "\n")[1], "\x1b[31m") {
		t.Errorf("styled: %q", got)
	}
}

// The golden screens, without their colours: the look of each state, as
// the owner chose it (option A). go test -update writes them.
func TestRenderGolden(t *testing.T) {
	stale := upStatus()
	stale.LastHandshake = at(-181 * time.Second)
	down := upStatus()
	down.Tunnel, down.Route, down.LastHandshake = control.TunnelStateDown, nil, at(-time.Hour)
	connecting := upStatus()
	connecting.Tunnel, connecting.LastHandshake = control.TunnelStateConnecting, nil
	pending := upStatus()
	pending.PendingUpdate, pending.Version = ptr("1.3.0"), "1.2.4"
	up := upStatus()

	unreachable := fxView(nil)
	unreachable.failure = codes.DaemonNotRunning
	noAnswerView := fxView(nil)
	noAnswerView.late = true
	listing := fxView(&up)
	listing.listing = true
	promptView := fxView(ptr(onRoute("加速", at(-35*time.Second))))
	promptView.done = &outcome{action: actionRoute, code: codes.RouteChanged}
	promptView.back, promptView.prompt = "普通", prompt
	failed := fxView(&up)
	failed.done = &outcome{action: "连接", code: codes.NoRecentHandshake}
	colorless := fxView(&up)
	colorless.colorless = true
	narrow := fxView(&stale)
	narrow.width = 36
	narrow.done = &outcome{action: "连接", code: codes.NoRecentHandshake}
	narrow.note = keysHint

	for name, v := range map[string]view{
		"connected": fxView(&up), "stale": fxView(&stale), "disconnected": fxView(&down), "connecting": fxView(&connecting),
		"daemon-unreachable": unreachable, "no-answer": noAnswerView, "loading": fxView(nil), "route-list": listing,
		"route-prompt": promptView, "outcome-failure": failed, "pending-update": fxView(&pending), "no-color": colorless,
		"narrow": narrow,
	} {
		t.Run(name, func(t *testing.T) {
			got := stripSGR(render(v)) + "\n"
			path := filepath.Join("testdata", name+".golden")
			if *update {
				if err := os.MkdirAll("testdata", 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
					t.Fatal(err)
				}
				return
			}
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if got != string(want) {
				t.Errorf("screen differs from %s:\n%s\nwant\n%s", path, got, want)
			}
		})
	}
}
