package tui

import (
	"crypto/sha256"
	"encoding/hex"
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

// fxLeaf is the certificate that upStatus pins, fxDesktop the host and port
// of its desktop.
var fxLeaf = []byte("leaf certificate DER")

const fxDesktop = "192.0.2.10:8443"

func digest(der []byte) string {
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

func ptr[T any](v T) *T { return &v }

// upStatus is the status of a tunnel that is up, with a handshake 35 s
// before fxNow.
func upStatus() control.StatusData {
	return control.StatusData{
		Version: "1.2.3", DeviceID: ptr("alice"), AutoCheck: true, Tunnel: control.TunnelStateUp,
		Route: ptr("加速"), LastHandshake: ptr(fxNow.Add(-35 * time.Second).Format(time.RFC3339)),
		EmployeeStateDir: "/Users/alice/EmployeeWorkspace/remotecc/alice", VMHostname: ptr("oci-hub-alice"),
		TLSCertificateSHA256: ptr(digest(fxLeaf)), DesktopURL: ptr("https://192.0.2.10:8443/"),
		Routes: &[]string{"加速", "普通"},
	}
}

// joinStatus is upStatus, with 加速 selected, from a daemon that reports how
// far it is with joining, and uses active.
func joinStatus(join control.AccelJoin, active string) control.StatusData {
	s := upStatus()
	s.AccelJoin, s.RouteActive = join, &active
	return s
}

// noTunnel is what such a daemon answers without a tunnel, in state. Unlike
// upStatus with another state, it names no route, so the screen can offer
// none.
func noTunnel(state control.TunnelState) control.StatusData {
	s := joinStatus(control.AccelJoinNone, "")
	s.Tunnel, s.Route, s.RouteActive, s.LastHandshake = state, nil, nil, nil
	return s
}

func fxView(s *control.StatusData) view {
	return view{status: s, now: fxNow, loc: fxZone, version: "1.2.3", recovery: fxRecovery, browser: true}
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

// upRows is the menu of upStatus, as plain shows it, and upMenu the menu
// with the line under it.
const (
	upRows = "▸ 进入工作区 回车\n打开工作区桌面 o\n换线路 加速 → 普通 s\n断开连接 d\n关闭自动检查更新 a\n退出 q"
	upMenu = upRows + "\n\n" + menuHint
)

// menuText is the menu of v, or its list of routes, and the line under it,
// as plain shows them, without the note.
func menuText(v view) string {
	rows, hint := bottomRows(v)
	return plain(strings.Join(append(rows, "", hint), "\n"))
}

// R7: the card of a tunnel that is up, as in the plan.
func TestRenderUp(t *testing.T) {
	s := upStatus()
	want := strings.Join([]string{
		"remotecc 1.2.3",
		"● 已连接 最近握手 2026-12-18 10:00:05（35 秒前）",
		"线路 加速 · 普通",
		"员工 alice",
		"更新 待安装 无 · 自动检查 开",
		"",
		upMenu,
	}, "\n")
	got := render(fxView(&s))
	if plain(got) != want {
		t.Errorf("screen\n%s\nwant\n%s", plain(got), want)
	}
	for name, want := range map[string]string{
		"green dot": green.Render(dot), "current route": accent.Render("加速"), "other route": muted.Render("普通"),
		"on": green.Render(on), "label": muted.Render(padded(groupRoute)),
		"selected item": accent.Render(marker) + " " + accent.Render(menuEnter), "route value": muted.Render("加速 → 普通"),
		"hint": muted.Render(menuHint),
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
	if !strings.Contains(got, "（守护进程 1.2.4）\nv1.3.0 已下载并验签，可安装\n● 已连接 ") {
		t.Errorf("no line on top of the card:\n%s", got)
	}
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
	if !strings.Contains(got, "\n● 守护进程未运行（DAEMON_NOT_RUNNING）\n") || !strings.Contains(flat(raw), flat("守护进程未运行（DAEMON_NOT_RUNNING）"+fxRecovery+"连接c退出q")) {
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
	if !strings.Contains(plain(got), "\n\n断开：成功（OK）\n\n"+upMenu) || !strings.Contains(got, "断开："+green.Render("成功（OK）")) {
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

// A note goes under the menu, after a blank line, and above the line under
// the menu; the menu follows the card after a blank line (Design Notes →
// Menu, Rendering).
func TestRenderHint(t *testing.T) {
	s := upStatus()
	v := fxView(&s)
	v.note = keysHint
	if got := plain(render(v)); !strings.HasSuffix(got, "\n更新 待安装 无 · 自动检查 开\n\n"+upRows+"\n\n请按下面的一个键；字母键没有反应时，请把输入法切换到英文（ABC）。\n"+menuHint) {
		t.Errorf("screen\n%s", got)
	}
	for _, note := range []string{keysHint, needStatus, needRoutes} {
		v := fxView(nil)
		v.note = note
		lines := strings.Split(stripSGR(render(v)), "\n")
		i := slices.IndexFunc(lines, func(l string) bool { return strings.HasPrefix(l, "╰") })
		want := []string{"", "连接   c", "退出   q", "", note, menuHint}
		if i < 0 || len(lines) != i+1+len(want) {
			t.Fatalf("%q: screen\n%s", note, strings.Join(lines, "\n"))
		}
		for j, w := range want {
			if strings.TrimSpace(lines[i+1+j]) != w {
				t.Errorf("%q: line %d %q, want %q:\n%s", note, j, lines[i+1+j], w, strings.Join(lines, "\n"))
			}
		}
	}
	// The hint of the list as a note is not shown twice.
	v = fxView(&s)
	v.listing, v.note = true, listHint
	if got := plain(render(v)); strings.Count(got, listHint) != 1 {
		t.Errorf("screen\n%s", got)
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
			for _, l := range lines {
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

// R11: the items of the menu follow the status (Design Notes → Menu).
func TestMenu(t *testing.T) {
	up := upStatus()
	down := upStatus()
	down.Tunnel, down.Route, down.AutoCheck = control.TunnelStateDown, nil, false
	connecting := upStatus()
	connecting.Tunnel = control.TunnelStateConnecting
	three := upStatus()
	three.Routes = &[]string{"加速", "普通", "备用"}
	unlisted := upStatus()
	unlisted.Route = ptr("备用")
	other := upStatus()
	other.Route = ptr("普通")
	noRoutes := upStatus()
	noRoutes.Routes = nil
	pending := upStatus()
	pending.PendingUpdate = ptr("1.3.0")
	accelOff := joinStatus(control.AccelJoinNone, "普通")
	accelOff.Route = ptr("普通")
	accelDown, accelConnecting := noTunnel(control.TunnelStateDown), noTunnel(control.TunnelStateConnecting)
	for name, tc := range map[string]struct {
		s    *control.StatusData
		back string
		want string
	}{
		"connected":        {&up, "", "进入工作区|打开工作区桌面|换线路 加速 → 普通|断开连接|关闭自动检查更新|退出"},
		"other route":      {&other, "", "进入工作区|打开工作区桌面|换线路 普通 → 加速|断开连接|关闭自动检查更新|退出"},
		"down":             {&down, "", "进入工作区|换线路|连接|打开自动检查更新|退出"},
		"connecting":       {&connecting, "", "进入工作区|换线路 加速 → 普通|断开连接|关闭自动检查更新|退出"},
		"three":            {&three, "", "进入工作区|打开工作区桌面|换线路 加速|断开连接|关闭自动检查更新|退出"},
		"unlisted":         {&unlisted, "", "进入工作区|打开工作区桌面|换线路 备用|断开连接|关闭自动检查更新|退出"},
		"no routes":        {&noRoutes, "", "进入工作区|打开工作区桌面|断开连接|关闭自动检查更新|退出"},
		"no status":        {nil, "", "连接|退出"},
		"prompt":           {&up, "普通", "切回“普通”|进入工作区|打开工作区桌面|换线路 加速 → 普通|断开连接|关闭自动检查更新|退出"},
		"joining":          {ptr(joinStatus(control.AccelJoinJoining, "普通")), "", "进入工作区|打开工作区桌面|关闭加速|断开连接|关闭自动检查更新|退出"},
		"dialling":         {ptr(joinStatus(control.AccelJoinJoining, "加速")), "", "进入工作区|打开工作区桌面|关闭加速|断开连接|关闭自动检查更新|退出"},
		"failed":           {ptr(joinStatus(control.AccelJoinFailed, "普通")), "", "进入工作区|打开工作区桌面|关闭加速|断开连接|关闭自动检查更新|退出"},
		"joined":           {ptr(joinStatus(control.AccelJoinJoined, "加速")), "", "进入工作区|打开工作区桌面|关闭加速|断开连接|关闭自动检查更新|退出"},
		"none":             {ptr(joinStatus(control.AccelJoinNone, "加速")), "", "进入工作区|打开工作区桌面|关闭加速|断开连接|关闭自动检查更新|退出"},
		"accel off":        {&accelOff, "", "进入工作区|打开工作区桌面|打开加速|断开连接|关闭自动检查更新|退出"},
		"accel down":       {&accelDown, "", "进入工作区|连接|关闭自动检查更新|退出"},
		"accel connecting": {&accelConnecting, "", "进入工作区|断开连接|关闭自动检查更新|退出"},
		"pending":          {&pending, "", "进入工作区|打开工作区桌面|换线路 加速 → 普通|断开连接|安装 v1.3.0|关闭自动检查更新|退出"},
		"prompt only":      {nil, "普通", "切回“普通”|连接|退出"},
	} {
		var got []string
		for _, it := range menuItems(tc.s, tc.back, true) {
			got = append(got, strings.TrimSpace(it.label+" "+it.value))
		}
		if strings.Join(got, "|") != tc.want {
			t.Errorf("%s: %s, want %s", name, strings.Join(got, "|"), tc.want)
		}
	}
	// The identities stay while the labels change; each runs its key.
	ids := func(s *control.StatusData) string {
		var out []string
		for _, it := range menuItems(s, "", true) {
			out = append(out, it.id+":"+it.key)
		}
		return strings.Join(out, " ")
	}
	if got, want := ids(&up), "enter:enter desktop:o route:s connect:d auto:a quit:q"; got != want {
		t.Errorf("up: %s, want %s", got, want)
	}
	if got, want := ids(ptr(joinStatus(control.AccelJoinFailed, "普通"))), "enter:enter desktop:o route:s connect:d auto:a quit:q"; got != want {
		t.Errorf("failed: %s, want %s", got, want)
	}
	if got, want := ids(&down), "enter:enter route:s connect:c auto:a quit:q"; got != want {
		t.Errorf("down: %s, want %s", got, want)
	}
}

// R10: the desktop shows in the menu only with the tunnel up, an address and
// its pin in the status, and a program that can open it.
func TestMenuDesktop(t *testing.T) {
	for name, tc := range map[string]struct {
		edit    func(*control.StatusData)
		browser bool
		want    bool
	}{
		"up":            {func(*control.StatusData) {}, true, true},
		"no browser":    {func(*control.StatusData) {}, false, false},
		"down":          {func(s *control.StatusData) { s.Tunnel = control.TunnelStateDown }, true, false},
		"connecting":    {func(s *control.StatusData) { s.Tunnel = control.TunnelStateConnecting }, true, false},
		"no address":    {func(s *control.StatusData) { s.DesktopURL = nil }, true, false},
		"empty address": {func(s *control.StatusData) { s.DesktopURL = ptr("") }, true, false},
		"no pin":        {func(s *control.StatusData) { s.TLSCertificateSHA256 = nil }, true, false},
		"no hostname":   {func(s *control.StatusData) { s.VMHostname = nil }, true, false},
		"no directory":  {func(s *control.StatusData) { s.EmployeeStateDir = "" }, true, false},
	} {
		s := upStatus()
		tc.edit(&s)
		items := menuItems(&s, "", tc.browser)
		if got := slices.IndexFunc(items, func(it item) bool { return it.id == itemDesktop }); (got == 1) != tc.want || !tc.want && got != -1 {
			t.Errorf("%s: at %d, want it %v", name, got, tc.want)
		}
	}
}

// R11: the selected item: the one with the identity, else the one at the
// index with a status known, else none.
func TestHighlight(t *testing.T) {
	up := upStatus()
	items := menuItems(&up, "", true)
	for _, tc := range []struct {
		sel   string
		index int
		known bool
		want  int
	}{
		{itemEnter, 3, true, 0}, {itemAuto, 0, true, 4}, {itemBack, 2, true, 2}, {itemBack, 9, true, 5},
		{itemBack, -1, true, 0}, {itemEnter, 0, false, 0}, {itemBack, 1, false, -1},
	} {
		if got := highlight(items, tc.sel, tc.index, tc.known); got != tc.want {
			t.Errorf("%s at %d, known %v: %d, want %d", tc.sel, tc.index, tc.known, got, tc.want)
		}
	}
	if got := highlight(nil, itemEnter, 0, true); got != -1 {
		t.Errorf("empty: %d", got)
	}
}

// R11: the selected item is marked and in the accent, also without
// colours; while an action runs the menu is muted; without a status and
// nothing selected, no item is marked.
func TestRenderMenu(t *testing.T) {
	s := upStatus()
	v := fxView(&s)
	v.sel = itemAuto
	got := render(v)
	if !strings.HasSuffix(plain(got), "\n进入工作区 回车\n打开工作区桌面 o\n换线路 加速 → 普通 s\n断开连接 d\n▸ 关闭自动检查更新 a\n退出 q\n\n"+menuHint) ||
		!strings.Contains(got, accent.Render(marker)+" "+accent.Render(menuAutoOff)) {
		t.Errorf("screen\n%q", got)
	}
	v.colorless = true
	if got := plain(render(v)); !strings.Contains(got, "\n▸ 关闭自动检查更新 a\n") {
		t.Errorf("colourless:\n%s", got)
	}
	v.colorless, v.waiting = false, waitingDown
	got = render(v)
	for _, want := range []string{muted.Render(menuEnter), muted.Render(marker) + " " + muted.Render(menuAutoOff), muted.Render(menuQuit)} {
		if !strings.Contains(got, want) {
			t.Errorf("waiting: no %q in %q", want, got)
		}
	}
	if strings.Contains(got, accent.Render(marker)) {
		t.Errorf("waiting: selected in the accent: %q", got)
	}
	if got := plain(render(fxView(nil))); strings.Contains(got, marker) {
		t.Errorf("no status: an item selected:\n%s", got)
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
	if got := plain(raw); got != "remotecc 1.2.3\n● "+loading+"\n\n连接 c\n退出 q\n\n"+menuHint || !strings.Contains(raw, muted.Render(dot)) {
		t.Errorf("screen\n%q", raw)
	}
}

// R11: the action that runs, muted, before the menu.
func TestRenderWaiting(t *testing.T) {
	s := upStatus()
	v := fxView(&s)
	v.waiting = waitingUp
	got := render(v)
	if !strings.HasSuffix(plain(got), "\n\n正在连接，最长等待 2 分钟……\n\n"+upMenu) || !strings.Contains(got, muted.Render(waitingUp)) {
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

// R9: the list of routes in place of the menu, in the order of the
// status, the route of the tunnel marked, the one under the cursor marked
// and in the accent; none without routes.
func TestRenderRoutes(t *testing.T) {
	s := upStatus()
	v := fxView(&s)
	v.listing = true
	got := render(v)
	if !strings.HasSuffix(plain(got), "\n更新 待安装 无 · 自动检查 开\n\n▸ 1 加速（当前）\n2 普通\n\n↑↓ 选择线路 · 回车 确认 · 数字键直接选 · Esc 收起") ||
		!strings.Contains(got, accent.Render(marker)+" "+accent.Render("1 加速"+current)) || strings.Contains(plain(got), menuEnter) {
		t.Errorf("screen\n%q", got)
	}
	v.cursor = 1
	if got := plain(render(v)); !strings.Contains(got, "\n1 加速（当前）\n▸ 2 普通\n") {
		t.Errorf("cursor 1: screen\n%s", got)
	}
	v.cursor = 7 // beyond the routes, after a refresh
	if got := plain(render(v)); !strings.Contains(got, "\n1 加速（当前）\n▸ 2 普通\n") {
		t.Errorf("cursor 7: screen\n%s", got)
	}
	s.Tunnel, s.Route = control.TunnelStateDown, nil
	v.cursor = 0
	if got := plain(render(v)); !strings.Contains(got, "\n▸ 1 加速\n2 普通\n") {
		t.Errorf("down: screen\n%s", got)
	}
	s.Routes = nil
	if got := plain(render(v)); strings.Contains(got, listHint) || !strings.HasSuffix(got, menuHint) {
		t.Errorf("a list without routes:\n%s", got)
	}
}

// R9: ROUTE_CHANGED has no next step; a failure has the one of the
// registry; the line after the copy follows it.
func TestRenderRouteOutcome(t *testing.T) {
	s := upStatus()
	v := fxView(&s)
	v.done = &outcome{action: actionRoute, code: codes.RouteChanged, after: notUpText("普通")}
	if got := plain(render(v)); !strings.HasSuffix(got, "\n\n换线路：线路已切换（ROUTE_CHANGED）\n已选“普通”：隧道现在没有连接，下次连接时使用这条线路。\n\n"+upMenu) {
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
// and the item that switches back first in the menu, selected.
func TestRenderPrompt(t *testing.T) {
	s := onRoute("加速", at(-35*time.Second))
	v := fxView(&s)
	v.done = &outcome{action: actionRoute, code: codes.RouteChanged}
	v.back, v.prompt = "普通", prompt
	want := "\n\n换线路：线路已切换（ROUTE_CHANGED）\n\n加速线路需要在个人页确认网络已接入\n按 b 切回“普通”。\n\n" +
		"▸ 切回“普通” b\n进入工作区 回车\n打开工作区桌面 o\n换线路 加速 → 普通 s\n断开连接 d\n关闭自动检查更新 a\n退出 q\n\n" + menuHint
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
		"▸ 切回“加速” b\n进入工作区 回车\n打开工作区桌面 o\n换线路 普通 → 加速 s\n断开连接 d\n关闭自动检查更新 a\n退出 q\n\n" + menuHint
	if got := plain(render(v)); !strings.HasSuffix(got, want) || strings.Contains(got, prompt) {
		t.Errorf("screen\n%s", got)
	}
	if watchTime != 30*time.Second {
		t.Errorf("the line says 30 s, the watch waits %v", watchTime)
	}
}

// R7: a window narrower than the card: no line is wider than the window,
// the card shrinks with its text wrapped, every item of the menu or the
// list, the note and the line under them stay, last, and the title keeps
// the name.
func TestRenderNarrow(t *testing.T) {
	s := upStatus()
	s.Version = "1.2.4"
	s.LastHandshake = nil
	for _, width := range []int{20, 24, 30, 36, 40, 50, 56, 60, 100} {
		for _, listing := range []bool{true, false} {
			v := fxView(&s)
			v.width = width
			v.listing = listing
			v.back, v.prompt = "普通", prompt
			v.done = &outcome{action: "连接", code: codes.NoRecentHandshake}
			v.note = keysHint
			got := render(v)
			for _, l := range strings.Split(got, "\n") {
				if lipgloss.Width(l) > width {
					t.Errorf("width %d, list %v: line of %d cells: %q", width, listing, lipgloss.Width(l), stripSGR(l))
				}
			}
			if top := strings.Split(stripSGR(got), "\n")[0]; !strings.HasPrefix(top, "╭─ remotecc ") || !strings.HasSuffix(top, "╮") {
				t.Errorf("width %d: title %q", width, top)
			}
			e, _ := codes.Lookup(codes.NoRecentHandshake)
			want := []string{"握手过期", staleReasons, "连接：握手超时（NO_RECENT_HANDSHAKE）", e.NextStep, prompt, keysHint}
			hint := menuHint
			if listing {
				want, hint = append(want, "▸1加速（当前）", "2普通"), listHint
			} else {
				want = append(want, "▸切回“普通”", menuEnter, "换线路加速→普通", menuDown, menuAutoOff, menuQuit)
			}
			for _, w := range append(want, hint) {
				if !strings.Contains(flat(got), flat(w)) {
					t.Errorf("width %d, list %v: %q missing:\n%s", width, listing, w, stripSGR(got))
				}
			}
			if !strings.HasSuffix(flat(got), flat(keysHint+hint)) {
				t.Errorf("width %d, list %v: note and hint not last:\n%s", width, listing, stripSGR(got))
			}
		}
	}
}

// R7: a window too short for the screen cuts the lines above the menu, so
// that the menu, the note and the line under the menu stay at the bottom;
// a window too short even for those drops the note, then the blank line.
func TestRenderShort(t *testing.T) {
	s := upStatus()
	v := fxView(&s)
	v.width, v.note = 36, keysHint
	v.done = &outcome{action: "连接", code: codes.NoRecentHandshake}
	full := strings.Split(render(v), "\n")
	rows := menuLines(v)
	note := under(keysHint, 36)
	hint := under(muted.Render(menuHint), 36)
	for _, height := range []int{1, 2, 5, len(rows) + len(hint), len(rows) + len(hint) + 1, len(rows) + len(hint) + 1 + len(note), 15, len(full) - 1, len(full), len(full) + 5} {
		v.height = height
		got := strings.Split(render(v), "\n")
		if len(got) > height || len(got) < min(height, len(full)) {
			t.Errorf("height %d: %d lines", height, len(got))
		}
		bottom := slices.Concat(rows, []string{""}, note, hint)
		switch {
		case height < len(rows)+len(hint):
			bottom = slices.Concat(rows, hint)
			bottom = bottom[len(bottom)-height:]
		case height < len(rows)+len(hint)+1:
			bottom = slices.Concat(rows, hint)
		case height < len(bottom):
			bottom = slices.Concat(rows, []string{""}, hint)
		}
		if strings.Join(got[len(got)-len(bottom):], "\n") != strings.Join(bottom, "\n") {
			t.Errorf("height %d: menu and hint not last:\n%s", height, stripSGR(strings.Join(got, "\n")))
		}
		if height >= len(rows)+len(hint)+1+len(note) && !strings.Contains(stripSGR(strings.Join(got, "\n")), "请按下面的一个键") {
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

// R3.4, R3.4a and R3.5: with the switch of 加速 the row of the routes has the
// route in use alone, in the accent; that it switches, until a handshake; and says when 加速 is on and does not work, the
// same while joining and after it failed. Nothing about joining shows
// elsewhere.
func TestRenderAccelRow(t *testing.T) {
	const fallen = "普通（加速暂时不通，恢复后自动切换）"
	off := joinStatus(control.AccelJoinNone, "普通")
	off.Route = ptr("普通")
	for name, tc := range map[string]struct {
		s              control.StatusData
		row, inUse, by string
	}{
		"joined":   {joinStatus(control.AccelJoinJoined, "加速"), "加速", "加速", menuAccelOff},
		"dialling": {joinStatus(control.AccelJoinJoining, "加速"), "正在切换到加速……", "", menuAccelOff},
		"joining":  {joinStatus(control.AccelJoinJoining, "普通"), fallen, "普通", menuAccelOff},
		"failed":   {joinStatus(control.AccelJoinFailed, "普通"), fallen, "普通", menuAccelOff},
		"off":      {off, "普通", "普通", menuAccelOn},
	} {
		for _, colorless := range []bool{false, true} {
			v := fxView(&tc.s)
			v.colorless = colorless
			got := render(v)
			want := "\n线路 " + tc.row + "\n员工 alice\n更新 待安装 无 · 自动检查 开\n\n▸ 进入工作区 回车\n打开工作区桌面 o\n" + tc.by + " s\n断开连接 d\n"
			if !strings.Contains(plain(got), want) || tc.inUse != "" && !strings.Contains(got, accent.Render(tc.inUse)) {
				t.Errorf("%s:\n%s", name, plain(got))
			}
		}
	}
	// A device with a third route keeps the list, and says so too.
	three := joinStatus(control.AccelJoinJoining, "普通")
	three.Routes = &[]string{"加速", "普通", "备用"}
	if got := plain(render(fxView(&three))); !strings.Contains(got, "\n线路 "+fallen+"\n") || !strings.Contains(got, "\n换线路 加速 s\n") {
		t.Errorf("three routes:\n%s", got)
	}
}

// R3: a conflict shows in place of 连接中, in red, with the next step of the
// registry on the next line; a problem that this version does not know, or
// one next to a tunnel that is up, does not.
func TestRenderProblem(t *testing.T) {
	s := noTunnel(control.TunnelStateConnecting)
	s.Problem = ptr(codes.RouteConflict)
	raw := render(fxView(&s))
	e, _ := codes.Lookup(codes.RouteConflict)
	if got := plain(raw); !strings.Contains(got, "● 路由冲突 最近握手 无\n") || strings.Contains(got, tunnelConnecting) || !strings.Contains(flat(raw), "无"+strings.Join(strings.Fields(e.NextStep), "")+"线路") {
		t.Errorf("screen\n%s", got)
	}
	if !strings.Contains(raw, red.Render(dot)) || !strings.Contains(plain(raw), menuDown) {
		t.Errorf("not red, or no %s:\n%s", menuDown, raw)
	}
	s.Problem = ptr(codes.Code("NEW_PROBLEM"))
	if got := plain(render(fxView(&s))); !strings.Contains(got, "● 连接中 最近握手 无\n线路") {
		t.Errorf("screen\n%s", got)
	}
	s = upStatus()
	s.Problem = ptr(codes.RouteConflict)
	if got := plain(render(fxView(&s))); !strings.Contains(got, "● 已连接 ") {
		t.Errorf("screen\n%s", got)
	}
}

// R6.14: an update that was undone shows on a line of its own, whatever the
// state of the tunnel; a code that this version does not know does not.
func TestRenderUpdateProblem(t *testing.T) {
	const want = "更新已回退（UPDATE_ROLLED_BACK）"
	for _, s := range []control.StatusData{upStatus(), noTunnel(control.TunnelStateDown), noTunnel(control.TunnelStateConnecting)} {
		if got := plain(render(fxView(&s))); strings.Contains(got, "更新已回退") {
			t.Errorf("screen\n%s", got)
		}
		s.UpdateProblem = ptr(codes.UpdateRolledBack)
		if got := plain(render(fxView(&s))); !strings.Contains(got, "\n"+want+"\n") {
			t.Errorf("screen\n%s", got)
		}
		s.UpdateProblem = ptr(codes.Code("NEW_PROBLEM"))
		if got := plain(render(fxView(&s))); strings.Contains(got, "NEW_PROBLEM") || strings.Contains(got, "INTERNAL_ERROR") {
			t.Errorf("screen\n%s", got)
		}
	}
}

// The golden screens, without their colours: the look of each state, as
// the owner chose it (option A). go test -update writes them.
func TestRenderGolden(t *testing.T) {
	stale := upStatus()
	stale.LastHandshake = at(-181 * time.Second)
	down, connecting := noTunnel(control.TunnelStateDown), noTunnel(control.TunnelStateConnecting)
	conflict := connecting
	conflict.Problem = ptr(codes.RouteConflict)
	pending := upStatus()
	pending.PendingUpdate, pending.Version = ptr("1.3.0"), "1.2.4"
	up := upStatus()
	undone := upStatus()
	undone.UpdateProblem = ptr(codes.UpdateRolledBack)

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

	accelOff := joinStatus(control.AccelJoinNone, "普通")
	accelOff.Route = ptr("普通")

	offered := func(edit func(*view)) view {
		s := pending
		s.Version = "1.2.3"
		v := fxView(&s)
		edit(&v)
		return v
	}
	restarting := unreachable
	restarting.done = &outcome{lines: []string{updatedText("1.3.0")}}

	desktop := func(edit func(*view)) view {
		v := fxView(&up)
		v.sel = itemDesktop
		edit(&v)
		return v
	}

	for name, v := range map[string]view{
		"connected": fxView(&up), "stale": fxView(&stale), "disconnected": fxView(&down), "connecting": fxView(&connecting),
		"route-conflict":     fxView(&conflict),
		"daemon-unreachable": unreachable, "no-answer": noAnswerView, "loading": fxView(nil), "route-list": listing,
		"route-prompt": promptView, "outcome-failure": failed, "pending-update": fxView(&pending), "update-rolled-back": fxView(&undone), "no-color": colorless,
		"narrow": narrow, "accel-on": fxView(ptr(joinStatus(control.AccelJoinJoined, "加速"))),
		"accel-fallen-back": fxView(ptr(joinStatus(control.AccelJoinJoining, "普通"))), "accel-off": fxView(&accelOff),
		"update-confirm": offered(func(v *view) { v.confirming, v.choice = "1.3.0", chooseLater }),
		"update-confirm-narrow": offered(func(v *view) {
			v.confirming, v.choice, v.width = "1.3.0", chooseLater, 36
		}),
		"update-installing": offered(func(v *view) { v.waiting = installingText("1.3.0") }),
		"update-installed":  restarting,
		"update-failed": offered(func(v *view) {
			v.status = &up // the daemon has removed it
			v.done = &outcome{action: installText("1.3.0"), code: codes.UpdateTrialFailed}
		}),
		"desktop-checking":    desktop(func(v *view) { v.waiting = waitingPin }),
		"desktop-not-started": desktop(func(v *view) { v.done = &outcome{lines: []string{desktopNotStarted}} }),
		"desktop-opened":      desktop(func(v *view) { v.done = &outcome{lines: []string{desktopOpened}} }),
		"desktop-pin-failed": desktop(func(v *view) {
			v.done = &outcome{action: menuDesktop, code: codes.TLSPinFailed}
		}),
		"accel-switching": fxView(ptr(joinStatus(control.AccelJoinJoining, "加速"))),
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

// R11: each item of the menu shows its key, muted, in a column aligned on
// the right (回车 for Enter, b for the switch back); a window too narrow for
// the column drops the keys before any label wraps.
func TestMenuKeys(t *testing.T) {
	s := upStatus()
	v := fxView(&s)
	v.back = "普通"
	lines := menuLines(v)
	wantKeys := []string{"b", "回车", "o", "s", "d", "a", "q"}
	if len(lines) != len(wantKeys) {
		t.Fatalf("menu\n%s", strings.Join(lines, "\n"))
	}
	right := lipgloss.Width(stripSGR(lines[0]))
	for i, l := range lines {
		text := stripSGR(l)
		if !strings.HasSuffix(text, "   "+wantKeys[i]) && !strings.HasSuffix(text, " "+wantKeys[i]) || lipgloss.Width(text) != right {
			t.Errorf("line %d %q: want key %q ending at cell %d", i, text, wantKeys[i], right)
		}
		if !strings.Contains(l, muted.Render(wantKeys[i])) {
			t.Errorf("key %q not muted: %q", wantKeys[i], l)
		}
	}
	for _, width := range []int{right, right - 1, 24} {
		v.width = width
		lines := menuLines(v)
		keys := width >= right
		for _, l := range lines {
			text := stripSGR(l)
			if lipgloss.Width(text) > width {
				t.Errorf("width %d: line %q wider", width, text)
			}
			if strings.HasSuffix(text, " q") != keys && strings.Contains(text, "退出") {
				t.Errorf("width %d: keys shown %v, want %v: %q", width, !keys, keys, text)
			}
		}
		if width == right-1 && len(lines) != len(wantKeys) {
			t.Errorf("width %d: a label wrapped although dropping the keys was enough:\n%s", width, strings.Join(lines, "\n"))
		}
	}
	if menuHint != "↑↓ 选择 · 回车 确认 · r 刷新" {
		t.Errorf("hint %q", menuHint)
	}
}
