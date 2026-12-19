package tui

import (
	"strings"
	"testing"
	"time"

	"github.com/blue126/remotecc-client/internal/core/codes"
	"github.com/blue126/remotecc-client/internal/core/control"
)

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

// R7: the screen of a tunnel that is up, as in the plan.
func TestRenderUp(t *testing.T) {
	s := upStatus()
	want := strings.Join([]string{
		"remotecc",
		"连接状态      已连接",
		"最近握手      2026-12-18 10:00:05（35 秒前）",
		"当前线路      加速",
		"员工ID        alice",
		"客户端版本    1.2.3",
		"待安装更新    无",
		"自动检查更新  开",
		"",
		"回车 进入工作区 · c 连接 · d 断开 · s 换线路 · a 开关自动检查 · r 刷新 · q 或 Esc 退出",
	}, "\n")
	if got := render(fxView(&s)); got != want {
		t.Errorf("screen\n%s\nwant\n%s", got, want)
	}
	s.AutoCheck = false
	if got := render(fxView(&s)); !strings.Contains(got, "自动检查更新  关\n") {
		t.Errorf("screen\n%s", got)
	}
}

// R7: an update that waits, and a daemon of another version.
func TestRenderPendingUpdate(t *testing.T) {
	s := upStatus()
	s.PendingUpdate = ptr("1.3.0")
	s.Version = "1.2.4"
	got := render(fxView(&s))
	for _, want := range []string{"待安装更新    1.3.0\n", "客户端版本    1.2.3（守护进程 1.2.4）\n"} {
		if !strings.Contains(got, want) {
			t.Errorf("screen lacks %q:\n%s", want, got)
		}
	}
}

// R7: 握手过期 while up, beyond 180 s or without a handshake, with the
// reasons in their order.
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
			got := render(fxView(&s))
			if !strings.Contains(got, "最近握手      ") || !strings.Contains(got, tc.shown) {
				t.Errorf("handshake not %q:\n%s", tc.shown, got)
			}
			if strings.Contains(got, "握手过期") != tc.stale {
				t.Errorf("stale %v:\n%s", tc.stale, got)
			}
			if tc.stale {
				i, j, k := strings.Index(got, "设备被停用"), strings.Index(got, "超出配额"), strings.Index(got, "本机网络")
				if !(strings.Index(got, "握手过期") < i && i < j && j < k) {
					t.Errorf("reasons out of order:\n%s", got)
				}
			}
		})
	}
}

// R7: the state of the tunnel; an unknown one is 未知.
func TestRenderTunnel(t *testing.T) {
	for tunnel, want := range map[control.TunnelState]string{
		control.TunnelStateUp: "已连接", control.TunnelStateDown: "已断开", control.TunnelStateConnecting: "连接中", "broken": "未知",
	} {
		s := upStatus()
		s.Tunnel = tunnel
		if got := render(fxView(&s)); !strings.Contains(got, "连接状态      "+want+"\n") {
			t.Errorf("%s:\n%s", tunnel, got)
		}
	}
}

// Before install, the status has no device and no route.
func TestRenderWithoutDevice(t *testing.T) {
	s := control.StatusData{Version: "1.2.3", Tunnel: control.TunnelStateConnecting}
	got := render(fxView(&s))
	for _, want := range []string{"当前线路      无\n", "员工ID        未知\n", "最近握手      无\n"} {
		if !strings.Contains(got, want) {
			t.Errorf("screen lacks %q:\n%s", want, got)
		}
	}
	s.VMHostname = ptr("alice") // not a name of a workspace
	if got := render(fxView(&s)); !strings.Contains(got, "员工ID        未知\n") {
		t.Errorf("screen\n%s", got)
	}
}

// R7: without a daemon, its code and the recovery of the system; other
// codes with the next step of the registry.
func TestRenderFailure(t *testing.T) {
	v := fxView(nil)
	v.failure = codes.DaemonNotRunning
	got := render(v)
	if !strings.Contains(got, "\n守护进程未运行（DAEMON_NOT_RUNNING）\n"+fxRecovery+"\n") {
		t.Errorf("screen\n%s", got)
	}
	if strings.Contains(got, "连接状态") {
		t.Errorf("a state without a status:\n%s", got)
	}
	v.recovery = ""
	entry, _ := codes.Lookup(codes.DaemonNotRunning)
	if got := render(v); !strings.Contains(got, "（DAEMON_NOT_RUNNING）\n"+entry.NextStep+"\n") {
		t.Errorf("screen\n%s", got)
	}
	for _, c := range []codes.Code{codes.NotAuthorized, codes.ControlBusy, codes.ProtocolMismatch} {
		v := fxView(nil)
		v.failure = c
		e, _ := codes.Lookup(c)
		if got := render(v); !strings.Contains(got, "\n"+e.Label+"（"+string(c)+"）\n"+e.NextStep+"\n") {
			t.Errorf("%s:\n%s", c, got)
		}
	}
}

// R11: the answer to an action, with the next step when it is not OK.
func TestRenderOutcome(t *testing.T) {
	s := upStatus()
	v := fxView(&s)
	v.done = &outcome{action: "断开", code: codes.OK}
	got := render(v)
	if !strings.Contains(got, "\n断开：成功（OK）\n\n回车") {
		t.Errorf("screen\n%s", got)
	}
	v.done = &outcome{action: "连接", code: codes.NoRecentHandshake}
	e, _ := codes.Lookup(codes.NoRecentHandshake)
	if got := render(v); !strings.Contains(got, "\n连接：握手超时（NO_RECENT_HANDSHAKE）\n"+e.NextStep+"\n") {
		t.Errorf("screen\n%s", got)
	}
	v.done = &outcome{action: "断开", code: codes.DaemonNotRunning}
	if got := render(v); !strings.Contains(got, "\n断开：守护进程未运行（DAEMON_NOT_RUNNING）\n"+fxRecovery+"\n") {
		t.Errorf("screen\n%s", got)
	}
}

func TestRenderHint(t *testing.T) {
	s := upStatus()
	v := fxView(&s)
	v.note = keysHint
	if got := render(v); !strings.HasSuffix(got, "\n请按下面的一个键；字母键没有反应时，请把输入法切换到英文（ABC）。\n"+keys) {
		t.Errorf("screen\n%s", got)
	}
	if !strings.Contains(keys, "q 或 Esc 退出") {
		t.Errorf("keys %q", keys)
	}
}

// A daemon that took the connection but did not answer in time: no
// DAEMON_NOT_RUNNING and no recovery step, for a query and for an action.
func TestRenderNoAnswer(t *testing.T) {
	v := fxView(nil)
	v.late = true
	got := render(v)
	if !strings.HasPrefix(got, "remotecc\n"+noAnswer+"\n客户端版本    1.2.3\n") {
		t.Errorf("screen\n%s", got)
	}
	s := upStatus()
	for _, tc := range []struct {
		sent bool
		want string
	}{{true, "\n连接：结果未知：守护进程没有及时回答，下一次刷新的状态会显示结果。\n\n"}, {false, "\n连接：守护进程没有及时回答，命令没有发出；请稍后再试。\n\n"}} {
		v := fxView(&s)
		v.done = &outcome{action: "连接", late: true, sent: tc.sent}
		if got := render(v); !strings.Contains(got, tc.want) {
			t.Errorf("sent %v: screen\n%s", tc.sent, got)
		}
	}
	for _, text := range []string{noAnswer, outcomeUnknown, notSent} {
		if strings.Contains(text, "DAEMON_NOT_RUNNING") || strings.Contains(text, "登录项") {
			t.Errorf("%q", text)
		}
	}
}

// R11: the action that runs, before the keys.
func TestRenderWaiting(t *testing.T) {
	s := upStatus()
	v := fxView(&s)
	v.waiting = waitingUp
	if got := render(v); !strings.HasSuffix(got, "\n\n正在连接，最长等待 2 分钟……\n\n"+keys) {
		t.Errorf("screen\n%s", got)
	}
}

func TestPadded(t *testing.T) {
	for label, want := range map[string]string{
		"连接状态": "连接状态      ", "员工ID": "员工ID        ", "自动检查更新": "自动检查更新  ", "握手过期": "握手过期      ",
		"一二三四五六七八": "一二三四五六七八 ",
	} {
		if got := padded(label); got != want {
			t.Errorf("%q: %q", label, got)
		}
	}
}

// R9: the list of routes in the order of the status, the route of the
// tunnel marked; none without a tunnel.
func TestRenderRoutes(t *testing.T) {
	s := upStatus()
	v := fxView(&s)
	v.listing = true
	if got := render(v); !strings.HasSuffix(got, "自动检查更新  开\n\n1 加速（当前）\n2 普通\n按数字键选择线路，按 s 收起。\n\n"+keys) {
		t.Errorf("screen\n%s", got)
	}
	s.Tunnel, s.Route = control.TunnelStateDown, nil
	if got := render(v); !strings.Contains(got, "\n1 加速\n2 普通\n") {
		t.Errorf("down: screen\n%s", got)
	}
	s.Routes = nil
	if got := render(v); strings.Contains(got, listHint) {
		t.Errorf("a list without routes:\n%s", got)
	}
}

// R9: ROUTE_CHANGED has no next step; a failure has the one of the
// registry; the line after the copy follows it.
func TestRenderRouteOutcome(t *testing.T) {
	s := upStatus()
	v := fxView(&s)
	v.done = &outcome{action: actionRoute, code: codes.RouteChanged, after: notUpText("普通")}
	if got := render(v); !strings.Contains(got, "\n\n换线路：线路已切换（ROUTE_CHANGED）\n已选“普通”：隧道现在没有连接，下次连接时使用这条线路。\n\n"+keys) {
		t.Errorf("screen\n%s", got)
	}
	for _, c := range []codes.Code{codes.RouteApplyFailed, codes.CommandRejected} {
		v.done = &outcome{action: actionRoute, code: c}
		e, _ := codes.Lookup(c)
		if got := render(v); !strings.Contains(got, "\n换线路："+e.Label+"（"+string(c)+"）\n"+e.NextStep+"\n") {
			t.Errorf("%s: screen\n%s", c, got)
		}
	}
}

// R9: the prompt of FR-21 after the answer to a switch to 加速, and b in
// the line of keys.
func TestRenderPrompt(t *testing.T) {
	s := onRoute("加速", at(-35*time.Second))
	v := fxView(&s)
	v.done = &outcome{action: actionRoute, code: codes.RouteChanged}
	v.back, v.prompt = "普通", prompt
	want := "\n\n换线路：线路已切换（ROUTE_CHANGED）\n加速线路需要在个人页确认网络已接入\n按 b 切回“普通”。\n\n" +
		"回车 进入工作区 · c 连接 · d 断开 · s 换线路 · b 切回“普通” · a 开关自动检查 · r 刷新 · q 或 Esc 退出"
	if got := render(v); !strings.HasSuffix(got, want) {
		t.Errorf("screen\n%s", got)
	}
	v.done = nil
	if got := render(v); !strings.Contains(got, "自动检查更新  开\n\n"+prompt+"\n") {
		t.Errorf("without an outcome: screen\n%s", got)
	}
}

// R9: the neutral line after a switch to another route, with the same b.
func TestRenderNoHandshake(t *testing.T) {
	s := onRoute("普通", at(-35*time.Second))
	v := fxView(&s)
	v.done = &outcome{action: actionRoute, code: codes.RouteChanged}
	v.back, v.prompt = "加速", noHandshakeText("普通")
	want := "\n\n换线路：线路已切换（ROUTE_CHANGED）\n换到“普通”后 30 秒内还没有握手。\n按 b 切回“加速”。\n\n" +
		"回车 进入工作区 · c 连接 · d 断开 · s 换线路 · b 切回“加速” · a 开关自动检查 · r 刷新 · q 或 Esc 退出"
	if got := render(v); !strings.HasSuffix(got, want) || strings.Contains(got, prompt) {
		t.Errorf("screen\n%s", got)
	}
	if watchTime != 30*time.Second {
		t.Errorf("the line says 30 s, the watch waits %v", watchTime)
	}
}
