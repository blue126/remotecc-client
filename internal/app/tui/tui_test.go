package tui

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"github.com/blue126/remotecc-client/internal/core/codes"
	"github.com/blue126/remotecc-client/internal/core/control"
	"github.com/blue126/remotecc-client/internal/core/verify"
	"github.com/blue126/remotecc-client/internal/port"
	"github.com/blue126/remotecc-client/internal/port/fake"
)

// daemon is a scripted daemon. It answers status with the next of statuses
// (the last one again once they are used up) and the other commands with
// their code in answers, OK by default. For a command in silent the
// connection ends without an answer; for one in held the answer waits until
// the channel is closed. It keeps the requests it got.
type daemon struct {
	mu       sync.Mutex
	statuses []control.StatusData
	answers  map[string]codes.Code
	silent   map[string]bool
	held     map[string]chan struct{}
	requests []string // cmd, and the args unless there are none
}

func (d *daemon) handle(conn net.Conn) {
	defer conn.Close()
	r := bufio.NewReader(conn)
	if _, err := r.ReadString('\n'); err != nil {
		return
	}
	if _, err := io.WriteString(conn, `{"v":"1.0"}`+"\n"); err != nil {
		return
	}
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		var req control.Request
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			return
		}
		d.mu.Lock()
		text := req.Cmd
		if len(req.Args) > 0 {
			text += " " + string(req.Args)
		}
		d.requests = append(d.requests, text)
		code, data := codes.OK, []byte("null")
		if c, ok := d.answers[req.Cmd]; ok {
			code = c
		}
		if req.Cmd == control.CmdStatus {
			data, _ = json.Marshal(d.statuses[0])
			if len(d.statuses) > 1 {
				d.statuses = d.statuses[1:]
			}
		}
		silent, held := d.silent[req.Cmd], d.held[req.Cmd]
		d.mu.Unlock()
		if silent {
			return // the connection ends without an answer
		}
		if held != nil {
			<-held
		}
		if _, err := fmt.Fprintf(conn, `{"id":%q,"code":%q,"data":%s,"next":null}`+"\n", req.ID, code, data); err != nil {
			return
		}
	}
}

func (d *daemon) got() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Clone(d.requests)
}

// screen drives the model as a program would: it runs the commands that
// Update returns, each in its own goroutine, and feeds their messages back
// one at a time, when the test asks for the next one. The refresh waits on
// clock.
type screen struct {
	t      *testing.T
	dialer *fake.ControlDialer
	daemon *daemon
	clock  *fake.Clock
	m      tea.Model
	msgs   chan tea.Msg
	quit   bool
	// fetcher has the certificate that upStatus pins; procs is the ssh to
	// the workspace, which starts the desktop; browser records what opens.
	fetcher port.Fetcher
	procs   *fake.ProcRunner
	browser *fake.Browser
	// queryTimeout, actionTimeout, pinTimeout and startTimeout, when set
	// before the model starts, replace those of the package.
	queryTimeout, actionTimeout, pinTimeout, startTimeout time.Duration
}

// newScreen starts the model against a daemon that answers statuses,
// upStatus without any.
func newScreen(t *testing.T, statuses ...control.StatusData) *screen {
	return newScreenWith(t, func(s *screen) {
		if len(statuses) > 0 {
			s.daemon.statuses = statuses
		}
	})
}

// newScreenWith is newScreen with edit applied before the first query.
func newScreenWith(t *testing.T, edit func(*screen)) *screen {
	d := &daemon{statuses: []control.StatusData{upStatus()}, answers: map[string]codes.Code{}, silent: map[string]bool{}, held: map[string]chan struct{}{}}
	s := &screen{t: t, daemon: d, dialer: &fake.ControlDialer{Handler: d.handle}, clock: fake.NewClock(fxNow), msgs: make(chan tea.Msg, 16),
		fetcher: &fake.Fetcher{Leaves: map[string][]byte{fxDesktop: fxLeaf}}, procs: &fake.ProcRunner{}, browser: &fake.Browser{}}
	edit(s)
	deps := Deps{Control: s.dialer, Clock: s.clock, Location: fxZone, Version: "1.2.3", Fetcher: s.fetcher,
		queryTimeout: s.queryTimeout, actionTimeout: s.actionTimeout, pinTimeout: s.pinTimeout, startTimeout: s.startTimeout}
	if s.procs != nil {
		deps.Procs = s.procs
	}
	if s.browser != nil {
		deps.Browser = s.browser
	}
	s.m = newModel(deps)
	s.run(s.m.Init())
	return s
}

// run starts cmd; the commands of a batch run each on their own.
func (s *screen) run(cmd tea.Cmd) {
	if cmd == nil {
		return
	}
	go func() {
		msg := cmd()
		if batch, ok := msg.(tea.BatchMsg); ok {
			for _, c := range batch {
				s.run(c)
			}
			return
		}
		s.msgs <- msg
	}()
}

// hold makes the daemon answer cmd only once ch is closed.
func (s *screen) hold(cmd string, ch chan struct{}) {
	s.daemon.mu.Lock()
	defer s.daemon.mu.Unlock()
	s.daemon.held[cmd] = ch
}

// answer makes the daemon answer cmd with code.
func (s *screen) answer(cmd string, code codes.Code) {
	s.daemon.mu.Lock()
	defer s.daemon.mu.Unlock()
	s.daemon.answers[cmd] = code
}

// mute makes the daemon end the connection of cmd without an answer.
func (s *screen) mute(cmd string) {
	s.daemon.mu.Lock()
	defer s.daemon.mu.Unlock()
	s.daemon.silent[cmd] = true
}

// next waits for the next message that is not a batch, and hands it to
// Update.
func (s *screen) next() tea.Msg {
	s.t.Helper()
	for {
		select {
		case msg := <-s.msgs:
			if batch, ok := msg.(tea.BatchMsg); ok {
				for _, c := range batch {
					s.run(c)
				}
				continue
			}
			s.update(msg)
			return msg
		case <-time.After(10 * time.Second):
			s.t.Fatal("no message")
			return nil
		}
	}
}

// update hands msg to Update and starts its command.
func (s *screen) update(msg tea.Msg) {
	if _, ok := msg.(tea.QuitMsg); ok {
		s.quit = true
		return
	}
	var cmd tea.Cmd
	s.m, cmd = s.m.Update(msg)
	s.run(cmd)
}

// nextOf waits for the next message, which has to be of type T.
func nextOf[T tea.Msg](s *screen) T {
	s.t.Helper()
	msg := s.next()
	m, ok := msg.(T)
	if !ok {
		s.t.Fatalf("message %T, want %T", msg, m)
	}
	return m
}

// press hands a key to Update and returns whether it started a command.
func (s *screen) press(k tea.KeyPressMsg) bool {
	var cmd tea.Cmd
	s.m, cmd = s.m.Update(k)
	s.run(cmd)
	return cmd != nil
}

func key(r rune) tea.KeyPressMsg { return tea.KeyPressMsg{Code: r, Text: string(r)} }

var (
	enterKey = tea.KeyPressMsg{Code: tea.KeyEnter}
	ctrlC    = tea.KeyPressMsg{Code: 'c', Mod: tea.ModCtrl}
)

func (s *screen) model() model { return s.m.(model) }

// view is the screen as plain shows it.
func (s *screen) view() string {
	s.t.Helper()
	return plain(s.raw())
}

// menu is the menu of the screen, or its list of routes, with the line
// under it, as plain shows them.
func (s *screen) menu() string { return menuText(s.model().view()) }

// raw is the screen with its colours and frame.
func (s *screen) raw() string {
	s.t.Helper()
	v := s.m.View()
	if !v.AltScreen {
		s.t.Error("not on the alternate screen")
	}
	return v.Content
}

// tick lets the refresh timer fire.
func (s *screen) tick(d time.Duration) {
	s.t.Helper()
	s.advance(d, 1)
}

// advance moves the clock by d once n timers wait on it: the refresh, and
// the watch of a route switch.
func (s *screen) advance(d time.Duration, n int) {
	s.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := s.clock.BlockUntil(ctx, n); err != nil {
		s.t.Fatalf("not %d timers", n)
	}
	s.clock.Advance(d)
}

// waitRequests waits until the daemon got n requests.
func (s *screen) waitRequests(n int) {
	s.t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for len(s.daemon.got()) < n {
		if time.Now().After(deadline) {
			s.t.Fatalf("requests %q, want %d", s.daemon.got(), n)
		}
		time.Sleep(time.Millisecond)
	}
}

func (s *screen) wantRequests(want ...string) {
	s.t.Helper()
	if got := s.daemon.got(); !slices.Equal(got, want) {
		s.t.Errorf("requests %q, want %q", got, want)
	}
}

// R7: the screen opens with the status of the daemon.
func TestScreenShowsStatus(t *testing.T) {
	s := newScreen(t)
	nextOf[statusMsg](s)
	s.wantRequests("status")
	st := upStatus()
	if got, want := s.raw(), render(fxView(&st)); got != want {
		t.Errorf("screen\n%s\nwant\n%s", got, want)
	}
}

// R7: Enter ends the screen with the status shown; without one it asks
// again.
func TestScreenEnter(t *testing.T) {
	s := newScreen(t)
	nextOf[statusMsg](s)
	s.press(enterKey)
	nextOf[tea.QuitMsg](s)
	if m := s.model(); !s.quit || !m.enter || m.status == nil || *m.status.VMHostname != "oci-hub-alice" {
		t.Errorf("quit %v, enter %v", s.quit, m.enter)
	}

	s = newScreenWith(t, func(s *screen) {
		s.dialer.Handler, s.dialer.Err = nil, fmt.Errorf("dial: %w", port.ErrNoEndpoint)
	})
	nextOf[statusMsg](s)
	if !s.press(enterKey) {
		t.Fatal("Enter without a status does nothing")
	}
	nextOf[statusMsg](s)
	if m := s.model(); m.enter || s.dialer.Dials() != 2 {
		t.Errorf("enter %v, %d dials", m.enter, s.dialer.Dials())
	}
}

// R7: the update that waits, as the daemon reports it.
func TestScreenPendingUpdate(t *testing.T) {
	st := upStatus()
	st.PendingUpdate = ptr("1.3.0")
	s := newScreen(t, st)
	nextOf[statusMsg](s)
	if !strings.Contains(s.view(), "待安装 1.3.0 · ") {
		t.Errorf("screen\n%s", s.view())
	}
}

// R7: the refresh asks again by itself, and 握手过期 shows once the
// handshake is older than 180 s, without a key.
func TestScreenRefreshShowsStale(t *testing.T) {
	s := newScreen(t)
	nextOf[statusMsg](s)
	if strings.Contains(s.view(), "握手过期") {
		t.Fatalf("stale at 35 s:\n%s", s.view())
	}
	s.tick(refreshInterval)
	nextOf[tickMsg](s)
	nextOf[statusMsg](s) // at 40 s
	s.tick(141 * time.Second)
	nextOf[tickMsg](s)
	nextOf[statusMsg](s) // at 181 s
	s.wantRequests("status", "status", "status")
	got := s.view()
	if !strings.Contains(got, "握手过期") || !strings.Contains(got, "（3 分钟前）") {
		t.Errorf("screen\n%s", got)
	}
}

// R7: no refresh while a query or an action runs; the timer starts again.
func TestScreenRefreshWaits(t *testing.T) {
	s := newScreen(t)
	nextOf[statusMsg](s)
	held := make(chan struct{})
	s.hold(control.CmdUp, held)
	s.press(key('c'))
	s.waitRequests(2)
	s.tick(refreshInterval)
	nextOf[tickMsg](s)
	s.tick(refreshInterval) // a new timer, and still no query
	nextOf[tickMsg](s)
	s.wantRequests("status", "up")
	close(held)
	nextOf[actionMsg](s)
	nextOf[statusMsg](s)
	s.wantRequests("status", "up", "status")
}

// wantRecovery checks the step after DAEMON_NOT_RUNNING on got: on macOS
// the login item step, elsewhere the next step of the registry.
func wantRecovery(t *testing.T, got string) {
	t.Helper()
	entry, _ := codes.Lookup(codes.DaemonNotRunning)
	if runtime.GOOS == "darwin" {
		if !strings.Contains(got, "（DAEMON_NOT_RUNNING）\n到“系统设置 → 通用 → 登录项与扩展”重新打开 remotecc") || !strings.Contains(flat(got), flat("（DAEMON_NOT_RUNNING）"+recovery)) {
			t.Errorf("no macOS recovery:\n%s", got)
		}
		return
	}
	if recovery != "" || !strings.Contains(got, "（DAEMON_NOT_RUNNING）\n"+entry.NextStep+"\n") {
		t.Errorf("recovery %q, screen\n%s", recovery, got)
	}
}

// R7: a daemon that cannot be reached, with the recovery step.
func TestScreenDaemonUnreachable(t *testing.T) {
	for name, edit := range map[string]func(*screen){
		"no endpoint":     func(s *screen) { s.dialer.Handler, s.dialer.Err = nil, fmt.Errorf("dial: %w", port.ErrNoEndpoint) },
		"connection ends": func(s *screen) { s.daemon.silent[control.CmdStatus] = true },
	} {
		t.Run(name, func(t *testing.T) {
			s := newScreenWith(t, edit)
			nextOf[statusMsg](s)
			got := s.view()
			if !strings.Contains(got, "\n● 守护进程未运行（DAEMON_NOT_RUNNING）\n") || strings.Contains(got, "最近握手") {
				t.Errorf("screen\n%s", got)
			}
			wantRecovery(t, got)
		})
	}
}

// stateDirOf is the employee state directory of a device, absolute on this
// system.
func stateDirOf(device string) string {
	root := "/"
	if runtime.GOOS == "windows" {
		root = `C:\`
	}
	return filepath.Join(root, "Users", "alice", "EmployeeWorkspace", "remotecc", device)
}

// unanswered bounds a command that gets no answer. It is long enough to
// connect and send it on a busy computer.
const unanswered = time.Second

// R7: a daemon that takes the connection and does not answer in time is no
// sign that none runs: no DAEMON_NOT_RUNNING, no recovery step.
func TestScreenStatusTimeout(t *testing.T) {
	held := make(chan struct{})
	defer close(held)
	s := newScreenWith(t, func(s *screen) {
		s.queryTimeout = 50 * time.Millisecond
		s.daemon.held[control.CmdStatus] = held
	})
	if msg := nextOf[statusMsg](s); !msg.late {
		t.Errorf("%+v", msg)
	}
	got := s.view()
	if !strings.Contains(got, "\n● "+noAnswer+"\n") || strings.Contains(got, "DAEMON_NOT_RUNNING") || strings.Contains(got, "登录项") {
		t.Errorf("screen\n%s", got)
	}
}

// R7: other codes of a query: the label, the code and the next step.
func TestScreenQueryRefused(t *testing.T) {
	for _, tc := range []struct {
		dial error
		line string
		want codes.Code
	}{
		{port.ErrRefused, "", codes.NotAuthorized},
		{nil, `{"id":null,"code":"CONTROL_BUSY","data":null,"next":null}`, codes.ControlBusy},
		{nil, `{"v":"2.0"}`, codes.ProtocolMismatch},
	} {
		s := newScreenWith(t, func(s *screen) {
			s.dialer.Handler, s.dialer.Err = nil, tc.dial
			if tc.line != "" {
				s.dialer.Handler = func(conn net.Conn) {
					defer conn.Close()
					_, _ = io.WriteString(conn, tc.line+"\n")
				}
			}
		})
		nextOf[statusMsg](s)
		e, _ := codes.Lookup(tc.want)
		if !strings.Contains(s.view(), "\n● "+e.Label+"（"+string(tc.want)+"）\n"+e.NextStep+"\n") {
			t.Errorf("%s: screen\n%s", tc.want, s.view())
		}
	}
}

// R11: d sends down, shows that it waits, then the answer on the screen of
// the next status.
func TestScreenDisconnect(t *testing.T) {
	down := upStatus()
	down.Tunnel, down.Route, down.LastHandshake = control.TunnelStateDown, nil, nil
	s := newScreen(t, upStatus(), down)
	nextOf[statusMsg](s)
	held := make(chan struct{})
	s.hold(control.CmdDown, held)
	s.press(key('d'))
	if !strings.Contains(s.view(), "\n正在断开……\n") {
		t.Errorf("screen\n%s", s.view())
	}
	close(held)
	nextOf[actionMsg](s)
	nextOf[statusMsg](s)
	s.wantRequests("status", "down", "status")
	got := s.view()
	for _, want := range []string{"\n● 已断开 最近握手 ", "\n断开：成功（OK）\n\n▸ 进入工作区 回车\n换线路 s\n连接 c\n关闭自动检查更新 a\n退出 q\n\n" + menuHint} {
		if !strings.Contains(got, want) {
			t.Errorf("screen lacks %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "正在断开") {
		t.Errorf("still waiting:\n%s", got)
	}
}

// R11: c sends up and shows the copy of its answer, with the next step when
// it is not OK.
func TestScreenConnect(t *testing.T) {
	s := newScreen(t)
	nextOf[statusMsg](s)
	s.answer(control.CmdUp, codes.NoRecentHandshake)
	s.press(key('C'))
	if !strings.Contains(s.view(), "\n"+waitingUp+"\n") {
		t.Errorf("screen\n%s", s.view())
	}
	nextOf[actionMsg](s)
	nextOf[statusMsg](s)
	s.wantRequests("status", "up", "status")
	e, _ := codes.Lookup(codes.NoRecentHandshake)
	if !strings.Contains(s.view(), "\n连接：握手超时（NO_RECENT_HANDSHAKE）\n"+e.NextStep+"\n") {
		t.Errorf("screen\n%s", s.view())
	}
}

// R11: an action whose daemon cannot be reached shows DAEMON_NOT_RUNNING.
func TestScreenActionWithoutDaemon(t *testing.T) {
	s := newScreen(t)
	nextOf[statusMsg](s)
	s.dialer.Handler, s.dialer.Err = nil, fmt.Errorf("dial: %w", port.ErrNoEndpoint)
	s.press(key('c'))
	nextOf[actionMsg](s)
	nextOf[statusMsg](s)
	got := s.view()
	if !strings.Contains(got, "\n连接：守护进程未运行（DAEMON_NOT_RUNNING）\n") {
		t.Errorf("screen\n%s", got)
	}
	wantRecovery(t, got)
}

// R11: an action that a daemon took but did not answer in time, or whose
// answer got lost, has an outcome that the next status shows: no
// DAEMON_NOT_RUNNING and no recovery step.
func TestScreenActionWithoutAnswer(t *testing.T) {
	for name, tc := range map[string]struct {
		edit func(s *screen, held chan struct{})
		want string
	}{
		"connection ends": {func(s *screen, _ chan struct{}) { s.daemon.silent[control.CmdUp] = true }, outcomeUnknown},
		"newer code":      {func(s *screen, _ chan struct{}) { s.daemon.answers[control.CmdUp] = codes.Code("SOME_LATER_CODE") }, outcomeUnknown},
		"too late":        {func(s *screen, held chan struct{}) { s.daemon.held[control.CmdUp] = held }, outcomeUnknown},
		"no handshake": {func(s *screen, held chan struct{}) {
			// The second connection, that of up, gets no Hello.
			var n atomic.Int32
			s.dialer.Handler = func(conn net.Conn) {
				if n.Add(1) != 2 {
					s.daemon.handle(conn)
					return
				}
				defer conn.Close()
				<-held
			}
		}, notSent},
	} {
		t.Run(name, func(t *testing.T) {
			held := make(chan struct{})
			defer close(held)
			s := newScreenWith(t, func(s *screen) {
				s.actionTimeout = unanswered
				tc.edit(s, held)
			})
			nextOf[statusMsg](s)
			s.press(key('c'))
			if msg := nextOf[actionMsg](s); !msg.late {
				t.Errorf("%+v", msg)
			}
			nextOf[statusMsg](s)
			got := s.view()
			if !strings.Contains(got, "\n连接："+tc.want+"\n") || strings.Contains(got, "DAEMON_NOT_RUNNING") || strings.Contains(got, "登录项") {
				t.Errorf("screen\n%s", got)
			}
			if !strings.Contains(got, "\n● 已连接 最近握手 ") {
				t.Errorf("no status after the action:\n%s", got)
			}
		})
	}
}

// R11: a sends set-auto-check with the opposite of the value shown, and
// nothing while no status is known.
func TestScreenAutoCheck(t *testing.T) {
	off := upStatus()
	off.AutoCheck = false
	for name, tc := range map[string]struct {
		status *control.StatusData
		want   string
	}{
		"on":  {ptr(upStatus()), `set-auto-check {"state":"off"}`},
		"off": {&off, `set-auto-check {"state":"on"}`},
	} {
		t.Run(name, func(t *testing.T) {
			s := newScreenWith(t, func(s *screen) {
				s.daemon.statuses = []control.StatusData{*tc.status}
			})
			nextOf[statusMsg](s)
			s.press(key('a'))
			nextOf[actionMsg](s)
			nextOf[statusMsg](s)
			if got := s.daemon.got(); !slices.Contains(got, tc.want) {
				t.Errorf("requests %q", got)
			}
			if !strings.Contains(s.view(), "\n自动检查更新：成功（OK）\n") {
				t.Errorf("screen\n%s", s.view())
			}
		})
	}

	// Without a status: nothing is sent, and the screen asks to refresh.
	for name, edit := range map[string]func(*screen){
		"no answer yet": func(s *screen) { s.daemon.held[control.CmdStatus] = make(chan struct{}) },
		"failed":        func(s *screen) { s.mute(control.CmdStatus) },
	} {
		s := newScreenWith(t, edit)
		if name == "failed" {
			nextOf[statusMsg](s)
		}
		if s.press(key('a')) {
			t.Errorf("%s: a sent something", name)
		}
		if got := s.view(); !strings.HasSuffix(got, "\n连接 c\n退出 q\n\n"+needStatus+"\n"+menuHint) || slices.ContainsFunc(s.daemon.got(), func(r string) bool { return strings.HasPrefix(r, control.CmdSetAutoCheck) }) {
			t.Errorf("%s: requests %q, screen\n%s", name, s.daemon.got(), got)
		}
		if name == "no answer yet" {
			close(s.daemon.held[control.CmdStatus])
		}
	}

	s := newScreen(t)
	nextOf[statusMsg](s)
	s.answer(control.CmdSetAutoCheck, codes.InternalError)
	s.press(key('a'))
	nextOf[actionMsg](s)
	nextOf[statusMsg](s)
	e, _ := codes.Lookup(codes.InternalError)
	if !strings.Contains(s.view(), "\n自动检查更新：内部错误（INTERNAL_ERROR）\n"+e.NextStep+"\n") {
		t.Errorf("screen\n%s", s.view())
	}
}

// R11: after an OK set-auto-check the value set shows at once, so that a
// pressed again before the next status sends the opposite of it; a failed
// one leaves the value shown.
func TestScreenAutoCheckTwice(t *testing.T) {
	s := newScreen(t) // auto check on
	nextOf[statusMsg](s)
	held := make(chan struct{})
	defer close(held)
	s.hold(control.CmdStatus, held) // the status after the action does not come
	s.press(key('a'))
	nextOf[actionMsg](s)
	s.waitRequests(3) // the status query is on its way before the next key
	if got := s.view(); !strings.Contains(got, " 自动检查 关\n") {
		t.Errorf("screen\n%s", got)
	}
	s.press(key('a'))
	nextOf[actionMsg](s)
	s.waitRequests(5)
	s.wantRequests("status", `set-auto-check {"state":"off"}`, "status", `set-auto-check {"state":"on"}`, "status")
	if got := s.view(); !strings.Contains(got, " 自动检查 开\n") {
		t.Errorf("screen\n%s", got)
	}

	s = newScreen(t)
	nextOf[statusMsg](s)
	s.hold(control.CmdStatus, held)
	s.answer(control.CmdSetAutoCheck, codes.InternalError)
	s.press(key('a'))
	nextOf[actionMsg](s)
	if got := s.view(); !strings.Contains(got, " 自动检查 开\n") {
		t.Errorf("failed: screen\n%s", got)
	}
}

// R7: keys are matched by the key, not by the text it produced: with an
// input method or another layout, a terminal that reports the key on a
// PC-101 layout (BaseCode) still works. Esc quits, the Enter of the keypad
// enters, shift does not matter, and text without a known key gets the hint.
func TestScreenKeysByBaseCode(t *testing.T) {
	ime := func(text string, base rune) tea.KeyPressMsg {
		r := []rune(text)[0]
		return tea.KeyPressMsg{Code: r, BaseCode: base, Text: text}
	}
	s := newScreen(t)
	nextOf[statusMsg](s)
	held := make(chan struct{})
	s.hold(control.CmdUp, held)
	s.press(ime("从", 'c'))
	if s.model().waiting != waitingUp {
		t.Errorf("c by its base code does not connect:\n%s", s.view())
	}
	close(held)
	nextOf[actionMsg](s)
	nextOf[statusMsg](s)
	s.press(ime("啊", 'r'))
	nextOf[statusMsg](s)
	s.wantRequests("status", "up", "status", "status")

	s.press(ime("中", 0))
	if s.model().note != keysHint {
		t.Errorf("no hint for text without a key:\n%s", s.view())
	}

	for name, k := range map[string]tea.KeyPressMsg{
		"esc": {Code: tea.KeyEscape}, "q by base code": ime("й", 'q'), "shift+q": {Code: 'q', ShiftedCode: 'Q', Mod: tea.ModShift, Text: "Q"},
	} {
		s := newScreen(t)
		nextOf[statusMsg](s)
		s.press(k)
		nextOf[tea.QuitMsg](s)
		if !s.quit || s.model().enter {
			t.Errorf("%s: quit %v, enter %v", name, s.quit, s.model().enter)
		}
	}

	s = newScreen(t)
	nextOf[statusMsg](s)
	s.press(tea.KeyPressMsg{Code: tea.KeyKpEnter})
	nextOf[tea.QuitMsg](s)
	if !s.model().enter {
		t.Error("the Enter of the keypad does not enter")
	}
}

// The bounds of the screen follow those of control and of the daemon: the
// answer of up has the whole of control.CommandTimeout, the handshake
// before it control.ClientTimeout; the waiting line names the time.
func TestTimeouts(t *testing.T) {
	if actionTimeout < control.CommandTimeout+control.ClientTimeout {
		t.Errorf("actionTimeout %v, CommandTimeout %v, ClientTimeout %v", actionTimeout, control.CommandTimeout, control.ClientTimeout)
	}
	if updateTimeout < control.UpdateTimeout+control.ClientTimeout {
		t.Errorf("updateTimeout %v", updateTimeout)
	}
	for cmd, want := range map[string]time.Duration{control.CmdStatus: queryTimeout, control.CmdUp: actionTimeout, control.CmdApplyUpdate: updateTimeout} {
		if got := (Deps{}).timeoutOf(cmd); got != want {
			t.Errorf("%s: %v, want %v", cmd, got, want)
		}
	}
	if queryTimeout < 2*control.ClientTimeout {
		t.Errorf("queryTimeout %v", queryTimeout)
	}
	if want := fmt.Sprintf("最长等待 %d 分钟", int(control.CommandTimeout.Round(time.Minute)/time.Minute)); !strings.Contains(waitingUp, want) || control.CommandTimeout < time.Minute {
		t.Errorf("%q", waitingUp)
	}
}

// R11: while an action runs, the other keys wait; q still quits.
func TestScreenBusy(t *testing.T) {
	s := newScreen(t)
	nextOf[statusMsg](s)
	held := make(chan struct{})
	defer close(held)
	s.hold(control.CmdUp, held)
	s.press(key('c'))
	for _, k := range []tea.KeyPressMsg{key('c'), key('d'), key('a'), key('r'), enterKey, key('s'), key('1'), key('2'), key('b'), downKey, upKey, key('j')} {
		if s.press(k) {
			t.Errorf("%s started a command while up runs", k.String())
		}
	}
	if m := s.model(); m.enter || m.listing || m.sel != itemEnter {
		t.Errorf("enter %v, list %v, selected %q while up runs", m.enter, m.listing, m.sel)
	}
	if raw := s.raw(); !strings.Contains(raw, muted.Render(marker)+" "+muted.Render(menuEnter)) || !strings.Contains(raw, muted.Render(menuQuit)) {
		t.Errorf("the menu is not muted while up runs: %q", raw)
	}
	s.press(key('q'))
	nextOf[tea.QuitMsg](s)
	if !s.quit {
		t.Error("q does not quit")
	}
}

// R7: q, Q, Esc and Ctrl-C quit without entering.
func TestScreenQuit(t *testing.T) {
	for _, k := range []tea.KeyPressMsg{key('q'), key('Q'), {Code: tea.KeyEscape}, ctrlC} {
		s := newScreen(t)
		nextOf[statusMsg](s)
		s.press(k)
		nextOf[tea.QuitMsg](s)
		if !s.quit || s.model().enter {
			t.Errorf("%s: quit %v, enter %v", k.String(), s.quit, s.model().enter)
		}
	}
}

// R7: r asks again at once, but not while a query runs.
func TestScreenRefreshKey(t *testing.T) {
	s := newScreen(t)
	if s.press(key('r')) {
		t.Error("r queries while a query runs")
	}
	nextOf[statusMsg](s)
	s.press(key('r'))
	nextOf[statusMsg](s)
	s.wantRequests("status", "status")
}

// R7: another key shows the hint and sends nothing; the key is not shown.
func TestScreenOtherKey(t *testing.T) {
	s := newScreen(t)
	nextOf[statusMsg](s)
	if s.press(key('x')) {
		t.Error("x started a command")
	}
	got := s.view()
	if !strings.HasSuffix(got, "\n"+upRows+"\n\n"+keysHint+"\n"+menuHint) || strings.Contains(got, "x") {
		t.Errorf("screen\n%s", got)
	}
	s.press(key('r'))
	if strings.Contains(s.view(), keysHint) {
		t.Errorf("hint stays:\n%s", s.view())
	}
	nextOf[statusMsg](s)
	s.wantRequests("status", "status")
}

// syncBuffer is a bytes.Buffer that the program and the test share.
type syncBuffer struct {
	mu  sync.Mutex
	buf strings.Builder
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// R7: Run, the whole program: Enter once the status shows ends it with
// that status; q ends it without.
func TestRun(t *testing.T) {
	for name, tc := range map[string]struct {
		key   string
		enter bool
	}{"enter": {"\r", true}, "q": {"q", false}} {
		t.Run(name, func(t *testing.T) {
			d := &daemon{statuses: []control.StatusData{upStatus()}, answers: map[string]codes.Code{}, silent: map[string]bool{}, held: map[string]chan struct{}{}}
			deps := Deps{Control: &fake.ControlDialer{Handler: d.handle}, Clock: fake.NewClock(fxNow), Location: fxZone, Version: "1.2.3",
				options: []tea.ProgramOption{tea.WithWindowSize(100, 30)}}
			in, keys := io.Pipe()
			var out syncBuffer
			go func() {
				deadline := time.Now().Add(10 * time.Second)
				for !strings.Contains(out.String(), "已连接") {
					if time.Now().After(deadline) {
						t.Error("the status never showed")
						break
					}
					time.Sleep(time.Millisecond)
				}
				_, _ = io.WriteString(keys, tc.key)
			}()
			type result struct {
				s     control.StatusData
				enter bool
				err   error
			}
			done := make(chan result, 1)
			go func() {
				s, enter, err := deps.Run(in, &out)
				done <- result{s, enter, err}
			}()
			select {
			case r := <-done:
				if r.err != nil || r.enter != tc.enter || (tc.enter && (r.s.VMHostname == nil || *r.s.VMHostname != "oci-hub-alice")) {
					t.Errorf("enter %v, err %v, status %+v", r.enter, r.err, r.s)
				}
			case <-time.After(20 * time.Second):
				t.Fatalf("Run did not end; output %q", out.String())
			}
			_ = keys.Close()
		})
	}
}

// R7: once Run has ended with Enter, nothing of the program reads the
// input any more: what is typed after it is there for mosh. The input is a
// pipe of the system, as os.Stdin is a file in production.
func TestRunHandsBackInput(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the screen does not run on Windows yet")
	}
	d := &daemon{statuses: []control.StatusData{upStatus()}, answers: map[string]codes.Code{}, silent: map[string]bool{}, held: map[string]chan struct{}{}}
	deps := Deps{Control: &fake.ControlDialer{Handler: d.handle}, Clock: fake.NewClock(fxNow), Location: fxZone, Version: "1.2.3",
		options: []tea.ProgramOption{tea.WithWindowSize(100, 30)}}
	in, keys, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	defer keys.Close()
	var out syncBuffer
	go func() {
		deadline := time.Now().Add(10 * time.Second)
		for !strings.Contains(out.String(), "已连接") {
			if time.Now().After(deadline) {
				t.Error("the status never showed")
				break
			}
			time.Sleep(time.Millisecond)
		}
		_, _ = keys.WriteString("\r")
	}()
	done := make(chan bool, 1)
	go func() {
		_, enter, err := deps.Run(in, &out)
		if err != nil {
			t.Error(err)
		}
		done <- enter
	}()
	select {
	case enter := <-done:
		if !enter {
			t.Fatal("Run did not end with Enter")
		}
	case <-time.After(20 * time.Second):
		t.Fatalf("Run did not end; output %q", out.String())
	}

	if _, err := keys.WriteString("after enter"); err != nil {
		t.Fatal(err)
	}
	if err := in.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 0, 16)
	buf := make([]byte, 16)
	for len(got) < len("after enter") {
		n, err := in.Read(buf)
		got = append(got, buf[:n]...)
		if err != nil {
			break
		}
	}
	if string(got) != "after enter" {
		t.Errorf("read %q after Run, want %q", got, "after enter")
	}
}

// R7: before the first answer the screen says that it reads the status,
// not an error.
func TestScreenLoading(t *testing.T) {
	held := make(chan struct{})
	s := newScreenWith(t, func(s *screen) { s.daemon.held[control.CmdStatus] = held })
	got := s.view()
	if !strings.HasPrefix(got, "remotecc 1.2.3\n● 正在读取连接状态……\n") || strings.Contains(got, "（") {
		t.Errorf("screen\n%s", got)
	}
	close(held)
	nextOf[statusMsg](s)
	if !strings.Contains(s.view(), "已连接") {
		t.Errorf("screen\n%s", s.view())
	}
}

// R11: the answer of a query that ran before an action is dropped, whatever
// the order of the answers: the screen shows the status after the action.
func TestScreenDropsEarlierStatus(t *testing.T) {
	down := upStatus()
	down.Tunnel, down.Route, down.LastHandshake = control.TunnelStateDown, nil, nil
	s := newScreen(t, upStatus(), upStatus(), down)
	nextOf[statusMsg](s)
	held := make(chan struct{})
	s.hold(control.CmdStatus, held)
	s.tick(refreshInterval)
	nextOf[tickMsg](s) // a query, held
	s.waitRequests(2)
	s.press(key('d'))
	nextOf[actionMsg](s) // and another, held
	s.waitRequests(4)
	close(held)
	nextOf[statusMsg](s)
	nextOf[statusMsg](s)
	s.wantRequests("status", "status", "down", "status")
	if got := s.view(); !strings.Contains(got, "\n● 已断开 最近握手 ") || s.model().querying {
		t.Errorf("querying %v, screen\n%s", s.model().querying, got)
	}
}

// ---- route switch (R9) ----

// onRoute is upStatus on route, with the handshake at handshake (nil for
// none).
func onRoute(route string, handshake *string) control.StatusData {
	s := upStatus()
	s.Route, s.LastHandshake = &route, handshake
	return s
}

// at is the time fxNow+d as the daemon spells it.
func at(d time.Duration) *string { return ptr(fxNow.Add(d).Format(time.RFC3339)) }

// routeTo is the request of route name.
func routeTo(name string) string { return `route {"name":"` + name + `"}` }

// R9: s opens the list of the routes of the status, the current one marked,
// and closes it; another action key closes it too. Nothing is sent.
func TestScreenRouteList(t *testing.T) {
	s := newScreen(t)
	nextOf[statusMsg](s)
	if s.press(key('s')) {
		t.Error("s sent something")
	}
	if got := s.view(); !strings.HasSuffix(got, "\n\n▸ 1 加速（当前）\n2 普通\n\n"+listHint) {
		t.Errorf("screen\n%s", got)
	}
	s.press(key('S'))
	if got := s.view(); strings.Contains(got, "1 加速") || s.model().listing {
		t.Errorf("s does not close the list:\n%s", got)
	}
	s.press(key('s'))
	s.press(key('r'))
	nextOf[statusMsg](s)
	if s.model().listing {
		t.Error("r leaves the list open")
	}
	s.wantRequests("status", "status")

	// A digit without the list, or beyond it: the hints, nothing sent.
	if s.press(key('1')) || s.model().note != keysHint {
		t.Errorf("1 without the list: note %q", s.model().note)
	}
	s.press(key('s'))
	if s.press(key('3')) || s.model().note != listHint || !s.model().listing {
		t.Errorf("3 of 2 routes: note %q", s.model().note)
	}
	s.wantRequests("status", "status")
}

// R9: without a status, or one without routes, s asks to refresh and sends
// nothing.
func TestScreenRouteListWithoutRoutes(t *testing.T) {
	old := upStatus()
	old.Routes = nil // a daemon before 2.5, or no device read
	for name, edit := range map[string]func(*screen){
		"failed":    func(s *screen) { s.mute(control.CmdStatus) },
		"no routes": func(s *screen) { s.daemon.statuses = []control.StatusData{old} },
	} {
		s := newScreenWith(t, edit)
		nextOf[statusMsg](s)
		if s.press(key('s')) || s.model().listing {
			t.Errorf("%s: s opened the list or sent something", name)
		}
		if got := s.view(); !strings.HasSuffix(got, "\n"+needRoutes+"\n"+menuHint) {
			t.Errorf("%s: screen\n%s", name, got)
		}
		s.wantRequests("status")
	}
}

// R9: a status without routes, here from the refresh, closes the open
// list; s then asks to refresh, also when it was open.
func TestScreenRouteListLosesRoutes(t *testing.T) {
	old := upStatus()
	old.Routes = nil
	for name, edit := range map[string]func(*screen){
		"failed": func(s *screen) { s.mute(control.CmdStatus) },
		"no routes": func(s *screen) {
			s.daemon.mu.Lock()
			defer s.daemon.mu.Unlock()
			s.daemon.statuses = []control.StatusData{old}
		},
	} {
		s := newScreen(t)
		nextOf[statusMsg](s)
		s.press(key('s'))
		edit(s)
		s.tick(refreshInterval)
		nextOf[tickMsg](s)
		nextOf[statusMsg](s)
		if got := s.view(); s.model().listing || strings.Contains(got, "1 加速") {
			t.Errorf("%s: the list stays:\n%s", name, got)
		}
		if s.press(key('2')) || s.model().note != keysHint {
			t.Errorf("%s: 2 after the list closed: note %q", name, s.model().note)
		}
		if s.press(key('s')) || s.model().listing || s.model().note != needRoutes {
			t.Errorf("%s: s: list %v, note %q", name, s.model().listing, s.model().note)
		}
		s.wantRequests("status", "status")
	}
}

// R9: s on a list that is open with no routes any more closes it with the
// note.
func TestScreenRouteCloseWithoutRoutes(t *testing.T) {
	s := newScreen(t)
	nextOf[statusMsg](s)
	s.press(key('s'))
	m := s.model()
	m.status = &control.StatusData{Version: "1.2.3", Tunnel: control.TunnelStateDown}
	s.m = m
	if s.press(key('s')) || s.model().listing || s.model().note != needRoutes {
		t.Errorf("list %v, note %q", s.model().listing, s.model().note)
	}
}

// R9: a digit sends route with that route, closes the list, shows that it
// waits, then the copy of the answer without a next step for ROUTE_CHANGED.
func TestScreenRoutePick(t *testing.T) {
	s := newScreen(t, upStatus(), onRoute("普通", at(-35*time.Second)))
	nextOf[statusMsg](s)
	held := make(chan struct{})
	s.hold(control.CmdRoute, held)
	s.answer(control.CmdRoute, codes.RouteChanged) // before the command can reach the daemon
	s.press(key('s'))
	s.press(key('2'))
	got := s.view()
	if !strings.HasSuffix(got, "\n\n"+waitingRoute+"\n\n"+s.menu()) || strings.Contains(got, "1 加速") || strings.Contains(got, listHint) {
		t.Errorf("screen\n%s", got)
	}
	close(held)
	nextOf[actionMsg](s)
	nextOf[statusMsg](s)
	s.wantRequests("status", routeTo("普通"), "status")
	got = s.view()
	if !strings.Contains(s.raw(), accent.Render("普通")) || !strings.HasSuffix(got, "\n\n换线路：线路已切换（ROUTE_CHANGED）\n\n"+s.menu()) {
		t.Errorf("screen\n%s", got)
	}
	if s.model().watch == nil {
		t.Error("no watch after a switch on a tunnel that was up")
	}
}

// R9: a failure of the daemon shows its label, code and next step, and
// starts no watch.
func TestScreenRouteFailure(t *testing.T) {
	for _, c := range []codes.Code{codes.RouteApplyFailed, codes.CommandRejected} {
		s := newScreen(t)
		nextOf[statusMsg](s)
		s.answer(control.CmdRoute, c)
		s.press(key('s'))
		s.press(key('2'))
		nextOf[actionMsg](s)
		nextOf[statusMsg](s)
		e, _ := codes.Lookup(c)
		if got := s.view(); !strings.Contains(got, "\n换线路："+e.Label+"（"+string(c)+"）\n"+e.NextStep+"\n") {
			t.Errorf("%s: screen\n%s", c, got)
		}
		if s.model().watch != nil {
			t.Errorf("%s: a watch", c)
		}
	}
}

// R9: a daemon that cannot be reached, or that does not answer, as for the
// other actions.
func TestScreenRouteWithoutDaemon(t *testing.T) {
	s := newScreen(t)
	nextOf[statusMsg](s)
	s.dialer.Handler, s.dialer.Err = nil, fmt.Errorf("dial: %w", port.ErrNoEndpoint)
	s.press(key('s'))
	s.press(key('2'))
	nextOf[actionMsg](s)
	nextOf[statusMsg](s)
	got := s.view()
	if !strings.Contains(got, "\n换线路：守护进程未运行（DAEMON_NOT_RUNNING）\n") || s.model().watch != nil {
		t.Errorf("screen\n%s", got)
	}
	wantRecovery(t, got)

	s = newScreenWith(t, func(s *screen) {
		s.actionTimeout = unanswered
		s.daemon.silent[control.CmdRoute] = true
	})
	nextOf[statusMsg](s)
	s.press(key('s'))
	s.press(key('2'))
	nextOf[actionMsg](s)
	nextOf[statusMsg](s)
	if got := s.view(); !strings.Contains(got, "\n换线路："+outcomeUnknown+"\n") || s.model().watch != nil {
		t.Errorf("screen\n%s", got)
	}

	// The connection of route gets no Hello: the command is not sent.
	held := make(chan struct{})
	defer close(held)
	s = newScreenWith(t, func(s *screen) {
		s.actionTimeout = unanswered
		var n atomic.Int32
		s.dialer.Handler = func(conn net.Conn) {
			if n.Add(1) != 2 {
				s.daemon.handle(conn)
				return
			}
			defer conn.Close()
			<-held
		}
	})
	nextOf[statusMsg](s)
	s.press(key('s'))
	s.press(key('2'))
	if msg := nextOf[actionMsg](s); !msg.late || msg.sent {
		t.Errorf("%+v", msg)
	}
	nextOf[statusMsg](s)
	if got := s.view(); !strings.Contains(got, "\n换线路："+notSent+"\n") || s.model().watch != nil {
		t.Errorf("screen\n%s", got)
	}
}

// R9: a switch while the tunnel is not up says that the route is used with
// the next connection, and starts no watch.
func TestScreenRouteNotUp(t *testing.T) {
	for _, tunnel := range []control.TunnelState{control.TunnelStateDown, control.TunnelStateConnecting} {
		st := upStatus()
		st.Tunnel, st.Route, st.LastHandshake = tunnel, nil, nil
		s := newScreen(t, st)
		nextOf[statusMsg](s)
		s.answer(control.CmdRoute, codes.RouteChanged)
		s.press(key('s'))
		s.press(key('2'))
		nextOf[actionMsg](s)
		nextOf[statusMsg](s)
		if got := s.view(); !strings.HasSuffix(got, "\n换线路：线路已切换（ROUTE_CHANGED）\n已选“普通”：隧道现在没有连接，下次连接时使用这条线路。\n\n"+s.menu()) {
			t.Errorf("%s: screen\n%s", tunnel, got)
		}
		if s.model().watch != nil {
			t.Errorf("%s: a watch", tunnel)
		}
	}
}

// switched is a screen whose tunnel, up on 加速, was switched to 普通 at
// fxNow, with the status after it (on 普通, the old handshake) taken. The
// daemon answers the statuses later in turn.
func switched(t *testing.T, later ...control.StatusData) *screen {
	t.Helper()
	return switchedTo(t, "普通", later...)
}

// switchedTo is switched to route, 加速 or 普通, from the other one.
func switchedTo(t *testing.T, route string, later ...control.StatusData) *screen {
	t.Helper()
	from, pick := "加速", '2'
	if route == "加速" {
		from, pick = "普通", '1'
	}
	statuses := append([]control.StatusData{onRoute(from, at(-35*time.Second)), onRoute(route, at(-35*time.Second))}, later...)
	s := newScreen(t, statuses...)
	nextOf[statusMsg](s)
	s.answer(control.CmdRoute, codes.RouteChanged)
	s.press(key('s'))
	s.press(key(pick))
	nextOf[actionMsg](s)
	nextOf[statusMsg](s)
	return s
}

// at29 lets the refresh ask at fxNow+29 s, one second before the watch
// ends, and takes its answer.
func (s *screen) at29() {
	s.t.Helper()
	s.advance(29*time.Second, 2) // the refresh and the watch
	nextOf[tickMsg](s)
	nextOf[statusMsg](s)
}

// at30 lets the watch end at fxNow+30 s.
func (s *screen) at30() {
	s.t.Helper()
	s.advance(time.Second, 2) // the new refresh and the watch
	nextOf[watchMsg](s)
}

// wantPrompt checks whether the screen shows, after the switch of
// switched, the neutral line about 普通 and offers to switch back to 加速.
func (s *screen) wantPrompt(want bool) {
	s.t.Helper()
	s.wantOffer(noHandshakeText("普通"), "加速", want)
}

// wantOffer checks whether the screen shows line, that no handshake
// followed the switch, and offers to switch back to back; and that it shows
// no other such line.
func (s *screen) wantOffer(line, back string, want bool) {
	s.t.Helper()
	got := s.view()
	shown := strings.Contains(got, "\n"+line+"\n按 b 切回“"+back+"”。\n\n▸ 切回“"+back+"” b\n") && strings.HasSuffix(got, s.menu())
	other := line != prompt && strings.Contains(got, prompt) || line == prompt && strings.Contains(got, "还没有握手")
	if shown != want || other || !want && (strings.Contains(got, prompt) || strings.Contains(got, "还没有握手") || strings.Contains(got, "切回“")) {
		s.t.Errorf("offer %v, want %v:\n%s", shown, want, got)
	}
}

// R9: after a switch to 普通 without a handshake later than the answer, the
// neutral line and b show once 30 s have passed and the status asked then
// has none either, not before; a handshake in the second before the answer
// is not later. The text of FR-21 does not show.
func TestScreenRouteWatchPrompts(t *testing.T) {
	for name, handshake := range map[string]*string{"old handshake": at(-35 * time.Second), "handshake a second before the answer": at(-time.Second), "none": nil} {
		t.Run(name, func(t *testing.T) {
			s := switched(t, onRoute("普通", handshake), onRoute("普通", handshake))
			s.at29()
			s.wantPrompt(false)
			s.at30()
			if m := s.model(); m.watch == nil || !m.watch.due || !m.querying {
				t.Errorf("the end of the watch does not ask: %+v", m.watch)
			}
			nextOf[statusMsg](s)
			s.wantRequests("status", routeTo("普通"), "status", "status", "status")
			s.wantPrompt(true)
			if got := s.view(); !strings.Contains(got, "\n换线路：线路已切换（ROUTE_CHANGED）\n\n换到“普通”后 30 秒内还没有握手。\n按 b 切回“加速”。\n") {
				t.Errorf("screen\n%s", got)
			}
		})
	}
}

// R9: after a switch to 加速 without a later handshake, the prompt of FR-21
// shows at 30 s, not before, with b back to 普通; b sends route 普通.
func TestScreenRouteWatchPromptsAccelerated(t *testing.T) {
	old := onRoute("加速", at(-35*time.Second))
	s := switchedTo(t, "加速", old, old, onRoute("普通", at(-35*time.Second)))
	s.at29()
	s.wantOffer(prompt, "普通", false)
	s.at30()
	nextOf[statusMsg](s)
	s.wantOffer(prompt, "普通", true)
	if got := s.view(); !strings.Contains(got, "\n换线路：线路已切换（ROUTE_CHANGED）\n\n加速线路需要在个人页确认网络已接入\n按 b 切回“普通”。\n") {
		t.Errorf("screen\n%s", got)
	}
	s.press(key('b'))
	nextOf[actionMsg](s)
	nextOf[statusMsg](s)
	s.wantRequests("status", routeTo("加速"), "status", "status", "status", routeTo("普通"), "status")
	s.wantOffer(prompt, "普通", false)
}

// R9: a status query that fails when the watch ends still prompts.
func TestScreenRouteWatchQueryFails(t *testing.T) {
	s := switched(t, onRoute("普通", nil))
	s.at29()
	s.mute(control.CmdStatus)
	s.at30()
	nextOf[statusMsg](s)
	s.wantPrompt(true)
	if got := s.view(); !strings.Contains(got, "守护进程未运行（DAEMON_NOT_RUNNING）") {
		t.Errorf("screen\n%s", got)
	}
}

// R9: a status within the 30 s with a handshake later than the answer ends
// the watch: no prompt, and its end asks nothing. The handshake has whole
// seconds: one in the second of the answer counts.
func TestScreenRouteWatchHandshake(t *testing.T) {
	for _, route := range []string{"普通", "加速"} {
		for name, handshake := range map[string]*string{"a second later": at(time.Second), "in the second of the answer": at(0)} {
			t.Run(route+", "+name, func(t *testing.T) {
				s := switchedTo(t, route, onRoute(route, handshake))
				s.at29()
				if s.model().watch != nil {
					t.Error("the watch goes on after a later handshake")
				}
				s.at30() // the timer of the watch that has ended
				s.wantPrompt(false)
				s.wantRequests("status", routeTo(route), "status", "status")
				if s.model().querying {
					t.Error("the end of a watch that has ended asks")
				}
			})
		}
	}
}

// R9: an answer within a second counts a handshake of that second, which
// the daemon gives without the fraction, and not one of the second before.
func TestFollowSecond(t *testing.T) {
	answer := fxNow.Add(900 * time.Millisecond)
	for handshake, ends := range map[*string]bool{at(0): true, at(time.Second): true, at(-time.Second): false, nil: false} {
		st := onRoute("普通", handshake)
		m := model{status: &st, watch: &watch{id: 1, route: "普通", previous: "加速", at: answer}}
		m.follow()
		if (m.watch == nil) != ends {
			t.Errorf("handshake %v: watch %+v", *ptrOr(handshake), m.watch)
		}
	}
}

func ptrOr(s *string) *string {
	if s == nil {
		return ptr("none")
	}
	return s
}

// prompted is switched with the prompt showing at fxNow+30 s; the daemon
// answers the statuses later after that.
func prompted(t *testing.T, later ...control.StatusData) *screen {
	t.Helper()
	old := onRoute("普通", at(-35*time.Second))
	s := switched(t, append([]control.StatusData{old, old}, later...)...)
	s.at29()
	s.at30()
	nextOf[statusMsg](s)
	s.wantPrompt(true)
	return s
}

// R9: a handshake later than the answer, after the prompt, takes the
// prompt and b away; b then gets the hint and sends nothing.
func TestScreenRoutePromptThenHandshake(t *testing.T) {
	s := prompted(t, onRoute("普通", at(31*time.Second)))
	s.tick(4 * time.Second) // the refresh at fxNow+34 s
	nextOf[tickMsg](s)
	nextOf[statusMsg](s)
	s.wantPrompt(false)
	if s.press(key('b')) || s.model().note != keysHint {
		t.Errorf("b without the prompt: note %q", s.model().note)
	}
	s.wantRequests("status", routeTo("普通"), "status", "status", "status", "status")
}

// R9: b switches back to the route before the switch, with the same
// command; the prompt goes, and no new watch starts.
func TestScreenRouteSwitchBack(t *testing.T) {
	s := prompted(t, upStatus())
	held := make(chan struct{})
	s.hold(control.CmdRoute, held)
	s.press(key('b'))
	if got := s.view(); !strings.HasSuffix(got, "\n\n"+waitingBack+"\n\n"+s.menu()) || strings.Contains(got, "还没有握手") || strings.Contains(got, "切回“") {
		t.Errorf("screen\n%s", got)
	}
	close(held)
	nextOf[actionMsg](s)
	nextOf[statusMsg](s)
	s.wantRequests("status", routeTo("普通"), "status", "status", "status", routeTo("加速"), "status")
	got := s.view()
	if !strings.HasSuffix(got, "\n\n切回：线路已切换（ROUTE_CHANGED）\n\n"+upMenu) || !strings.Contains(s.raw(), accent.Render("加速")) {
		t.Errorf("screen\n%s", got)
	}
	if s.model().watch != nil {
		t.Error("b started a watch")
	}
}

// R9: the current route is sent all the same, without a watch; d or a new
// pick ends the watch, and the end of an ended watch is dropped.
func TestScreenRouteSameAndOthers(t *testing.T) {
	s := newScreen(t)
	nextOf[statusMsg](s)
	s.answer(control.CmdRoute, codes.RouteChanged)
	s.press(key('s'))
	s.press(key('1'))
	nextOf[actionMsg](s)
	nextOf[statusMsg](s)
	s.wantRequests("status", routeTo("加速"), "status")
	if s.model().watch != nil {
		t.Error("a watch for the current route")
	}

	// d ends the watch.
	s = switched(t)
	s.press(key('d'))
	if s.model().watch != nil {
		t.Error("d leaves the watch")
	}
	nextOf[actionMsg](s)
	nextOf[statusMsg](s)
	if _, cmd := s.m.Update(watchMsg{id: 1}); cmd != nil {
		t.Error("the end of the watch d ended asks")
	}

	// A new pick replaces the watch; the end of the old one is dropped.
	s = switched(t, onRoute("普通", at(-35*time.Second)))
	s.press(key('s'))
	s.press(key('1'))
	nextOf[actionMsg](s)
	nextOf[statusMsg](s)
	s.wantRequests("status", routeTo("普通"), "status", routeTo("加速"), "status")
	w := s.model().watch
	if w == nil || w.id != 2 || w.previous != "普通" {
		t.Fatalf("watch %+v", w)
	}
	if m, cmd := s.m.Update(watchMsg{id: 1}); cmd != nil || m.(model).watch.due {
		t.Error("the end of the old watch counts")
	}
}

// R7: the size of the window and the colours of the terminal reach the
// screen: no line wider than the window, the menu and its hint last in a short
// one, and the current route marked with text without colours.
func TestScreenWindowAndColours(t *testing.T) {
	s := newScreen(t)
	nextOf[statusMsg](s)
	s.update(tea.WindowSizeMsg{Width: 36, Height: 12})
	if m := s.model(); m.width != 36 || m.height != 12 {
		t.Fatalf("size %dx%d", m.width, m.height)
	}
	lines := strings.Split(s.raw(), "\n")
	if len(lines) > 12 {
		t.Errorf("%d lines in a window of 12:\n%s", len(lines), stripSGR(s.raw()))
	}
	for _, l := range lines {
		if lipgloss.Width(l) > 36 {
			t.Errorf("line of %d cells: %q", lipgloss.Width(l), stripSGR(l))
		}
	}
	v := s.model().view()
	bottom := slices.Concat(menuLines(v), []string{""}, under(muted.Render(menuHint), 36))
	if got := strings.Join(lines[len(lines)-len(bottom):], "\n"); got != strings.Join(bottom, "\n") {
		t.Errorf("menu and hint not last:\n%s", stripSGR(s.raw()))
	}
	if s.model().colorless || strings.Contains(s.view(), current) {
		t.Errorf("colourless before the profile:\n%s", s.view())
	}

	s.update(tea.WindowSizeMsg{Width: 100, Height: 40})
	var profile tea.ColorProfileMsg
	profile.Profile = 2 // ASCII, as with NO_COLOR
	s.update(profile)
	if !s.model().colorless || !strings.Contains(s.view(), "加速"+current+" · 普通") {
		t.Errorf("ASCII: colourless %v:\n%s", s.model().colorless, s.view())
	}
	profile.Profile = 3 // ANSI
	s.update(profile)
	if s.model().colorless || strings.Contains(s.view(), current) {
		t.Errorf("ANSI: colourless %v:\n%s", s.model().colorless, s.view())
	}
}

// colourSGR matches the parameters of an SGR sequence.
var colourSGR = regexp.MustCompile(`\x1b\[([0-9;:]*)m`)

// hasColour reports whether out sets a colour, foreground or background.
func hasColour(out string) bool {
	for _, m := range colourSGR.FindAllStringSubmatch(out, -1) {
		for _, p := range strings.FieldsFunc(m[1], func(r rune) bool { return r == ';' || r == ':' }) {
			var n int
			if _, err := fmt.Sscan(p, &n); err != nil {
				continue
			}
			if n >= 30 && n <= 38 || n >= 40 && n <= 48 || n >= 90 && n <= 97 || n >= 100 && n <= 107 {
				return true
			}
		}
	}
	return false
}

// R7: the whole program on a terminal with colours and with NO_COLOR: the
// colours show only without NO_COLOR, the frame, the menu and the current
// route show with both.
func TestRunColours(t *testing.T) {
	for name, noColor := range map[string]bool{"colours": false, "NO_COLOR": true} {
		t.Run(name, func(t *testing.T) {
			env := []string{"TERM=xterm-256color", "TTY_FORCE=1"}
			if noColor {
				env = append(env, "NO_COLOR=1")
			}
			d := &daemon{statuses: []control.StatusData{upStatus()}, answers: map[string]codes.Code{}, silent: map[string]bool{}, held: map[string]chan struct{}{}}
			deps := Deps{Control: &fake.ControlDialer{Handler: d.handle}, Clock: fake.NewClock(fxNow), Location: fxZone, Version: "1.2.3",
				options: []tea.ProgramOption{tea.WithWindowSize(100, 30), tea.WithEnvironment(env)}}
			in, keys := io.Pipe()
			defer keys.Close()
			var out syncBuffer
			// The status shows, and with NO_COLOR the route marked with text.
			ready := func(s string) bool {
				return strings.Contains(s, "已连接") && strings.Contains(s, "退出") && (!noColor || strings.Contains(s, current))
			}
			go func() {
				deadline := time.Now().Add(10 * time.Second)
				for !ready(out.String()) {
					if time.Now().After(deadline) {
						t.Error("the status never showed")
						break
					}
					time.Sleep(time.Millisecond)
				}
				_, _ = io.WriteString(keys, "q")
			}()
			done := make(chan error, 1)
			go func() {
				_, _, err := deps.Run(in, &out)
				done <- err
			}()
			select {
			case err := <-done:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(20 * time.Second):
				t.Fatalf("Run did not end; output %q", out.String())
			}
			got := out.String()
			if hasColour(got) == noColor {
				t.Errorf("colour %v with NO_COLOR %v: %q", hasColour(got), noColor, got)
			}
			for _, want := range []string{"╭─", "remotecc", "╰", "●", marker, "进入工作区", "退出", "回车", "↑↓ 选择"} {
				if !strings.Contains(got, want) {
					t.Errorf("no %q in %q", want, got)
				}
			}
			if strings.Contains(got, current) != noColor {
				t.Errorf("route marked %v with NO_COLOR %v: %q", strings.Contains(got, current), noColor, got)
			}
		})
	}
}

// ---- the menu (R11, scope addition of 2.8) ----

var (
	upKey   = tea.KeyPressMsg{Code: tea.KeyUp}
	downKey = tea.KeyPressMsg{Code: tea.KeyDown}
	escKey  = tea.KeyPressMsg{Code: tea.KeyEscape}
)

// imeKey is a key whose input method produced text, with its key on a
// PC-101 layout as base.
func imeKey(text string, base rune) tea.KeyPressMsg {
	return tea.KeyPressMsg{Code: []rune(text)[0], BaseCode: base, Text: text}
}

// wantSelected checks the identity of the selected item of the menu.
func (s *screen) wantSelected(want string) {
	s.t.Helper()
	if got := s.model().sel; got != want {
		s.t.Errorf("selected %q, want %q:\n%s", got, want, s.view())
	}
}

// R11: ↓ ↓ ↓ Enter on a connected screen selects 打开工作区桌面, 换线路, then
// 断开连接, and sends down as d does; ↑ at the first and ↓ at the last item stay; k and j
// move too, also by their base code under an input method; Enter on 退出
// quits without entering.
func TestScreenArrows(t *testing.T) {
	s := newScreen(t)
	nextOf[statusMsg](s)
	if s.press(upKey) {
		t.Error("up started a command")
	}
	s.wantSelected(itemEnter)
	s.press(downKey)
	s.wantSelected(itemDesktop)
	s.press(downKey)
	s.wantSelected(itemRoute)
	s.press(downKey)
	s.wantSelected(itemConnect)
	if got := s.view(); !strings.Contains(got, "\n进入工作区 回车\n打开工作区桌面 o\n换线路 加速 → 普通 s\n▸ 断开连接 d\n") {
		t.Errorf("screen\n%s", got)
	}
	held := make(chan struct{})
	s.hold(control.CmdDown, held)
	s.press(enterKey)
	if m := s.model(); m.waiting != waitingDown || m.enter {
		t.Errorf("Enter on 断开连接: waiting %q, enter %v", m.waiting, m.enter)
	}
	close(held)
	nextOf[actionMsg](s)
	nextOf[statusMsg](s)
	s.wantRequests("status", "down", "status")
	s.wantSelected(itemConnect)

	for range 5 {
		s.press(downKey)
	}
	s.wantSelected(itemQuit)
	s.press(imeKey("看", 'k'))
	s.wantSelected(itemAuto)
	s.press(key('j'))
	s.wantSelected(itemQuit)
	if s.model().note != "" {
		t.Errorf("note %q after k or j", s.model().note)
	}
	s.press(enterKey)
	nextOf[tea.QuitMsg](s)
	if !s.quit || s.model().enter {
		t.Errorf("Enter on 退出: quit %v, enter %v", s.quit, s.model().enter)
	}
}

// R11: Enter on each item runs the action of its key: 换线路 opens the
// list, 关闭自动检查更新 sends set-auto-check off, 切回 (see
// TestScreenSwitchBackItem) switches back; Enter with nothing moved enters.
func TestScreenEnterItems(t *testing.T) {
	s := newScreen(t)
	nextOf[statusMsg](s)
	s.press(downKey)
	s.press(downKey)
	if s.press(enterKey) || !s.model().listing {
		t.Errorf("Enter on 换线路: list %v", s.model().listing)
	}
	s.press(escKey)
	s.press(downKey)
	s.press(downKey)
	s.wantSelected(itemAuto)
	s.press(enterKey)
	nextOf[actionMsg](s)
	nextOf[statusMsg](s)
	s.wantRequests("status", `set-auto-check {"state":"off"}`, "status")
	if got := s.view(); !strings.Contains(got, "\n自动检查更新：成功（OK）\n") {
		t.Errorf("screen\n%s", got)
	}
}

// R11: without a status the menu is 连接 and 退出 with nothing selected;
// Enter asks again as before; ↓ selects the first item and ↑ the last.
func TestScreenMenuWithoutStatus(t *testing.T) {
	unreachable := func(s *screen) { s.dialer.Handler, s.dialer.Err = nil, fmt.Errorf("dial: %w", port.ErrNoEndpoint) }
	s := newScreenWith(t, unreachable)
	nextOf[statusMsg](s)
	if got := s.view(); !strings.HasSuffix(got, "\n\n连接 c\n退出 q\n\n"+menuHint) {
		t.Errorf("screen\n%s", got)
	}
	s.press(downKey)
	s.wantSelected(itemConnect)
	if got := s.view(); !strings.HasSuffix(got, "\n\n▸ 连接 c\n退出 q\n\n"+menuHint) {
		t.Errorf("screen\n%s", got)
	}
	s.press(enterKey)
	if s.model().waiting != waitingUp {
		t.Errorf("Enter on 连接: waiting %q", s.model().waiting)
	}
	nextOf[actionMsg](s)
	nextOf[statusMsg](s)
	if got := s.view(); !strings.Contains(got, "\n连接：守护进程未运行（DAEMON_NOT_RUNNING）\n") {
		t.Errorf("screen\n%s", got)
	}

	s = newScreenWith(t, unreachable)
	nextOf[statusMsg](s)
	s.press(upKey)
	s.wantSelected(itemQuit)
	s.press(enterKey)
	nextOf[tea.QuitMsg](s)
	if !s.quit || s.model().enter {
		t.Errorf("Enter on 退出: quit %v, enter %v", s.quit, s.model().enter)
	}
}

// R11: the menu follows the status: 断开连接 becomes 连接, 关闭 becomes 打开
// on the same selected item; an item that goes hands the selection to the
// item now at its index, which keeps it when the item comes back.
func TestScreenMenuFollowsState(t *testing.T) {
	downOff := upStatus()
	downOff.Tunnel, downOff.LastHandshake, downOff.AutoCheck = control.TunnelStateDown, nil, false
	noRoutes := upStatus()
	noRoutes.Tunnel, noRoutes.Routes = control.TunnelStateDown, nil
	s := newScreen(t, upStatus(), downOff, downOff, noRoutes, upStatus())
	nextOf[statusMsg](s)
	for range 4 {
		s.press(downKey)
	}
	s.wantSelected(itemAuto)
	s.press(key('r'))
	nextOf[statusMsg](s)
	if got := s.view(); !strings.HasSuffix(got, "\n\n进入工作区 回车\n换线路 加速 → 普通 s\n连接 c\n▸ 打开自动检查更新 a\n退出 q\n\n"+menuHint) {
		t.Errorf("down, auto check off: screen\n%s", got)
	}
	s.wantSelected(itemAuto)
	s.press(upKey)
	s.wantSelected(itemConnect)
	s.press(key('r'))
	nextOf[statusMsg](s)
	s.wantSelected(itemConnect)
	s.press(upKey)
	s.wantSelected(itemRoute)
	s.press(key('r'))
	nextOf[statusMsg](s) // without routes
	s.wantSelected(itemConnect)
	if got := s.view(); !strings.HasSuffix(got, "\n\n进入工作区 回车\n▸ 连接 c\n关闭自动检查更新 a\n退出 q\n\n"+menuHint) {
		t.Errorf("no routes: screen\n%s", got)
	}
	s.press(key('r'))
	nextOf[statusMsg](s) // the routes back
	s.wantSelected(itemConnect)
	if got := s.view(); !strings.Contains(got, "\n换线路 加速 → 普通 s\n▸ 断开连接 d\n") {
		t.Errorf("routes back: screen\n%s", got)
	}
}

// R9: the list of routes moves with the arrows (and k, j) within its
// routes, opens with the cursor on the current route, Enter picks the
// route under the cursor as its digit does, Esc closes it without quitting
// and q quits.
func TestScreenRouteListKeys(t *testing.T) {
	s := newScreen(t, onRoute("普通", at(-35*time.Second)))
	nextOf[statusMsg](s)
	s.press(key('s'))
	if m := s.model(); !m.listing || m.cursor != 1 {
		t.Fatalf("list %v, cursor %d", m.listing, m.cursor)
	}
	for _, step := range []struct {
		k    tea.KeyPressMsg
		want int
	}{{downKey, 1}, {upKey, 0}, {upKey, 0}, {key('j'), 1}, {imeKey("看", 'k'), 0}, {downKey, 1}, {downKey, 1}, {upKey, 0}} {
		if s.press(step.k) {
			t.Errorf("%s started a command", step.k.String())
		}
		if got := s.model().cursor; got != step.want {
			t.Errorf("%s: cursor %d, want %d", step.k.String(), got, step.want)
		}
	}
	if got := s.view(); !strings.HasSuffix(got, "\n\n▸ 1 加速\n2 普通（当前）\n\n"+listHint) {
		t.Errorf("screen\n%s", got)
	}
	s.wantSelected(itemEnter) // the menu keeps its selection

	if s.press(escKey) || s.model().listing || s.quit {
		t.Errorf("Esc: list %v, quit %v", s.model().listing, s.quit)
	}
	if got := s.view(); !strings.HasSuffix(got, "\n\n"+strings.Replace(upRows, "加速 → 普通", "普通 → 加速", 1)+"\n\n"+menuHint) {
		t.Errorf("after Esc: screen\n%s", got)
	}
	s.answer(control.CmdRoute, codes.RouteChanged)
	s.press(key('s'))
	s.press(upKey)
	if !s.press(enterKey) {
		t.Fatal("Enter on the list sent nothing")
	}
	if m := s.model(); m.listing || m.waiting != waitingRoute {
		t.Errorf("list %v, waiting %q", m.listing, m.waiting)
	}
	nextOf[actionMsg](s)
	nextOf[statusMsg](s)
	s.wantRequests("status", routeTo("加速"), "status")

	s = newScreen(t)
	nextOf[statusMsg](s)
	s.press(key('s'))
	s.press(key('q'))
	nextOf[tea.QuitMsg](s)
	if !s.quit || s.model().enter {
		t.Errorf("q on the list: quit %v, enter %v", s.quit, s.model().enter)
	}
}

// R9: the prompt puts 切回“X” first in the menu, selected; Enter sends the
// switch back as b does. When the prompt ends, the item goes and the
// selection moves to the item now at its place.
func TestScreenSwitchBackItem(t *testing.T) {
	s := prompted(t, upStatus())
	s.wantSelected(itemBack)
	s.press(enterKey)
	if m := s.model(); m.waiting != waitingBack || m.enter {
		t.Errorf("Enter on 切回: waiting %q, enter %v", m.waiting, m.enter)
	}
	nextOf[actionMsg](s)
	nextOf[statusMsg](s)
	s.wantRequests("status", routeTo("普通"), "status", "status", "status", routeTo("加速"), "status")
	s.wantSelected(itemEnter)

	s = prompted(t, onRoute("普通", at(31*time.Second)))
	s.press(downKey)
	s.press(upKey)
	s.wantSelected(itemBack)
	s.tick(4 * time.Second)
	nextOf[tickMsg](s)
	nextOf[statusMsg](s)
	s.wantPrompt(false)
	s.wantSelected(itemEnter)
	if got := s.view(); !strings.Contains(got, "\n\n▸ 进入工作区 回车\n") {
		t.Errorf("screen\n%s", got)
	}
}

// ---- the desktop of the workspace (R10) ----

// fxURL is the address of the desktop in upStatus.
const fxURL = "https://" + fxDesktop + "/"

// heldFetcher reads the certificate only once held is closed, or gives up
// when its context is done; started gets a value for each call.
type heldFetcher struct {
	*fake.Fetcher
	started, held chan struct{}
}

func newHeldFetcher() *heldFetcher {
	return &heldFetcher{Fetcher: &fake.Fetcher{Leaves: map[string][]byte{fxDesktop: fxLeaf}}, started: make(chan struct{}, 8), held: make(chan struct{})}
}

func (f *heldFetcher) LeafCertificate(ctx context.Context, hostport string) ([]byte, error) {
	f.started <- struct{}{}
	select {
	case <-f.held:
	case <-ctx.Done():
	}
	return f.Fetcher.LeafCertificate(ctx, hostport)
}

// wantOpened checks the addresses that the browser opened.
func (s *screen) wantOpened(want ...string) {
	s.t.Helper()
	if got := s.browser.Opened; !slices.Equal(got, want) {
		s.t.Errorf("opened %q, want %q", got, want)
	}
}

// needsSSH skips a test in which ssh starts the desktop.
func needsSSH(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("no ssh on Windows")
	}
}

// wantStarted checks how often ssh ran, each time to start the desktop of the
// workspace of upStatus.
func (s *screen) wantStarted(n int) {
	s.t.Helper()
	if got := len(s.procs.Calls); got != n {
		s.t.Errorf("%d starts, want %d", got, n)
	}
	for _, c := range s.procs.Calls {
		if c.Path != verify.SSHPath || c.Args[1] != filepath.Join(stateDirOf("alice"), "ssh_config") ||
			!slices.Equal(c.Args[len(c.Args)-3:len(c.Args)-1], []string{"--", "oci-hub-alice"}) || !strings.HasSuffix(c.Args[len(c.Args)-1], "workspace-desktop start") {
			s.t.Errorf("ran %q %q", c.Path, c.Args)
		}
	}
}

// R10: o, or Enter on the item, checks the certificate, starts the desktop
// and then opens the address of the status; the screen says that the warning
// is expected. The daemon is asked nothing.
func TestScreenDesktop(t *testing.T) {
	needsSSH(t)
	for name, press := range map[string]func(*screen){
		"o":     func(s *screen) { s.press(key('o')) },
		"ime":   func(s *screen) { s.press(imeKey("哦", 'o')) },
		"enter": func(s *screen) { s.press(downKey); s.press(enterKey) },
		"list":  func(s *screen) { s.press(key('s')); s.press(key('o')) },
	} {
		t.Run(name, func(t *testing.T) {
			s := newScreen(t)
			nextOf[statusMsg](s)
			press(s)
			if got := s.view(); !strings.Contains(got, "\n\n正在核对证书……\n\n") || s.model().listing {
				t.Errorf("checking: screen\n%s", got)
			}
			if msg := nextOf[pinMsg](s); msg.pin != verify.PinMatches {
				t.Errorf("%+v", msg)
			}
			if got := s.view(); !strings.Contains(got, "\n\n正在准备工作区桌面……\n\n") {
				t.Errorf("starting: screen\n%s", got)
			}
			s.wantOpened()
			nextOf[startedMsg](s)
			s.wantStarted(1)
			if got := s.view(); !strings.Contains(got, "\n\n"+waitingBrowser+"\n\n") {
				t.Errorf("opening: screen\n%s", got)
			}
			nextOf[openedMsg](s)
			s.wantOpened(fxURL)
			got := s.view()
			if !strings.Contains(got, "\n\n浏览器会警告自签名证书，指纹已核对，可以继续\n\n") || strings.Contains(got, waitingPin) || strings.Contains(got, waitingDesktop) || strings.Contains(got, waitingBrowser) {
				t.Errorf("screen\n%s", got)
			}
			if m := s.model(); m.waiting != "" || m.opening {
				t.Errorf("waiting %q, opening %v", m.waiting, m.opening)
			}
			s.wantRequests("status")
		})
	}
}

// R10: another certificate: nothing opens, and the copy of TLS_PIN_FAILED
// says not to go on.
func TestScreenDesktopPinDiffers(t *testing.T) {
	s := newScreenWith(t, func(s *screen) {
		s.fetcher = &fake.Fetcher{Leaves: map[string][]byte{fxDesktop: []byte("another")}}
	})
	nextOf[statusMsg](s)
	s.press(key('o'))
	nextOf[pinMsg](s)
	s.wantStarted(0)
	s.wantOpened()
	if got := s.view(); !strings.Contains(got, "\n打开工作区桌面：证书指纹不符（TLS_PIN_FAILED）\n") || !strings.Contains(got, "不要打开该地址，不要在浏览器里继续访问") {
		t.Errorf("screen\n%s", got)
	}
	if m := s.model(); m.waiting != "" || m.opening {
		t.Errorf("waiting %q, opening %v", m.waiting, m.opening)
	}
}

// R10: a certificate that cannot be read, or not in time: nothing opens, and
// nothing speaks of a certificate that differs.
func TestScreenDesktopUnreachable(t *testing.T) {
	for name, edit := range map[string]func(*screen){
		"refused": func(s *screen) { s.fetcher = &fake.Fetcher{LeafErr: fmt.Errorf("connection refused")} },
		"too late": func(s *screen) {
			s.fetcher, s.pinTimeout = newHeldFetcher(), 20*time.Millisecond
		},
	} {
		t.Run(name, func(t *testing.T) {
			s := newScreenWith(t, edit)
			nextOf[statusMsg](s)
			s.press(key('o'))
			nextOf[pinMsg](s)
			s.wantStarted(0)
			s.wantOpened()
			if got := s.view(); !strings.Contains(got, "\n\n连不上工作区桌面，没有打开浏览器；请稍后再试。\n\n") || strings.Contains(got, "TLS_PIN_FAILED") {
				t.Errorf("screen\n%s", got)
			}
		})
	}
	if pinTimeout != 5*time.Second {
		t.Errorf("the check may take %v", pinTimeout)
	}
}

// R10: a desktop that does not start, or no answer in time: nothing opens, and
// the screen says where to look. An ssh that fails itself has the copy of its
// result code. Nothing shows that the workspace printed.
func TestScreenDesktopNotStarted(t *testing.T) {
	needsSSH(t)
	exits := func(code int, stderr string) func(*screen) {
		return func(s *screen) {
			s.procs.Handler = func(context.Context, port.Cmd) (port.Result, error) {
				return port.Result{ExitCode: code, Stdout: []byte("ready"), Stderr: []byte(stderr)}, nil
			}
		}
	}
	for name, tc := range map[string]struct {
		edit func(*screen)
		want string
	}{
		"refused":  {exits(1, "Desktop start failed"), desktopNotStarted},
		"ssh":      {exits(255, "Connection to Desktop refused"), "打开工作区桌面：ssh 连接失败（SSH_CONNECTION_FAILED）"},
		"host key": {exits(255, "Host key verification failed. Desktop"), "不要继续连接，不要手动接受新的主机密钥"},
		"no ssh": {func(s *screen) {
			s.procs.Handler = func(context.Context, port.Cmd) (port.Result, error) { return port.Result{}, port.ErrOutputLimit }
		}, "SSH_CONNECTION_FAILED"},
		"too late": {func(s *screen) {
			s.startTimeout = 20 * time.Millisecond
			s.procs.Handler = func(ctx context.Context, _ port.Cmd) (port.Result, error) {
				<-ctx.Done()
				return port.Result{}, ctx.Err()
			}
		}, desktopNotStarted},
	} {
		t.Run(name, func(t *testing.T) {
			s := newScreenWith(t, tc.edit)
			nextOf[statusMsg](s)
			s.press(key('o'))
			nextOf[pinMsg](s)
			nextOf[startedMsg](s)
			s.wantStarted(1)
			s.wantOpened()
			got := s.view()
			if !strings.Contains(flat(s.raw()), strings.ReplaceAll(tc.want, " ", "")) || strings.Contains(got, "Desktop") || strings.Contains(got, waitingDesktop) {
				t.Errorf("screen\n%s", got)
			}
			if m := s.model(); m.waiting != "" || m.opening {
				t.Errorf("waiting %q, opening %v", m.waiting, m.opening)
			}
			if !s.press(key('o')) {
				t.Error("o does nothing after the first has ended")
			}
		})
	}
}

// R10: the start has the time that a desktop needs, not that of the check.
func TestScreenDesktopStartTime(t *testing.T) {
	needsSSH(t)
	var left time.Duration
	s := newScreenWith(t, func(s *screen) {
		s.procs.Handler = func(ctx context.Context, _ port.Cmd) (port.Result, error) {
			if end, ok := ctx.Deadline(); ok {
				left = time.Until(end)
			}
			return port.Result{}, nil
		}
	})
	nextOf[statusMsg](s)
	s.press(key('o'))
	nextOf[pinMsg](s)
	nextOf[startedMsg](s)
	if left <= 60*time.Second || left > 75*time.Second {
		t.Errorf("%v left for the start", left)
	}
}

// R10: a browser that does not open: the screen says so, with the address.
func TestScreenDesktopBrowserFails(t *testing.T) {
	needsSSH(t)
	s := newScreenWith(t, func(s *screen) { s.browser.Err = fmt.Errorf("no browser") })
	nextOf[statusMsg](s)
	s.press(key('o'))
	nextOf[pinMsg](s)
	nextOf[startedMsg](s)
	nextOf[openedMsg](s)
	if got := s.view(); !strings.Contains(got, "\n\n"+browserFailed+"\n"+fxURL+"\n\n") || strings.Contains(got, desktopOpened) {
		t.Errorf("screen\n%s", got)
	}
}

// R10: while the item does not show, o says to connect first; nothing is
// checked and nothing opens.
func TestScreenDesktopNotOffered(t *testing.T) {
	status := func(edit func(*control.StatusData)) func(*screen) {
		return func(s *screen) { edit(&s.daemon.statuses[0]) }
	}
	for name, edit := range map[string]func(*screen){
		"down":       status(func(s *control.StatusData) { s.Tunnel = control.TunnelStateDown }),
		"no address": status(func(s *control.StatusData) { s.DesktopURL = nil }),
		"no status":  func(s *screen) { s.mute(control.CmdStatus) },
		"no browser": func(s *screen) { s.browser = nil },
		"no ssh":     func(s *screen) { s.procs = nil },
	} {
		t.Run(name, func(t *testing.T) {
			s := newScreenWith(t, edit)
			nextOf[statusMsg](s)
			if s.press(key('o')) {
				t.Error("o started a command")
			}
			if got := s.view(); strings.Contains(got, menuDesktop+" o") || !strings.HasSuffix(got, "\n\n连接后才能打开工作区桌面。\n"+menuHint) {
				t.Errorf("screen\n%s", got)
			}
			if n := s.fetcher.(*fake.Fetcher).Calls(); n != 0 {
				t.Errorf("%d certificates read", n)
			}
			if s.browser != nil {
				s.wantOpened()
			}
		})
	}
}

// R10: while the check runs, and while the desktop and the browser start, o
// starts no second one. The refresh goes on, and the desktop that starts and
// opens is the one that was checked, not that of the later status.
func TestScreenDesktopOnce(t *testing.T) {
	needsSSH(t)
	later := upStatus()
	later.DesktopURL, later.TLSCertificateSHA256 = ptr("https://192.0.2.99:8443/"), ptr(digest([]byte("another")))
	later.VMHostname, later.EmployeeStateDir = ptr("oci-hub-bob"), stateDirOf("bob")
	f, starting := newHeldFetcher(), make(chan struct{})
	s := newScreenWith(t, func(s *screen) {
		s.fetcher, s.daemon.statuses = f, []control.StatusData{upStatus(), later}
		s.procs.Handler = func(context.Context, port.Cmd) (port.Result, error) {
			<-starting
			return port.Result{}, nil
		}
	})
	nextOf[statusMsg](s)
	s.press(key('o'))
	<-f.started
	if s.press(key('o')) || s.press(enterKey) {
		t.Error("a second check started")
	}
	s.tick(refreshInterval)
	nextOf[tickMsg](s)
	nextOf[statusMsg](s)
	s.wantRequests("status", "status")
	if got := *s.model().status.DesktopURL; got != *later.DesktopURL {
		t.Fatalf("no refresh during the check: %s", got)
	}
	if got := s.view(); !strings.Contains(got, "\n"+waitingPin+"\n") {
		t.Errorf("screen\n%s", got)
	}
	if s.press(key('o')) {
		t.Error("a second check started after the refresh")
	}
	close(f.held)
	nextOf[pinMsg](s)
	if s.press(key('o')) || s.press(enterKey) {
		t.Error("a second check started while the desktop starts")
	}
	close(starting)
	nextOf[startedMsg](s)
	if s.press(key('o')) {
		t.Error("a second check started while the browser starts")
	}
	nextOf[openedMsg](s)
	s.wantStarted(1)
	s.wantOpened(fxURL)
	if got := f.LeafRequests; !slices.Equal(got, []string{fxDesktop}) {
		t.Errorf("certificates of %q", got)
	}
	if !s.press(key('o')) {
		t.Error("o does nothing after the first has ended")
	}
	if msg := nextOf[pinMsg](s); msg.desktop.address != *later.DesktopURL {
		t.Errorf("checked %s", msg.desktop.address)
	}
}

// R10: q quits during the check, and nothing opens after that.
func TestScreenDesktopQuit(t *testing.T) {
	f := newHeldFetcher()
	s := newScreenWith(t, func(s *screen) { s.fetcher = f })
	nextOf[statusMsg](s)
	s.press(key('o'))
	<-f.started
	s.press(key('q'))
	nextOf[tea.QuitMsg](s)
	close(f.held)
	if msg, ok := (<-s.msgs).(pinMsg); !ok || msg.desktop.address != fxURL || msg.pin != verify.PinMatches {
		t.Errorf("%+v", msg)
	}
	s.wantStarted(0) // the message reaches no Update any more
	s.wantOpened()
}

// R10: q quits while the desktop starts, and nothing opens after that.
func TestScreenDesktopQuitStarting(t *testing.T) {
	needsSSH(t)
	started, held := make(chan struct{}), make(chan struct{})
	s := newScreenWith(t, func(s *screen) {
		s.procs.Handler = func(context.Context, port.Cmd) (port.Result, error) {
			close(started)
			<-held
			return port.Result{}, nil
		}
	})
	nextOf[statusMsg](s)
	s.press(key('o'))
	nextOf[pinMsg](s)
	<-started
	s.press(key('q'))
	nextOf[tea.QuitMsg](s)
	close(held)
	if msg := <-s.msgs; msg != (startedMsg{address: fxURL, start: verify.DesktopRuns}) {
		t.Errorf("%+v", msg)
	}
	s.wantOpened()
}

// ---- joining 加速 (R3) ----

// joinScreen shows the statuses in turn.
func joinScreen(t *testing.T, statuses ...control.StatusData) *screen {
	t.Helper()
	s := newScreen(t, statuses...)
	nextOf[statusMsg](s)
	s.answer(control.CmdRoute, codes.RouteChanged)
	return s
}

// accelOff is the status with 加速 off, from a daemon that reports joining.
func accelOff() control.StatusData {
	s := onRoute("普通", at(-35*time.Second))
	s.AccelJoin, s.RouteActive = control.AccelJoinNone, s.Route
	return s
}

// R3.3, R3.6 and R3.8: s, or Enter on the item, turns 加速 off or on, also
// while it does not work. It opens no list and starts no watch, and the
// screen has no copy of ROUTE_CHANGED.
func TestScreenAccelToggle(t *testing.T) {
	for _, tc := range []struct {
		name           string
		before, after  control.StatusData
		label, waiting string
		route          string
	}{
		{"off", joinStatus(control.AccelJoinJoined, "加速"), accelOff(), menuAccelOff, waitingAccelOff, "普通"},
		{"off while joining", joinStatus(control.AccelJoinJoining, "普通"), accelOff(), menuAccelOff, waitingAccelOff, "普通"},
		{"off after it failed", joinStatus(control.AccelJoinFailed, "普通"), accelOff(), menuAccelOff, waitingAccelOff, "普通"},
		{"on", accelOff(), joinStatus(control.AccelJoinJoined, "加速"), menuAccelOn, waitingAccelOn, "加速"},
		{"on, not working", accelOff(), joinStatus(control.AccelJoinJoining, "普通"), menuAccelOn, waitingAccelOn, "加速"},
	} {
		for _, byKey := range []bool{true, false} {
			s := joinScreen(t, tc.before, tc.after)
			held := make(chan struct{})
			s.hold(control.CmdRoute, held)
			if byKey {
				s.press(key('s'))
			} else {
				s.press(downKey)
				s.press(downKey)
				s.wantSelected(itemRoute)
				s.press(enterKey)
			}
			if got := s.view(); !strings.Contains(got, tc.label+" s\n") || !strings.Contains(got, "\n"+tc.waiting+"\n") || s.model().listing {
				t.Errorf("%s: screen\n%s", tc.name, got)
			}
			close(held)
			nextOf[actionMsg](s)
			if r := s.model().status.Route; r == nil || *r != tc.route {
				t.Errorf("%s: before the next status, s would send the same again", tc.name)
			}
			nextOf[statusMsg](s)
			s.wantRequests("status", routeTo(tc.route), "status")
			if got := s.view(); strings.Contains(got, "ROUTE_CHANGED") || s.model().watch != nil {
				t.Errorf("%s: watch %+v, screen\n%s", tc.name, s.model().watch, got)
			}
		}
	}
}

// wantRoute checks the row of the routes.
func (s *screen) wantRoute(want string) {
	s.t.Helper()
	if got := s.view(); !strings.Contains(got, "\n线路 "+want+"\n") {
		s.t.Errorf("want 线路 %s, screen\n%s", want, got)
	}
}

// hurried lets the next status of a switch come, half a second later.
func (s *screen) hurried() {
	s.t.Helper()
	s.advance(hurryInterval, 2) // the refresh and the hurry
	nextOf[hurryMsg](s)
	nextOf[statusMsg](s)
}

// R3.4a: the row says that it switches until the status has a handshake over
// the new route, and the screen asks every half second meanwhile, no longer
// afterwards. An older handshake does not count.
func TestScreenAccelSwitching(t *testing.T) {
	offNow := accelOff()
	offNow.LastHandshake = at(0)
	dial := joinStatus(control.AccelJoinJoining, "加速")
	for _, tc := range []struct {
		name            string
		before          control.StatusData
		during          control.StatusData
		after           control.StatusData
		switching, then string
	}{
		{"on", accelOff(), dial, joinStatus(control.AccelJoinJoined, "加速"), "正在切换到加速……", "加速"},
		{"on, not working", accelOff(), dial, joinStatus(control.AccelJoinJoining, "普通"), "正在切换到加速……", "普通（加速暂时不通，恢复后自动切换）"},
		{"off", joinStatus(control.AccelJoinJoined, "加速"), accelOff(), offNow, "正在切换到普通……", "普通"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := joinScreen(t, tc.before, tc.during, tc.during, tc.after)
			s.press(key('s'))
			nextOf[actionMsg](s)
			nextOf[statusMsg](s)
			s.wantRoute(tc.switching)
			s.hurried()
			s.wantRoute(tc.switching)
			s.hurried()
			s.wantRoute(tc.then)
			if s.model().hurry {
				t.Error("goes on asking")
			}
		})
	}
}

// Turning 加速 off while 普通 carries the traffic already is no switch, nor is
// one that the daemon refused.
func TestScreenAccelNoSwitching(t *testing.T) {
	s := joinScreen(t, joinStatus(control.AccelJoinJoining, "普通"), accelOff())
	s.press(key('s'))
	nextOf[actionMsg](s)
	nextOf[statusMsg](s)
	s.wantRoute("普通")

	s = joinScreen(t, joinStatus(control.AccelJoinJoined, "加速"))
	s.answer(control.CmdRoute, codes.RouteApplyFailed)
	s.press(key('s'))
	nextOf[actionMsg](s)
	s.wantRoute("加速")
	nextOf[statusMsg](s)
	s.wantRoute("加速")
}

// While 普通 does not answer, the row goes on saying so, but the screen asks
// only as often as always after hurryTime.
func TestScreenAccelHurryEnds(t *testing.T) {
	s := joinScreen(t, joinStatus(control.AccelJoinJoined, "加速"), accelOff())
	s.press(key('s'))
	nextOf[actionMsg](s)
	nextOf[statusMsg](s)
	m := s.model()
	m.hurry = false
	late, _ := m.Update(statusMsg{seq: m.seq, status: ptr(accelOff()), at: fxNow.Add(hurryTime)})
	s.m = late
	s.wantRoute("正在切换到普通……")
	if s.model().hurry {
		t.Error("goes on asking after hurryTime")
	}
}

// R3.6: a switch that failed shows its code and next step, and the item
// stays as it was.
func TestScreenAccelToggleFails(t *testing.T) {
	s := joinScreen(t, joinStatus(control.AccelJoinJoined, "加速"))
	s.answer(control.CmdRoute, codes.RouteApplyFailed)
	s.press(key('s'))
	nextOf[actionMsg](s)
	nextOf[statusMsg](s)
	e, _ := codes.Lookup(codes.RouteApplyFailed)
	if got := s.view(); !strings.Contains(got, "\n关闭加速："+e.Label+"（ROUTE_APPLY_FAILED）\n"+e.NextStep+"\n") || !strings.Contains(got, "\n关闭加速 s\n") {
		t.Errorf("screen\n%s", got)
	}
}

// R3.7: without a tunnel the item is not there, and s says why. The keys of
// the items that are gone give the hint.
func TestScreenAccelWithoutTunnel(t *testing.T) {
	down := accelOff()
	down.Tunnel, down.Route, down.RouteActive = control.TunnelStateDown, nil, nil
	s := joinScreen(t, down)
	if s.press(key('s')) || s.model().listing || s.model().note != needTunnel {
		t.Errorf("s: list %v, note %q", s.model().listing, s.model().note)
	}
	s.wantRequests("status")

	s = joinScreen(t, joinStatus(control.AccelJoinFailed, "普通"))
	for _, k := range []rune{'t', 'b'} {
		s.press(key(k))
		if s.model().note != keysHint {
			t.Errorf("%c: note %q", k, s.model().note)
		}
	}
	s.wantRequests("status")
}

// A list opened with an older daemon closes when a status brings the switch.
func TestScreenAccelClosesList(t *testing.T) {
	s := newScreen(t, upStatus(), joinStatus(control.AccelJoinJoined, "加速"))
	nextOf[statusMsg](s)
	s.press(key('s'))
	s.tick(refreshInterval)
	nextOf[tickMsg](s)
	nextOf[statusMsg](s)
	if s.model().listing {
		t.Error("the list stays")
	}
}

// A watch of an earlier switch ends when the daemon turns out to report
// joining on a device with the switch of 加速; with a third route, that of a
// switch to 普通 stays while nothing is to join.
func TestFollowJoin(t *testing.T) {
	three := joinStatus(control.AccelJoinNone, "普通")
	three.Routes = &[]string{"加速", "普通", "备用"}
	for name, tc := range map[string]struct {
		route string
		s     control.StatusData
		kept  bool
	}{
		"加速, joined":  {"加速", joinStatus(control.AccelJoinJoined, "加速"), false},
		"加速, none":    {"加速", joinStatus(control.AccelJoinNone, "加速"), false},
		"普通, joining": {"普通", joinStatus(control.AccelJoinJoining, "普通"), false},
		"普通, none":    {"普通", joinStatus(control.AccelJoinNone, "普通"), false},
		"普通, three":   {"普通", three, true},
		"加速, silent":  {"加速", upStatus(), true},
	} {
		m := model{status: &tc.s, watch: &watch{route: tc.route, previous: "x", at: fxNow, due: true}}
		m.follow()
		if (m.watch != nil) != tc.kept || tc.kept && !m.watch.prompt {
			t.Errorf("%s: watch %+v", name, m.watch)
		}
	}
}
