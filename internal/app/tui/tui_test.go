package tui

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/blue126/remotecc-client/internal/core/codes"
	"github.com/blue126/remotecc-client/internal/core/control"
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
	s := &screen{t: t, daemon: d, dialer: &fake.ControlDialer{Handler: d.handle}, clock: fake.NewClock(fxNow), msgs: make(chan tea.Msg, 16)}
	edit(s)
	s.m = newModel(Deps{Control: s.dialer, Clock: s.clock, Location: fxZone, Version: "1.2.3"})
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

func (s *screen) view() string {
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
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := s.clock.BlockUntil(ctx, 1); err != nil {
		s.t.Fatal("no refresh timer")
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
	if got, want := s.view(), render(fxView(&st)); got != want {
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
	if !strings.Contains(s.view(), "待安装更新    1.3.0\n") {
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

// R7: a daemon that cannot be reached, with the recovery step.
func TestScreenDaemonUnreachable(t *testing.T) {
	for name, edit := range map[string]func(*screen){
		"no endpoint": func(s *screen) { s.dialer.Handler, s.dialer.Err = nil, fmt.Errorf("dial: %w", port.ErrNoEndpoint) },
		"no answer":   func(s *screen) { s.daemon.silent[control.CmdStatus] = true },
	} {
		t.Run(name, func(t *testing.T) {
			s := newScreenWith(t, edit)
			nextOf[statusMsg](s)
			got := s.view()
			want := "守护进程未运行（DAEMON_NOT_RUNNING）\n" + nextStep(codes.DaemonNotRunning, recovery) + "\n"
			if !strings.Contains(got, want) || strings.Contains(got, "连接状态") {
				t.Errorf("screen\n%s", got)
			}
			if recovery != "" && !strings.Contains(got, "系统设置 → 通用 → 登录项与扩展") {
				t.Errorf("no recovery:\n%s", got)
			}
		})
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
		if !strings.Contains(s.view(), "\n"+e.Label+"（"+string(tc.want)+"）\n"+e.NextStep+"\n") {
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
	for _, want := range []string{"连接状态      已断开\n", "\n断开：成功（OK）\n\n" + keys} {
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

// R11: an action that gets no answer shows DAEMON_NOT_RUNNING.
func TestScreenActionWithoutDaemon(t *testing.T) {
	s := newScreen(t)
	nextOf[statusMsg](s)
	s.mute(control.CmdUp)
	s.press(key('c'))
	nextOf[actionMsg](s)
	nextOf[statusMsg](s)
	if !strings.Contains(s.view(), "\n连接：守护进程未运行（DAEMON_NOT_RUNNING）\n"+nextStep(codes.DaemonNotRunning, recovery)+"\n") {
		t.Errorf("screen\n%s", s.view())
	}
}

// R11: a sends set-auto-check with the opposite of the value shown, on
// when no status is known.
func TestScreenAutoCheck(t *testing.T) {
	off := upStatus()
	off.AutoCheck = false
	for name, tc := range map[string]struct {
		status *control.StatusData
		want   string
	}{
		"on":        {ptr(upStatus()), `set-auto-check {"state":"off"}`},
		"off":       {&off, `set-auto-check {"state":"on"}`},
		"no status": {nil, `set-auto-check {"state":"on"}`},
	} {
		t.Run(name, func(t *testing.T) {
			s := newScreenWith(t, func(s *screen) {
				if tc.status == nil {
					s.mute(control.CmdStatus)
				} else {
					s.daemon.statuses = []control.StatusData{*tc.status}
				}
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

// R11: while an action runs, the other keys wait; q still quits.
func TestScreenBusy(t *testing.T) {
	s := newScreen(t)
	nextOf[statusMsg](s)
	held := make(chan struct{})
	defer close(held)
	s.hold(control.CmdUp, held)
	s.press(key('c'))
	for _, k := range []tea.KeyPressMsg{key('c'), key('d'), key('a'), key('r'), enterKey} {
		if s.press(k) {
			t.Errorf("%s started a command while up runs", k.String())
		}
	}
	if s.model().enter {
		t.Error("entered while up runs")
	}
	s.press(key('q'))
	nextOf[tea.QuitMsg](s)
	if !s.quit {
		t.Error("q does not quit")
	}
}

// R7: q, Q and Ctrl-C quit without entering.
func TestScreenQuit(t *testing.T) {
	for _, k := range []tea.KeyPressMsg{key('q'), key('Q'), ctrlC} {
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
	if !strings.HasSuffix(got, "\n"+keysHint+"\n"+keys) || strings.Contains(got, "x") {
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

// R7: before the first answer the screen says that it reads the status,
// not an error.
func TestScreenLoading(t *testing.T) {
	held := make(chan struct{})
	s := newScreenWith(t, func(s *screen) { s.daemon.held[control.CmdStatus] = held })
	got := s.view()
	if !strings.HasPrefix(got, "remotecc\n正在读取连接状态……\n客户端版本    1.2.3\n") || strings.Contains(got, "（") {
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
	if got := s.view(); !strings.Contains(got, "连接状态      已断开\n") || s.model().querying {
		t.Errorf("querying %v, screen\n%s", s.model().querying, got)
	}
}
