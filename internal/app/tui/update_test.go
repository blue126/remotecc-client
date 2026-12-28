package tui

import (
	"fmt"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/blue126/remotecc-client/internal/core/codes"
	"github.com/blue126/remotecc-client/internal/core/control"
	"github.com/blue126/remotecc-client/internal/port"
)

const readyLine = "v1.3.0 已下载并验签，可安装"

// pendingStatus is upStatus with an update to version that waits.
func pendingStatus(version string) control.StatusData {
	s := upStatus()
	s.PendingUpdate = &version
	return s
}

// asking is a screen with the question about 1.3.0 open; later are the
// statuses after the first.
func asking(t *testing.T, later ...control.StatusData) *screen {
	t.Helper()
	s := newScreen(t, append([]control.StatusData{pendingStatus("1.3.0")}, later...)...)
	nextOf[statusMsg](s)
	if s.press(key('u')) {
		t.Error("u started a command")
	}
	if m := s.model(); m.confirming != "1.3.0" || m.choice != chooseLater {
		t.Fatalf("confirming %q, choice %d", m.confirming, m.choice)
	}
	return s
}

// The question says what installing does, and its cursor is on 以后再说; u and
// Enter on the item of the menu both open it.
func TestScreenUpdateQuestion(t *testing.T) {
	s := asking(t)
	want := "\n\n安装 v1.3.0 时连接会断开，通常几秒，最长约 4 分钟；不成功会自动用回当前版本。\n\n1 现在安装\n▸ 2 以后再说\n\n" + confirmHint
	if got := s.view(); !strings.HasSuffix(got, want) || !strings.Contains(got, "\n"+readyLine+"\n") {
		t.Errorf("screen\n%s", got)
	}

	s = newScreen(t, pendingStatus("1.3.0"))
	nextOf[statusMsg](s)
	for s.model().sel != itemUpdate {
		s.press(downKey)
	}
	// Enter twice does not install.
	if s.press(enterKey) || s.model().confirming != "1.3.0" {
		t.Errorf("Enter on the item: confirming %q", s.model().confirming)
	}
	if s.press(enterKey) || s.model().confirming != "" {
		t.Errorf("Enter on 以后再说: confirming %q", s.model().confirming)
	}
	s.wantRequests("status")

	// After installing, a further Enter does not run the item that took the
	// place of the one that went.
	s.answer(control.CmdApplyUpdate, codes.UpdateBusy)
	s.press(enterKey)
	s.press(upKey)
	s.press(enterKey)
	nextOf[actionMsg](s)
	s.wantSelected(itemEnter)
}

// 以后再说, Esc and u again go back to the menu and send nothing; the line on
// the card stays, also on a screen opened anew.
func TestScreenUpdateLater(t *testing.T) {
	for name, keys := range map[string][]tea.KeyPressMsg{
		"Enter": {enterKey}, "2": {key('2')}, "Esc": {escKey}, "u": {key('u')}, "Esc on 现在安装": {upKey, escKey},
		"up and down": {upKey, upKey, downKey, downKey, enterKey},
	} {
		s := asking(t)
		for _, k := range keys {
			if s.press(k) {
				t.Errorf("%s: %s started a command", name, k.String())
			}
		}
		got := s.view()
		if s.model().confirming != "" || s.quit || !strings.Contains(got, readyLine) || !strings.HasSuffix(got, "\n安装 v1.3.0 u\n关闭自动检查更新 a\n退出 q\n\n"+menuHint) {
			t.Errorf("%s: screen\n%s", name, got)
		}
		s.wantRequests("status")

		again := newScreenWith(t, func(n *screen) { n.daemon, n.dialer = s.daemon, s.dialer })
		nextOf[statusMsg](again)
		if got := again.view(); !strings.Contains(got, readyLine) {
			t.Errorf("%s: opened anew: screen\n%s", name, got)
		}
		again.wantRequests("status", "status")
	}
}

// 现在安装 sends apply-update once; until the answer no key sends another
// command.
func TestScreenUpdateInstall(t *testing.T) {
	for name, keys := range map[string][]tea.KeyPressMsg{"Enter": {upKey, enterKey}, "1": {key('1')}} {
		s := asking(t, upStatus())
		held := make(chan struct{})
		s.hold(control.CmdApplyUpdate, held)
		for _, k := range keys {
			s.press(k)
		}
		s.waitRequests(2)
		if got := s.view(); !strings.Contains(got, "\n正在安装 v1.3.0，最长等待 5 分钟……\n") || s.model().confirming != "" {
			t.Errorf("%s: screen\n%s", name, got)
		}
		for _, k := range []tea.KeyPressMsg{key('u'), key('1'), enterKey, key('c'), key('d'), key('a'), key('r'), key('s'), key('o')} {
			if s.press(k) {
				t.Errorf("%s: %s started a command", name, k.String())
			}
		}
		close(held)
		nextOf[actionMsg](s)
		nextOf[statusMsg](s)
		got := s.view()
		if !strings.Contains(got, "\n已换到 v1.3.0，守护进程正在重启；退出后重新运行 remotecc 使用新版本\n") || strings.Contains(got, readyLine) {
			t.Errorf("%s: screen\n%s", name, got)
		}
		s.wantSelected(itemEnter)
		s.wantRequests("status", "apply-update", "status")
	}
}

// The line about the restart stays while the daemon cannot be reached.
func TestScreenUpdateRestart(t *testing.T) {
	s := asking(t)
	s.press(key('1'))
	nextOf[actionMsg](s)
	nextOf[statusMsg](s)
	s.dialer.Handler, s.dialer.Err = nil, fmt.Errorf("dial: %w", port.ErrNoEndpoint)
	s.tick(refreshInterval)
	nextOf[tickMsg](s)
	nextOf[statusMsg](s)
	if got := s.view(); !strings.Contains(got, "DAEMON_NOT_RUNNING") || !strings.Contains(got, "\n"+updatedText("1.3.0")+"\n") {
		t.Errorf("screen\n%s", got)
	}
}

// Once the new version runs, the line no longer speaks of the restart; once a
// status says that the update was undone, it goes.
func TestScreenUpdateSettles(t *testing.T) {
	runs := upStatus()
	runs.Version = "1.3.0"
	undone := upStatus()
	undone.UpdateProblem = ptr(codes.UpdateRolledBack)
	s := asking(t, upStatus(), runs, undone)
	s.press(key('1'))
	nextOf[actionMsg](s)
	nextOf[statusMsg](s)
	refresh := func() string {
		s.press(key('r'))
		nextOf[statusMsg](s)
		return s.view()
	}
	if got := s.view(); !strings.Contains(got, "\n"+updatedText("1.3.0")+"\n") {
		t.Errorf("before the restart: screen\n%s", got)
	}
	if got := refresh(); !strings.Contains(got, "\n已换到 v1.3.0；退出后重新运行 remotecc 使用新版本\n") || strings.Contains(got, "正在重启") {
		t.Errorf("new version: screen\n%s", got)
	}
	if got := refresh(); strings.Contains(got, "已换到") || !strings.Contains(got, "UPDATE_ROLLED_BACK") {
		t.Errorf("undone: screen\n%s", got)
	}
}

// Any other code shows its copy and next step.
func TestScreenUpdateFails(t *testing.T) {
	for _, code := range []codes.Code{codes.UpdateTrialFailed, codes.NoRecentHandshake, codes.UpdateBusy, codes.InternalError} {
		s := asking(t)
		s.answer(control.CmdApplyUpdate, code)
		s.press(key('1'))
		nextOf[actionMsg](s)
		nextOf[statusMsg](s)
		e, _ := codes.Lookup(code)
		if got := s.view(); !strings.Contains(got, "\n安装 v1.3.0："+e.Label+"（"+string(code)+"）\n"+e.NextStep+"\n") {
			t.Errorf("%s: screen\n%s", code, got)
		}
	}
}

// Without an answer to the command that was sent, the update may go on.
func TestScreenUpdateWithoutAnswer(t *testing.T) {
	for name, late := range map[string]bool{"connection ends": false, "too late": true} {
		held := make(chan struct{})
		s := newScreenWith(t, func(s *screen) {
			s.daemon.statuses = []control.StatusData{pendingStatus("1.3.0")}
			if late {
				s.actionTimeout = 50 * time.Millisecond
				s.daemon.held[control.CmdApplyUpdate] = held
			} else {
				s.daemon.silent[control.CmdApplyUpdate] = true
			}
		})
		nextOf[statusMsg](s)
		s.press(key('u'))
		s.press(key('1'))
		nextOf[actionMsg](s)
		nextOf[statusMsg](s)
		if got := s.view(); !strings.Contains(got, "\n安装 v1.3.0："+updateUnknown+"\n") || strings.Contains(got, "DAEMON_NOT_RUNNING") {
			t.Errorf("%s: screen\n%s", name, got)
		}
		close(held)
	}
	s := asking(t)
	s.dialer.Handler, s.dialer.Err = nil, fmt.Errorf("dial: %w", port.ErrNoEndpoint)
	s.press(key('1'))
	if msg := nextOf[actionMsg](s); msg.late || msg.code != codes.DaemonNotRunning {
		t.Errorf("no daemon: %+v", msg)
	}
}

// The question closes when the update it asks about has gone or is another
// one, and stays while it is the same.
func TestScreenUpdateChanges(t *testing.T) {
	for name, tc := range map[string]struct {
		later control.StatusData
		fails bool
		open  bool
	}{
		"same":    {pendingStatus("1.3.0"), false, true},
		"another": {pendingStatus("1.4.0"), false, false},
		"gone":    {upStatus(), false, false},
		"failed":  {upStatus(), true, false},
	} {
		s := asking(t, tc.later)
		if tc.fails {
			s.mute(control.CmdStatus)
		}
		s.press(upKey)
		s.tick(refreshInterval)
		nextOf[tickMsg](s)
		nextOf[statusMsg](s)
		if m := s.model(); (m.confirming != "") != tc.open || tc.open && m.choice != chooseInstall {
			t.Errorf("%s: confirming %q, choice %d", name, m.confirming, m.choice)
		}
		wantNote := ""
		if !tc.open && !tc.fails {
			wantNote = updateChanged
		}
		if got := s.model().note; got != wantNote {
			t.Errorf("%s: note %q, want %q", name, got, wantNote)
		}
		s.wantRequests("status", "status")
	}
}

// The question was opened from its item, which then goes: Enter does not run
// the item that took its place, the automatic check.
func TestScreenUpdateGoneThenEnter(t *testing.T) {
	s := newScreen(t, pendingStatus("1.3.0"), upStatus())
	nextOf[statusMsg](s)
	for range len(s.model().items()) {
		if s.model().sel != itemUpdate {
			s.press(downKey)
		}
	}
	s.press(enterKey)
	if s.model().confirming == "" {
		t.Fatal("no question")
	}
	s.tick(refreshInterval)
	nextOf[tickMsg](s)
	nextOf[statusMsg](s)
	s.wantSelected(itemEnter)
	if got := s.view(); !strings.Contains(got, "\n"+updateChanged+"\n") {
		t.Errorf("screen\n%s", got)
	}
	s.press(enterKey)
	nextOf[tea.QuitMsg](s)
	if !s.model().enter {
		t.Error("Enter did not enter the workspace")
	}
	s.wantRequests("status", "status")
}

// u without an update that waits, or without a status, only says so.
func TestScreenUpdateNone(t *testing.T) {
	s := newScreen(t)
	if s.press(key('u')) || s.model().note != needUpdateStatus {
		t.Errorf("no status: note %q", s.model().note)
	}
	nextOf[statusMsg](s)
	if s.press(key('u')) || s.model().note != noUpdate || s.model().confirming != "" {
		t.Errorf("note %q, confirming %q", s.model().note, s.model().confirming)
	}
	if got := s.view(); strings.Contains(got, "可安装") || strings.Contains(got, "安装 v") {
		t.Errorf("screen\n%s", got)
	}
	s.wantRequests("status")
}

// The question and the list of the routes replace each other; another action
// closes the question, and a key without a meaning leaves it.
func TestScreenUpdateOtherKeys(t *testing.T) {
	s := asking(t)
	s.press(key('x'))
	if m := s.model(); m.confirming == "" || m.note != keysHint {
		t.Errorf("x: confirming %q, note %q", m.confirming, m.note)
	}
	s.press(key('3'))
	if m := s.model(); m.confirming == "" || m.note != confirmHint {
		t.Errorf("3: confirming %q, note %q", m.confirming, m.note)
	}
	s.press(key('s'))
	if m := s.model(); m.confirming != "" || !m.listing {
		t.Errorf("s: confirming %q, list %v", m.confirming, m.listing)
	}
	s.press(key('u'))
	if m := s.model(); m.confirming == "" || m.listing {
		t.Errorf("u: confirming %q, list %v", m.confirming, m.listing)
	}
	s.press(key('d'))
	if m := s.model(); m.confirming != "" || m.waiting != waitingDown {
		t.Errorf("d: confirming %q, waiting %q", m.confirming, m.waiting)
	}
	nextOf[actionMsg](s)
	nextOf[statusMsg](s)
	s.wantRequests("status", "down", "status")
}

// A short window keeps what installing does and the answers.
func TestRenderUpdateQuestionShort(t *testing.T) {
	st := pendingStatus("1.3.0")
	v := fxView(&st)
	v.confirming, v.choice, v.width, v.height = "1.3.0", chooseLater, 100, 8
	got := stripSGR(render(v))
	if !strings.Contains(got, "连接会断开") || !strings.Contains(got, "▸ 2 以后再说") || strings.Count(got, "\n") != 7 {
		t.Errorf("screen\n%s", got)
	}
}
