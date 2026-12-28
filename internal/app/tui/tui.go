package tui

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"github.com/blue126/remotecc-client/internal/core/bundle"
	"github.com/blue126/remotecc-client/internal/core/codes"
	"github.com/blue126/remotecc-client/internal/core/control"
	"github.com/blue126/remotecc-client/internal/core/verify"
	"github.com/blue126/remotecc-client/internal/port"
)

// Bounds of the requests, connection included. [ASSUMPTION]
const (
	// queryTimeout bounds a status query.
	queryTimeout = 30 * time.Second
	// actionTimeout bounds a command: SendCommand bounds the handshake and
	// the answer, and this the rest. It is at least as long as both, so
	// that the answer of a slow up arrives.
	actionTimeout = control.CommandTimeout + 2*control.ClientTimeout
	// updateTimeout is actionTimeout for apply-update, whose answer may
	// take longer.
	updateTimeout = control.UpdateTimeout + 2*control.ClientTimeout
	// pinTimeout bounds the check of the certificate of the desktop (R10).
	pinTimeout = 5 * time.Second
)

// refreshInterval is how often the screen asks for the status by itself,
// so that a handshake that grows old shows without a key. [ASSUMPTION]
const refreshInterval = 5 * time.Second

// While a switch of 加速 waits for its handshake, which takes well under a
// second on a route that works, the screen asks every hurryInterval, for
// at most hurryTime.
const (
	hurryInterval = 500 * time.Millisecond
	hurryTime     = 10 * time.Second
)

// watchTime is how long after a route switch on a tunnel that was up the
// screen waits for a handshake before it offers the way back (FR-21).
const watchTime = 30 * time.Second

// Deps carries what the screen needs from outside the package.
type Deps struct {
	// Control reaches the daemon.
	Control port.ControlDialer
	// Clock gives the time against which the age of the handshake is
	// shown, and the timer of the refresh.
	Clock port.Clock
	// Fetcher reads the certificate of the desktop of the workspace. Once
	// that is the pinned one, Procs runs the ssh that starts the desktop,
	// and Browser opens it. With one of them nil the screen does not offer
	// the desktop.
	Fetcher port.Fetcher
	Procs   port.ProcRunner
	Browser port.Browser
	// Location is the zone of the times shown; nil is UTC.
	Location *time.Location
	// Version is the version of this program.
	Version string

	// options are added to those of the program; tests set a window size,
	// which a terminal gives by itself.
	options []tea.ProgramOption
	// queryTimeout, actionTimeout and pinTimeout, when set, replace those
	// of the package, and startTimeout verify.StartDesktopTimeout; tests
	// shorten them.
	queryTimeout, actionTimeout, pinTimeout, startTimeout time.Duration
}

// canOpen reports whether the program can check, start and open the desktop.
func (d Deps) canOpen() bool { return d.Fetcher != nil && d.Procs != nil && d.Browser != nil }

// timeoutOf returns the bound of the command cmd, status included.
func (d Deps) timeoutOf(cmd string) time.Duration {
	bound, replaced := actionTimeout, d.actionTimeout
	switch cmd {
	case control.CmdStatus:
		bound, replaced = queryTimeout, d.queryTimeout
	case control.CmdApplyUpdate:
		bound = updateTimeout
	}
	if replaced > 0 {
		return replaced
	}
	return bound
}

// Run shows the status screen, full screen, with in as the keyboard and out
// as the terminal, and gives the terminal back as it was when it ends.
//
// Enter on 进入工作区, the item of the menu selected by default, with a
// status known, ends it with that status and true; q, Esc (without the
// list of routes or the question about an update open), Ctrl-C or Enter on
// 退出 end it with false. The error says that the screen could not run.
func (d Deps) Run(in io.Reader, out io.Writer) (control.StatusData, bool, error) {
	opts := append([]tea.ProgramOption{tea.WithInput(in), tea.WithOutput(out)}, d.options...)
	final, err := tea.NewProgram(newModel(d), opts...).Run()
	if errors.Is(err, tea.ErrInterrupted) {
		return control.StatusData{}, false, nil
	}
	if err != nil {
		return control.StatusData{}, false, err
	}
	m, ok := final.(model)
	if !ok || !m.enter || m.status == nil {
		return control.StatusData{}, false, nil
	}
	return *m.status, true, nil
}

// Messages of the model.
type (
	// statusMsg is the answer to a status query.
	statusMsg struct {
		seq    int // of the query
		status *control.StatusData
		code   codes.Code // of the failure, when status is nil and late is not set
		late   bool       // the daemon took the connection but did not answer in time
		at     time.Time
	}
	// actionMsg is the answer to a command. The fields up to sent are
	// filled in by act; the others are set by the key, for Update.
	actionMsg struct {
		action string
		code   codes.Code // of the answer, unless late is set
		late   bool       // no answer in time (control.NoAnswerError)
		sent   bool       // with late: the command was written
		at     time.Time  // when the answer, or its failure, came

		state control.Switch // the state set-auto-check sent
		// route is the route the command picked; previous the route of the
		// tunnel and up whether it was up, as the last status before the key
		// showed them.
		route, previous string
		up              bool
		// version is the update that apply-update installs.
		version string
	}
	// pinMsg is the outcome of the check of the certificate of desktop.
	pinMsg struct {
		desktop desktop
		pin     verify.Pin
	}
	// startedMsg is the end of starting the desktop at address.
	startedMsg struct {
		address string
		start   verify.Start
	}
	// openedMsg is the end of opening address in the browser.
	openedMsg struct {
		address string
		err     error
	}
	// tickMsg is the time to ask for the status again.
	tickMsg struct{}
	// hurryMsg is the time to ask again during a switch of 加速.
	hurryMsg struct{}
	// watchMsg is the end of the time a watch waits for a handshake.
	watchMsg struct{ id int }
)

// watch follows a route switch on a tunnel that was up, until a status
// shows a handshake later than at (see follow).
type watch struct {
	id int
	// route is the route switched to; previous the route before the
	// switch, the one b switches back to.
	route, previous string
	// at is when the answer to the switch came.
	at time.Time
	// due: watchTime has passed, and the next status decides.
	due bool
	// prompt: no handshake came in time; the screen offers b.
	prompt bool
}

// model is the state of the screen. Its methods take and return copies.
type model struct {
	deps     Deps
	recovery string

	status  *control.StatusData // nil when the last query failed with failure, or late
	failure codes.Code
	late    bool      // the last query got no answer in time
	now     time.Time // of the status
	done    *outcome  // the answer to the last action
	note    string    // a line about the last key, empty without one

	querying bool   // the query of seq runs
	seq      int    // the number of the latest query; earlier answers are dropped
	waiting  string // the text of the action that runs, empty without one
	opening  bool   // the action that runs opens the desktop, and asks the daemon nothing
	enter    bool   // the employee enters the workspace

	listing bool   // the list of routes shows
	cursor  int    // the index of the route under the cursor of the list
	watch   *watch // the watch of the last route switch, nil without one
	watches int    // the id of the latest watch; a message of an earlier one is dropped

	// confirming is the version of the update that the screen asks about,
	// empty while it does not; choice is the index of the answer under the
	// cursor.
	confirming string
	choice     int

	// direct is when the key turned 加速 off, zero once a handshake since
	// then shows that 普通 works (see settleDirect).
	direct time.Time
	hurry  bool // the timer of a hurryMsg runs

	// sel is the identity of the selected item of the menu, selIndex the
	// index it had: the item that Enter runs (see highlight and settle).
	sel      string
	selIndex int

	width, height int  // of the window, 0 until the program gives them
	colorless     bool // the terminal shows no colours
}

func newModel(d Deps) model {
	return model{deps: d, recovery: recovery, querying: true, seq: 1, sel: itemEnter}
}

// Init asks for the status and starts the refresh.
func (m model) Init() tea.Cmd { return tea.Batch(m.query(), m.tick()) }

// ask starts a query; an answer to an earlier one is dropped from then on.
func (m model) ask() (model, tea.Cmd) {
	m.seq++
	m.querying = true
	return m, m.query()
}

func (m model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	m, cmd := m.update(msg)
	return m.settle(), cmd
}

// settle keeps the selection of the menu on an item: with a status known,
// an item that has gone hands it to the item now at its index; without a
// status nothing changes, so that the item comes back with the status.
func (m model) settle() model {
	items := m.items()
	i := highlight(items, m.sel, m.selIndex, m.status != nil)
	if i >= 0 {
		m.sel, m.selIndex = items[i].id, i
	}
	return m
}

// items are the items of the menu as the screen shows them.
func (m model) items() []item { return menuItems(m.status, m.back(), m.deps.canOpen()) }

// commanding reports whether a command to the daemon runs: no status is
// asked for until its answer. Opening the desktop is none, so the refresh
// goes on.
func (m model) commanding() bool { return m.waiting != "" && !m.opening }

// back is the route the menu offers to switch back to, empty unless the
// watch of a switch prompts.
func (m model) back() string {
	if w := m.watch; w != nil && w.prompt {
		return w.previous
	}
	return ""
}

func (m model) update(msg tea.Msg) (model, tea.Cmd) {
	switch msg := msg.(type) {
	case statusMsg:
		if msg.seq != m.seq {
			return m, nil // the status from before a later query or action
		}
		m.querying = false
		m.status, m.failure, m.late, m.now = msg.status, msg.code, msg.late, msg.at
		if len(routesOf(m.status)) == 0 || accelSwitch(m.status) {
			m.listing = false // nothing to pick from
		}
		if m.confirming != "" && m.confirming != pendingOf(m.status) {
			// It asks about another update, or none. A further Enter must
			// not run the item that took the place of 安装.
			m.confirming, m.sel, m.selIndex = "", itemEnter, 0
			if m.status != nil {
				m.note = updateChanged
			}
		}
		m.settleUpdated()
		m.follow()
		m.settleDirect()
		if !m.hurry && (dialling(m.status) || !m.direct.IsZero() && m.now.Sub(m.direct) < hurryTime) {
			m.hurry = true
			return m, m.after(hurryInterval, hurryMsg{})
		}
		return m, nil
	case hurryMsg:
		m.hurry = false
		if m.querying || m.commanding() {
			return m, nil // the status that comes decides
		}
		return m.ask()
	case actionMsg:
		m.waiting = ""
		if !msg.late && msg.code != codes.RouteChanged {
			m.direct = time.Time{} // 加速 was not turned off
		}
		m.done = &outcome{action: msg.action, code: msg.code, late: msg.late, sent: msg.sent}
		if msg.version != "" {
			// The other answers have the copy of their code.
			switch {
			case msg.late && msg.sent:
				m.done = &outcome{lines: []string{msg.action + "：" + yellow.Render(updateUnknown)}}
			case !msg.late && msg.code == codes.OK:
				m.done = &outcome{lines: []string{green.Render(updatedText(msg.version))}, updated: msg.version}
			}
		}
		if msg.action == actionAutoCheck && !msg.late && msg.code == codes.OK && m.status != nil {
			// The value set until the next status shows it, so that a again
			// sends the opposite of it.
			s := *m.status
			s.AutoCheck = msg.state == control.SwitchOn
			m.status = &s
		}
		if (msg.action == menuAccelOn || msg.action == menuAccelOff) && !msg.late && msg.code == codes.RouteChanged {
			// The card and the item show it. The copy of the code would read
			// as if 加速 worked already.
			m.done = nil
			if m.status != nil {
				s := *m.status
				s.Route = &msg.route // until the next status, as above
				m.status = &s
			}
		}
		if msg.action == actionRoute && !msg.late && msg.code == codes.RouteChanged {
			switch {
			case !msg.up:
				m.done.after = notUpText(msg.route)
			case msg.route == bundle.RouteAccelerated && joinReported(m.status):
				// The daemon falls back by itself, and its status says so.
			case msg.previous != "" && msg.route != msg.previous:
				m.watches++
				m.watch = &watch{id: m.watches, route: msg.route, previous: msg.previous, at: msg.at}
				m, cmd := m.ask()
				return m, tea.Batch(cmd, m.wait(m.watches))
			}
		}
		return m.ask()
	case watchMsg:
		if m.watch == nil || m.watch.id != msg.id {
			return m, nil // a watch that has ended
		}
		w := *m.watch
		w.due = true
		m.watch = &w
		if m.commanding() {
			return m, nil // the status after the action decides
		}
		return m.ask() // the answer to it decides, even a failure
	case pinMsg:
		switch msg.pin {
		case verify.PinMatches:
			m.waiting = waitingDesktop
			return m, m.start(msg.desktop)
		case verify.PinDiffers:
			m.done = &outcome{action: menuDesktop, code: codes.TLSPinFailed}
		default:
			m.done = &outcome{lines: []string{yellow.Render(desktopUnreachable)}}
		}
		m.waiting, m.opening = "", false
		return m, nil
	case startedMsg:
		switch msg.start {
		case verify.DesktopRuns:
			m.waiting = waitingBrowser
			return m, m.open(msg.address)
		case verify.DesktopHostKey:
			m.done = &outcome{action: menuDesktop, code: codes.SSHHostKeyMismatch}
		case verify.DesktopNoSSH:
			m.done = &outcome{action: menuDesktop, code: codes.SSHConnectionFailed}
		default:
			m.done = &outcome{lines: []string{yellow.Render(desktopNotStarted)}}
		}
		m.waiting, m.opening = "", false
		return m, nil
	case openedMsg:
		m.waiting, m.opening = "", false
		m.done = &outcome{lines: []string{green.Render(desktopOpened)}}
		if msg.err != nil {
			m.done = &outcome{lines: []string{yellow.Render(browserFailed), msg.address}}
		}
		return m, nil
	case tickMsg:
		if m.querying || m.commanding() {
			return m, m.tick()
		}
		m, cmd := m.ask()
		return m, tea.Batch(cmd, m.tick())
	case tea.KeyPressMsg:
		return m.key(msg)
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
		return m, nil
	case tea.ColorProfileMsg:
		// A profile that drops a basic colour shows none.
		m.colorless = msg.Profile.Convert(lipgloss.Green) == nil
		return m, nil
	}
	return m, nil
}

// joinReported reports whether the daemon says how far it is with joining
// 加速; one before Story 7.3 does not.
func joinReported(s *control.StatusData) bool { return s != nil && s.AccelJoin != "" }

// follow applies the status just taken to the watch. One of 加速 ends when
// the daemon reports how far it is with joining, and any does while that is
// not done or 加速 is a switch: the daemon and the switch are the way back
// then. Apart from that, a handshake later
// than the switch ends it, prompt included; without one, a watch that is
// due prompts. A failed query has no handshake. The handshake has whole
// seconds, cut off: one in the second of the answer may be later than the
// answer, and counts.
func (m *model) follow() {
	w := m.watch
	if w == nil {
		return
	}
	if unjoined(m.status) || accelSwitch(m.status) || w.route == bundle.RouteAccelerated && joinReported(m.status) {
		m.watch = nil
		return
	}
	if m.status != nil {
		if at, ok := handshake(m.status); ok && !at.Before(w.at.Truncate(time.Second)) {
			m.watch = nil
			return
		}
	}
	if w.due {
		next := *w
		next.due, next.prompt = false, true
		m.watch = &next
		m.sel, m.selIndex = itemBack, 0 // the way back is offered first
	}
}

// settleUpdated applies the status just taken to the line about an update
// that was installed: it goes once the update was undone, and says nothing
// of the restart once the new version runs.
func (m *model) settleUpdated() {
	if m.done == nil || m.done.updated == "" || m.status == nil {
		return
	}
	v := m.done.updated
	switch {
	case verify.UpdateProblem(*m.status) != "":
		m.done = nil
	case m.status.Version == v:
		m.done = &outcome{lines: []string{green.Render(fmt.Sprintf(updatedRuns, v))}, updated: v}
	}
}

// settleDirect ends the wait for a handshake over 普通 with one since the key
// that turned 加速 off, or when the status is no longer about that. The
// handshake has whole seconds, cut off, as in follow.
func (m *model) settleDirect() {
	s := m.status
	if m.direct.IsZero() || s == nil {
		return
	}
	at, ok := handshake(s)
	if s.Route == nil || *s.Route != bundle.RouteDirect || ok && !at.Before(m.direct.Truncate(time.Second)) {
		m.direct = time.Time{}
	}
}

// keyName is the name of a key as the keys are matched: its keystroke,
// lower-cased and without shift for a single letter. The keystroke is
// that of the key on a PC-101 layout when the terminal reports it
// (BaseCode), whatever text the layout or input method produced.
func keyName(k tea.KeyPressMsg) string {
	name := k.Keystroke()
	if rest, ok := strings.CutPrefix(name, "shift+"); ok && utf8.RuneCountInString(rest) == 1 {
		name = rest
	}
	return strings.ToLower(name)
}

// steps are the keys that move the selection of the menu, or the cursor
// of an open list, and by how much.
var steps = map[string]int{"up": -1, "k": -1, "down": 1, "j": 1}

// key handles one key. The arrows (and k, j) move the selection of the
// menu, or the cursor of the open list; Enter runs the selected item as
// its key does, or picks the route under the cursor. Esc closes an open
// list before it quits. The question about an update is a list too.
func (m model) key(k tea.KeyPressMsg) (model, tea.Cmd) {
	name := keyName(k)
	m.note = ""
	if name == "esc" && (m.listing || m.confirming != "") && m.waiting == "" {
		m.listing, m.confirming = false, ""
		return m, nil
	}
	switch name {
	case "q", "esc", "ctrl+c":
		return m, tea.Quit
	}
	if m.waiting != "" {
		return m, nil // the quit keys alone, until the answer comes
	}
	if step, ok := steps[name]; ok {
		switch {
		case m.confirming != "":
			m.choice = clamp(m.choice+step, 0, len(confirmChoices)-1)
		case m.listing:
			m.cursor = clamp(m.listCursor()+step, 0, max(len(routesOf(m.status))-1, 0))
		default:
			m.move(step)
		}
		return m, nil
	}
	if name == "enter" {
		if m.confirming != "" {
			return m.decide(m.choice)
		}
		if m.listing {
			return m.pick(m.listCursor() + 1)
		}
		// The key of the selected item; with nothing selected, Enter as
		// before.
		items := m.items()
		if i := highlight(items, m.sel, m.selIndex, m.status != nil); i >= 0 {
			name = items[i].key
		}
		if name == "q" {
			return m, tea.Quit
		}
	}
	if i, ok := digit(name); ok && m.confirming != "" {
		return m.decide(i - 1)
	} else if ok && m.listing {
		return m.pick(i)
	}
	asked := m.confirming != ""
	if slices.Contains([]string{"s", "r", "c", "d", "a", "o", "u"}, name) {
		m.confirming = "" // another action, or u again
	}
	switch name {
	case "u":
		m.listing = false
		switch {
		case asked:
		case m.status == nil:
			m.note = needUpdateStatus
		case pendingOf(m.status) == "":
			m.note = noUpdate
		default:
			m.confirming, m.choice = pendingOf(m.status), chooseLater
		}
		return m, nil
	case "s":
		if accelSwitch(m.status) {
			return m.toggleAccel()
		}
		routes := routesOf(m.status)
		switch {
		case len(routes) == 0:
			m.listing, m.note = false, needRoutes
		case m.listing:
			m.listing = false
		default:
			m.listing, m.cursor = true, 0
			if m.status.Route != nil {
				m.cursor = max(slices.Index(routes, *m.status.Route), 0)
			}
		}
		return m, nil
	case "b":
		back := m.back()
		if back == "" {
			break // the hint
		}
		m.watch, m.listing, m.confirming, m.done, m.waiting = nil, false, "", nil, waitingBack
		return m, m.act(actionMsg{action: actionBack, route: back}, control.CmdRoute, control.RouteArgs{Name: back})
	}
	if m.listing && slices.Contains([]string{"r", "c", "d", "a", "o"}, name) {
		m.listing = false // another action
	}
	switch name {
	case "enter":
		if m.status != nil {
			m.enter = true
			return m, tea.Quit
		}
		return m.refresh()
	case "r":
		return m.refresh()
	case "c":
		m.done, m.waiting = nil, waitingUp
		return m, m.act(actionMsg{action: actionUp}, control.CmdUp, nil)
	case "d":
		m.done, m.waiting, m.watch = nil, waitingDown, nil
		return m, m.act(actionMsg{action: actionDown}, control.CmdDown, nil)
	case "o":
		d, ok := desktopOf(m.status)
		if !ok || !m.deps.canOpen() {
			m.note = needDesktop
			return m, nil
		}
		m.done, m.waiting, m.opening = nil, waitingPin, true
		return m, m.checkPin(d)
	case "a":
		// The opposite of what is shown; nothing without a status.
		if m.status == nil {
			m.note = needStatus
			return m, nil
		}
		state := control.SwitchOn
		if m.status.AutoCheck {
			state = control.SwitchOff
		}
		m.done, m.waiting = nil, waitingAuto
		return m, m.act(actionMsg{action: actionAutoCheck, state: state}, control.CmdSetAutoCheck, control.AutoCheckArgs{State: state})
	}
	m.note = keysHint
	return m, nil
}

// move moves the selection of the menu by step, within the menu; with
// nothing selected, down selects the first item and up the last.
func (m *model) move(step int) {
	items := m.items()
	i := highlight(items, m.sel, m.selIndex, m.status != nil)
	switch {
	case i < 0 && step > 0:
		i = 0
	case i < 0:
		i = len(items) - 1
	default:
		i = clamp(i+step, 0, len(items)-1)
	}
	m.sel, m.selIndex = items[i].id, i
}

// listCursor is the cursor of the list, within the routes of the status.
func (m model) listCursor() int {
	return clamp(m.cursor, 0, max(len(routesOf(m.status))-1, 0))
}

// digit returns the number of a digit key from 1 to 9.
func digit(name string) (int, bool) {
	if len(name) != 1 || name[0] < '1' || name[0] > '9' {
		return 0, false
	}
	return int(name[0] - '0'), true
}

// pick sends route with the i-th route of the list, counted from 1, and
// ends the watch of an earlier switch. Whether the tunnel is up, and on
// which route, is taken from the status that shows. [ASSUMPTION]
func (m model) pick(i int) (model, tea.Cmd) {
	routes := routesOf(m.status)
	switch {
	case len(routes) == 0: // the last query failed since the list opened
		m.listing, m.note = false, needRoutes
		return m, nil
	case i > len(routes):
		m.note = listHint
		return m, nil
	}
	msg := actionMsg{action: actionRoute, route: routes[i-1], up: m.status.Tunnel == control.TunnelStateUp}
	if m.status.Route != nil {
		msg.previous = *m.status.Route
	}
	m.listing, m.watch, m.done, m.waiting = false, nil, nil, waitingRoute
	return m, m.act(msg, control.CmdRoute, control.RouteArgs{Name: msg.route})
}

// decide answers the question about the update with the choice i: it sends
// apply-update, or closes the question. The watch of a route switch ends with
// the first, as the tunnel goes down.
func (m model) decide(i int) (model, tea.Cmd) {
	version := m.confirming
	switch i {
	case chooseInstall:
		m.confirming, m.watch, m.done, m.waiting = "", nil, nil, installingText(version)
		// The item goes once the update is installed, and a further Enter
		// must not run the one that takes its place.
		m.sel, m.selIndex = itemEnter, 0
		return m, m.act(actionMsg{action: installText(version), version: version}, control.CmdApplyUpdate, nil)
	case chooseLater:
		m.confirming = ""
	default:
		m.note = confirmHint
	}
	return m, nil
}

// toggleAccel turns 加速 on or off: it selects the route that the item of
// the menu says. No watch follows, as the daemon falls back by itself.
func (m model) toggleAccel() (model, tea.Cmd) {
	if m.status.Route == nil {
		m.note = needTunnel
		return m, nil
	}
	label, route := accelToggle(m.status)
	m.watch, m.done, m.waiting, m.direct = nil, nil, waitingAccelOn, time.Time{}
	if route == bundle.RouteDirect {
		m.waiting = waitingAccelOff
		if a := m.status.RouteActive; a == nil || *a != route {
			m.direct = m.deps.Clock.Now()
		}
	}
	return m, m.act(actionMsg{action: label, route: route}, control.CmdRoute, control.RouteArgs{Name: route})
}

// refresh asks for the status, unless a query runs.
func (m model) refresh() (model, tea.Cmd) {
	if m.querying {
		return m, nil
	}
	return m.ask()
}

func (m model) View() tea.View {
	v := tea.NewView(render(m.view()))
	v.AltScreen = true // nothing is left behind when mosh starts
	return v
}

// view is what the screen shows of m.
func (m model) view() view {
	vw := view{
		status: m.status, failure: m.failure, late: m.late, done: m.done, note: m.note, waiting: m.waiting,
		now: m.now, loc: m.deps.Location, version: m.deps.Version, recovery: m.recovery,
		toDirect: !m.direct.IsZero() && !m.commanding(),
		browser:  m.deps.canOpen(),
		listing:  m.listing, cursor: m.cursor, confirming: m.confirming, choice: m.choice, sel: m.sel, selIndex: m.selIndex,
		width: m.width, height: m.height, colorless: m.colorless,
	}
	if w := m.watch; w != nil && w.prompt {
		vw.back = m.back()
		vw.prompt = noHandshakeText(w.route)
		if w.route == bundle.RouteAccelerated {
			vw.prompt = prompt
		}
	}
	return vw
}

// query asks the daemon for its status, as query seq.
func (m model) query() tea.Cmd {
	d, seq := m.deps, m.seq
	timeout := d.timeoutOf(control.CmdStatus)
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		s, err := control.QueryStatus(ctx, d.Control)
		at := d.Clock.Now()
		var late *control.NoAnswerError
		switch {
		case errors.As(err, &late):
			return statusMsg{seq: seq, late: true, at: at}
		case err != nil:
			return statusMsg{seq: seq, code: control.CodeOf(err), at: at}
		}
		return statusMsg{seq: seq, status: &s, at: at}
	}
}

// act sends a command and answers with msg, which gets the code of its
// answer and the time it came. Only a daemon that could not be reached
// gives DAEMON_NOT_RUNNING: one that took the connection and did not answer
// in time, or whose answer got lost, leaves the outcome to the next status.
func (m model) act(msg actionMsg, cmd string, args any) tea.Cmd {
	d := m.deps
	timeout := d.timeoutOf(cmd)
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		code, err := control.SendCommand(ctx, d.Control, cmd, args)
		msg.at = d.Clock.Now()
		var late *control.NoAnswerError
		switch {
		case errors.As(err, &late):
			msg.late, msg.sent = true, late.Sent
		case err != nil:
			msg.code = control.CodeOf(err)
		default:
			msg.code = code
		}
		return msg
	}
}

// checkPin compares the certificate of d with its pin. The answer carries d,
// the one to start and open: a later status may have another.
func (m model) checkPin(d desktop) tea.Cmd {
	f, timeout := m.deps.Fetcher, pinTimeout
	if m.deps.pinTimeout > 0 {
		timeout = m.deps.pinTimeout
	}
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		got, _ := verify.CheckDesktopPin(ctx, f, d.address, d.pin)
		return pinMsg{desktop: d, pin: got}
	}
}

// start starts d on the workspace unless it runs already. Like open
// it is a command of its own, so that it does not begin once the screen has
// ended.
func (m model) start(d desktop) tea.Cmd {
	p, timeout := m.deps.Procs, verify.StartDesktopTimeout
	if m.deps.startTimeout > 0 {
		timeout = m.deps.startTimeout
	}
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		return startedMsg{address: d.address, start: verify.StartDesktop(ctx, p, d.stateDir, d.vmHostname)}
	}
}

// open opens address in the browser. It is a command of its own after
// start, so that nothing opens once the screen has ended.
func (m model) open(address string) tea.Cmd {
	b := m.deps.Browser
	return func() tea.Msg { return openedMsg{address: address, err: b.Open(address)} }
}

// wait ends the watch id after watchTime on the clock of deps. A watch
// that ended before leaves its timer to run out; its message is dropped.
func (m model) wait(id int) tea.Cmd {
	c := m.deps.Clock
	return func() tea.Msg {
		<-c.NewTimer(watchTime).C()
		return watchMsg{id: id}
	}
}

// tick waits for the next refresh.
func (m model) tick() tea.Cmd { return m.after(refreshInterval, tickMsg{}) }

// after gives msg once d has passed on the clock of deps.
func (m model) after(d time.Duration, msg tea.Msg) tea.Cmd {
	c := m.deps.Clock
	return func() tea.Msg {
		<-c.NewTimer(d).C()
		return msg
	}
}
