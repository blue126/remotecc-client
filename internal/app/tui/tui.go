package tui

import (
	"context"
	"errors"
	"io"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"github.com/blue126/remotecc-client/internal/core/codes"
	"github.com/blue126/remotecc-client/internal/core/control"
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
)

// refreshInterval is how often the screen asks for the status by itself,
// so that a handshake that grows old shows without a key. [ASSUMPTION]
const refreshInterval = 5 * time.Second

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
	// Location is the zone of the times shown; nil is UTC.
	Location *time.Location
	// Version is the version of this program.
	Version string

	// options are added to those of the program; tests set a window size,
	// which a terminal gives by itself.
	options []tea.ProgramOption
	// queryTimeout and actionTimeout, when set, replace those of the
	// package; tests shorten them.
	queryTimeout, actionTimeout time.Duration
}

// timeouts returns the bounds of a query and of a command.
func (d Deps) timeouts() (query, action time.Duration) {
	query, action = queryTimeout, actionTimeout
	if d.queryTimeout > 0 {
		query = d.queryTimeout
	}
	if d.actionTimeout > 0 {
		action = d.actionTimeout
	}
	return query, action
}

// Run shows the status screen, full screen, with in as the keyboard and out
// as the terminal, and gives the terminal back as it was when it ends.
//
// Enter, with a status known, ends it with that status and true; q, Esc or
// Ctrl-C end it with false. The error says that the screen could not run.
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
	}
	// tickMsg is the time to ask for the status again.
	tickMsg struct{}
	// watchMsg is the end of the time a watch waits for a handshake.
	watchMsg struct{ id int }
)

// accelerated is the name of the route that needs the network to be
// confirmed on the personal page (FR-21): the name wsctl's
// ROUTE_ACCELERATED signs.
const accelerated = "加速"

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
	enter    bool   // the employee enters the workspace

	listing bool   // the list of routes shows
	watch   *watch // the watch of the last route switch, nil without one
	watches int    // the id of the latest watch; a message of an earlier one is dropped

	width, height int  // of the window, 0 until the program gives them
	colorless     bool // the terminal shows no colours
}

func newModel(d Deps) model {
	return model{deps: d, recovery: recovery, querying: true, seq: 1}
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
	switch msg := msg.(type) {
	case statusMsg:
		if msg.seq != m.seq {
			return m, nil // the status from before a later query or action
		}
		m.querying = false
		m.status, m.failure, m.late, m.now = msg.status, msg.code, msg.late, msg.at
		if len(routesOf(m.status)) == 0 {
			m.listing = false // nothing to pick from; s gives the note
		}
		m.follow()
		return m, nil
	case actionMsg:
		m.waiting = ""
		m.done = &outcome{action: msg.action, code: msg.code, late: msg.late, sent: msg.sent}
		if msg.action == actionAutoCheck && !msg.late && msg.code == codes.OK && m.status != nil {
			// The value set until the next status shows it, so that a again
			// sends the opposite of it.
			s := *m.status
			s.AutoCheck = msg.state == control.SwitchOn
			m.status = &s
		}
		if msg.action == actionRoute && !msg.late && msg.code == codes.RouteChanged {
			switch {
			case !msg.up:
				m.done.after = notUpText(msg.route)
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
		if m.waiting != "" {
			return m, nil // the status after the action decides
		}
		return m.ask() // the answer to it decides, even a failure
	case tickMsg:
		if m.querying || m.waiting != "" {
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

// follow applies the status just taken to the watch: a handshake later
// than the switch ends it, prompt included; without one, a watch that is
// due prompts. A failed query has no handshake. The handshake has whole
// seconds, cut off: one in the second of the answer may be later than the
// answer, and counts.
func (m *model) follow() {
	w := m.watch
	if w == nil {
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

// key handles one key.
func (m model) key(k tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	name := keyName(k)
	m.note = ""
	switch name {
	case "q", "esc", "ctrl+c":
		return m, tea.Quit
	}
	if m.waiting != "" {
		return m, nil // the quit keys alone, until the answer comes
	}
	if i, ok := digit(name); ok && m.listing {
		return m.pick(i)
	}
	switch name {
	case "s":
		switch {
		case len(routesOf(m.status)) == 0:
			m.listing, m.note = false, needRoutes
		case m.listing:
			m.listing = false
		default:
			m.listing = true
		}
		return m, nil
	case "b":
		if m.watch == nil || !m.watch.prompt {
			break // the hint
		}
		back := m.watch.previous
		m.watch, m.listing, m.done, m.waiting = nil, false, nil, waitingBack
		return m, m.act(actionMsg{action: actionBack, route: back}, control.CmdRoute, control.RouteArgs{Name: back})
	}
	if m.listing && slices.Contains([]string{"enter", "r", "c", "d", "a"}, name) {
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
func (m model) pick(i int) (tea.Model, tea.Cmd) {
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

// refresh asks for the status, unless a query runs.
func (m model) refresh() (tea.Model, tea.Cmd) {
	if m.querying {
		return m, nil
	}
	return m.ask()
}

func (m model) View() tea.View {
	vw := view{
		status: m.status, failure: m.failure, late: m.late, done: m.done, note: m.note, waiting: m.waiting,
		now: m.now, loc: m.deps.Location, version: m.deps.Version, recovery: m.recovery, listing: m.listing,
		width: m.width, height: m.height, colorless: m.colorless,
	}
	if w := m.watch; w != nil && w.prompt {
		vw.back = w.previous
		vw.prompt = noHandshakeText(w.route)
		if w.route == accelerated {
			vw.prompt = prompt
		}
	}
	v := tea.NewView(render(vw))
	v.AltScreen = true // nothing is left behind when mosh starts
	return v
}

// query asks the daemon for its status, as query seq.
func (m model) query() tea.Cmd {
	d, seq := m.deps, m.seq
	timeout, _ := d.timeouts()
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
	_, timeout := d.timeouts()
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

// wait ends the watch id after watchTime on the clock of deps. A watch
// that ended before leaves its timer to run out; its message is dropped.
func (m model) wait(id int) tea.Cmd {
	c := m.deps.Clock
	return func() tea.Msg {
		<-c.NewTimer(watchTime).C()
		return watchMsg{id: id}
	}
}

// tick waits for the next refresh on the clock of deps.
func (m model) tick() tea.Cmd {
	c := m.deps.Clock
	return func() tea.Msg {
		<-c.NewTimer(refreshInterval).C()
		return tickMsg{}
	}
}
