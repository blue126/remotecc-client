package tui

import (
	"context"
	"errors"
	"io"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/blue126/remotecc-client/internal/core/codes"
	"github.com/blue126/remotecc-client/internal/core/control"
	"github.com/blue126/remotecc-client/internal/port"
)

// Bounds of the requests, connection included. [ASSUMPTION]
const (
	// queryTimeout bounds a status query.
	queryTimeout = 30 * time.Second
	// actionTimeout bounds a command: SendCommand bounds the handshake and
	// the answer, and this the rest.
	actionTimeout = control.CommandTimeout + 2*control.ClientTimeout
)

// refreshInterval is how often the screen asks for the status by itself,
// so that a handshake that grows old shows without a key. [ASSUMPTION]
const refreshInterval = 5 * time.Second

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
}

// Run shows the status screen, full screen, with in as the keyboard and out
// as the terminal, and gives the terminal back as it was when it ends.
//
// Enter, with a status known, ends it with that status and true; q or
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
		code   codes.Code // of the failure, when status is nil
		at     time.Time
	}
	// actionMsg is the answer to a command.
	actionMsg struct {
		action string
		code   codes.Code
	}
	// tickMsg is the time to ask for the status again.
	tickMsg struct{}
)

// model is the state of the screen. Its methods take and return copies.
type model struct {
	deps     Deps
	recovery string

	status  *control.StatusData // nil when the last query failed with failure
	failure codes.Code
	now     time.Time // of the status
	done    *outcome  // the answer to the last action
	hint    bool      // the last key was none of the keys

	querying bool   // the query of seq runs
	seq      int    // the number of the latest query; earlier answers are dropped
	waiting  string // the text of the action that runs, empty without one
	enter    bool   // the employee enters the workspace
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
		m.status, m.failure, m.now = msg.status, msg.code, msg.at
		return m, nil
	case actionMsg:
		m.waiting = ""
		m.done = &outcome{action: msg.action, code: msg.code}
		return m.ask()
	case tickMsg:
		if m.querying || m.waiting != "" {
			return m, m.tick()
		}
		m, cmd := m.ask()
		return m, tea.Batch(cmd, m.tick())
	case tea.KeyPressMsg:
		return m.key(msg)
	}
	return m, nil
}

// key handles one key.
func (m model) key(k tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	name := strings.ToLower(k.String())
	m.hint = false
	switch name {
	case "q", "ctrl+c":
		return m, tea.Quit
	}
	if m.waiting != "" {
		return m, nil // q alone, until the answer comes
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
		return m, m.act(actionUp, control.CmdUp, nil)
	case "d":
		m.done, m.waiting = nil, waitingDown
		return m, m.act(actionDown, control.CmdDown, nil)
	case "a":
		// The opposite of what is shown; on when nothing is.
		state := control.SwitchOn
		if m.status != nil && m.status.AutoCheck {
			state = control.SwitchOff
		}
		m.done, m.waiting = nil, waitingAuto
		return m, m.act(actionAutoCheck, control.CmdSetAutoCheck, control.AutoCheckArgs{State: state})
	}
	m.hint = true
	return m, nil
}

// refresh asks for the status, unless a query runs.
func (m model) refresh() (tea.Model, tea.Cmd) {
	if m.querying {
		return m, nil
	}
	return m.ask()
}

func (m model) View() tea.View {
	v := tea.NewView(render(view{
		status: m.status, failure: m.failure, done: m.done, hint: m.hint, waiting: m.waiting,
		now: m.now, loc: m.deps.Location, version: m.deps.Version, recovery: m.recovery,
	}))
	v.AltScreen = true // nothing is left behind when mosh starts
	return v
}

// query asks the daemon for its status, as query seq.
func (m model) query() tea.Cmd {
	d, seq := m.deps, m.seq
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), queryTimeout)
		defer cancel()
		s, err := control.QueryStatus(ctx, d.Control)
		at := d.Clock.Now()
		if err != nil {
			return statusMsg{seq: seq, code: control.CodeOf(err), at: at}
		}
		return statusMsg{seq: seq, status: &s, at: at}
	}
}

// act sends a command and answers with the code of its answer.
func (m model) act(action, cmd string, args any) tea.Cmd {
	d := m.deps
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), actionTimeout)
		defer cancel()
		code, err := control.SendCommand(ctx, d.Control, cmd, args)
		if err != nil {
			code = control.CodeOf(err)
		}
		return actionMsg{action: action, code: code}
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
