package control

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/blue126/remotecc-client/internal/core/bundle"
)

// The commands. There are no others.
const (
	// CmdStatus reports the state of the daemon.
	CmdStatus = "status"
	// CmdUp connects the tunnel.
	CmdUp = "up"
	// CmdDown disconnects the tunnel.
	CmdDown = "down"
	// CmdRoute selects a route.
	CmdRoute = "route"
	// CmdCheckUpdate looks for an update.
	CmdCheckUpdate = "check-update"
	// CmdApplyUpdate installs an update.
	CmdApplyUpdate = "apply-update"
	// CmdSetAutoCheck turns the automatic update check on or off.
	CmdSetAutoCheck = "set-auto-check"
	// CmdLogs returns a page of the log.
	CmdLogs = "logs"
)

// maxCursor is the longest page cursor in bytes.
const maxCursor = 64

// NoArgs are the arguments of a command that has none.
type NoArgs struct{}

// RouteArgs are the arguments of CmdRoute.
type RouteArgs struct {
	// Name is 1 to 32 code points without white space and control
	// characters. It may look like a path or an address: all it may be used
	// for is to find, by equality, a route of the current device. What is
	// resolved is the host of that route.
	Name string `json:"name"`
}

// Switch is the state of something that is on or off.
type Switch string

// Switch values.
const (
	SwitchOn  Switch = "on"
	SwitchOff Switch = "off"
)

// AutoCheckArgs are the arguments of CmdSetAutoCheck.
type AutoCheckArgs struct {
	State Switch `json:"state"`
}

// LogsArgs are the arguments of CmdLogs.
type LogsArgs struct {
	// Cursor is the Next of the previous page, 1 to 64 of the characters
	// A-Z, a-z, 0-9, _ and -. It is empty, and not sent, for the first page.
	Cursor string `json:"cursor,omitempty"`
}

// Args are the arguments of a command.
type Args interface {
	NoArgs | RouteArgs | AutoCheckArgs | LogsArgs
}

// Command describes one command.
type Command struct {
	Name string
	// Args is the zero value of the type of its arguments.
	Args any
}

// Commands returns the table of commands.
func Commands() []Command {
	list := make([]Command, 0, len(commands))
	for _, c := range commands {
		list = append(list, c.Command)
	}
	return list
}

// command is a Command along with the check of its arguments.
type command struct {
	Command
	// check returns the arguments, of the type of Args.
	check func(members) (any, bool)
}

// members are the members of an arguments object. All arguments of all
// commands are strings.
type members map[string]string

var commands = []command{
	define(CmdStatus, noArgs),
	define(CmdUp, noArgs),
	define(CmdDown, noArgs),
	define(CmdRoute, routeArgs),
	define(CmdCheckUpdate, noArgs),
	define(CmdApplyUpdate, noArgs),
	define(CmdSetAutoCheck, autoCheckArgs),
	define(CmdLogs, logsArgs),
}

func define[A Args](name string, check func(members) (A, bool)) command {
	var zero A
	return command{Command{name, zero}, func(m members) (any, bool) { return check(m) }}
}

func lookup(name string) (command, bool) {
	i := slices.IndexFunc(commands, func(c command) bool { return c.Name == name })
	if i < 0 {
		return command{}, false
	}
	return commands[i], true
}

// parseArgs checks args, a JSON object, against c. Unlike the rest of a
// message it is closed: a member that c does not have is refused.
func (c command) parseArgs(args json.RawMessage) (any, bool) {
	m, ok := parseMembers(args)
	if !ok {
		return nil, false
	}
	return c.check(m)
}

// parseMembers decodes a JSON object whose values are strings. jsontext
// refuses equal names, compared after unescaping, and unpaired surrogates.
func parseMembers(args json.RawMessage) (members, bool) {
	dec := jsontext.NewDecoder(bytes.NewReader(args),
		jsontext.AllowDuplicateNames(false), jsontext.AllowInvalidUTF8(false))
	if tok, err := dec.ReadToken(); err != nil || tok.Kind() != jsontext.KindBeginObject {
		return nil, false
	}
	m := members{}
	for dec.PeekKind() != jsontext.KindEndObject {
		tok, err := dec.ReadToken()
		if err != nil {
			return nil, false
		}
		name := tok.String() // a copy; the token dies with the next read
		tok, err = dec.ReadToken()
		if err != nil || tok.Kind() != jsontext.KindString {
			return nil, false
		}
		m[name] = tok.String()
	}
	if _, err := dec.ReadToken(); err != nil {
		return nil, false
	}
	if _, err := dec.ReadToken(); err != io.EOF {
		return nil, false
	}
	return m, true
}

func noArgs(m members) (NoArgs, bool) { return NoArgs{}, len(m) == 0 }

func routeArgs(m members) (RouteArgs, bool) {
	name, ok := m["name"]
	return RouteArgs{Name: name}, ok && len(m) == 1 && validRouteName(name)
}

func autoCheckArgs(m members) (AutoCheckArgs, bool) {
	state := Switch(m["state"])
	return AutoCheckArgs{State: state}, len(m) == 1 && (state == SwitchOn || state == SwitchOff)
}

func logsArgs(m members) (LogsArgs, bool) {
	cursor, ok := m["cursor"]
	if !ok {
		return LogsArgs{}, len(m) == 0
	}
	return LogsArgs{Cursor: cursor}, len(m) == 1 && validCursor(cursor)
}

// validRouteName reports whether a device can have a route of that name.
func validRouteName(name string) bool {
	n := utf8.RuneCountInString(name)
	return n >= 1 && n <= bundle.MaxEndpointNameRunes && !strings.ContainsFunc(name, func(r rune) bool {
		return unicode.Is(unicode.White_Space, r) || unicode.IsControl(r)
	})
}

func validCursor(cursor string) bool {
	if len(cursor) < 1 || len(cursor) > maxCursor {
		return false
	}
	for i := range len(cursor) {
		c := cursor[i]
		switch {
		case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', '0' <= c && c <= '9', c == '_', c == '-':
		default:
			return false
		}
	}
	return true
}

// ErrHandler reports a handler for something that is not a command, or one
// that does not take the arguments of its command.
var ErrHandler = errors.New("control: handler does not match a command")

// Handler executes one command. Handle makes one; the zero value is no
// handler.
type Handler struct {
	// takes reports whether the handler takes arguments of the type of v.
	takes func(v any) bool
	call  func(ctx context.Context, args any) (Result, error)
}

// Handle returns the handler that calls f with the checked arguments of a
// request. Requests of one connection are handled one at a time, those of
// different connections concurrently.
//
// f must return within a bounded time once ctx is cancelled, which happens
// when the server stops and 10 minutes after the request. An error, whatever
// it is, is answered with codes.InternalError; its text is not sent.
//
// Paging is up to f, by the length of the whole encoded response line: one
// longer than MaxLine is answered with codes.InternalError.
func Handle[A Args](f func(ctx context.Context, args A) (Result, error)) Handler {
	if f == nil {
		return Handler{}
	}
	return Handler{
		takes: func(v any) bool { _, ok := v.(A); return ok },
		call:  func(ctx context.Context, args any) (Result, error) { return f(ctx, args.(A)) },
	}
}

// checkHandlers returns ErrHandler unless every handler is one of a command.
func checkHandlers(handlers map[string]Handler) error {
	for name, h := range handlers {
		c, ok := lookup(name)
		if !ok || h.call != nil && !h.takes(c.Args) {
			return fmt.Errorf("%w: %q", ErrHandler, name)
		}
	}
	return nil
}
