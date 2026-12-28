package control

import (
	"bytes"
	"encoding/json"
	"strings"
	"unicode/utf8"

	"github.com/blue126/remotecc-client/internal/core/codes"
)

// Version is the protocol version this server speaks, as major.minor. Peers
// are compatible when their major versions are equal. It is a string in the
// messages because a JSON number does not tell 1.1 from 1.10.
//
// Version 1.0 has the commands of FR-17 and logs; the ones without a handler
// are answered with codes.CommandRejected.
//
// A new command raises the minor version, and so does a new argument of a
// command: arguments are closed, so a client sends a new one only to a server
// whose minor version in the handshake is high enough.
const Version = "1.0"

// MaxLine is the longest line in bytes, including its newline, in either
// direction.
const MaxLine = 4096

// maxID is the longest request ID in bytes.
const maxID = 64

// Hello is the first line of either side.
//
// A server that refuses the connection sends a Response instead; the client
// tells them apart by the key v.
type Hello struct {
	V string `json:"v"`
}

// Request is one command of a client.
type Request struct {
	// ID is 1 to 64 visible ASCII characters and is repeated in the
	// response.
	ID string `json:"id"`
	// Cmd names the command, one of the Cmd constants.
	Cmd string `json:"cmd"`
	// Args is a JSON object, the arguments of the command. A request without
	// args, or with null, has the empty object.
	//
	// Other members of a request than these three are ignored and the last
	// of several equal ones counts; of the arguments, unknown and repeated
	// ones are refused.
	Args json.RawMessage `json:"args,omitempty"`
}

// Response answers one request. Every key is always present.
type Response struct {
	// ID is the ID of the request, or nil when there was no valid one.
	ID *string `json:"id"`
	// Code is the result.
	Code codes.Code `json:"code"`
	// Data is a JSON object, or null.
	Data json.RawMessage `json:"data"`
	// Next is the cursor of the next page, or nil when there is none.
	Next *string `json:"next"`
}

// TunnelState says how far the daemon is with the tunnel. Values may be added.
type TunnelState string

// Tunnel states.
const (
	// TunnelStateDown: disconnected on request.
	TunnelStateDown TunnelState = "down"
	// TunnelStateConnecting: there is no tunnel, but there is to be one.
	TunnelStateConnecting TunnelState = "connecting"
	// TunnelStateUp: there is a tunnel. That says nothing about handshakes.
	TunnelStateUp TunnelState = "up"
)

// AccelJoin says how far the daemon is with joining the route 加速. Values
// may be added.
type AccelJoin string

// States of joining 加速.
const (
	// AccelJoinNone: there is nothing to join: no tunnel, another route is
	// selected, or the device does not have both 加速 and 普通.
	AccelJoinNone AccelJoin = "none"
	// AccelJoinJoining: 加速 was dialled, and neither worked nor failed yet.
	AccelJoinJoining AccelJoin = "joining"
	// AccelJoinJoined: a handshake over 加速 completed.
	AccelJoinJoined AccelJoin = "joined"
	// AccelJoinFailed: probing failed for 10 minutes. The daemon goes on.
	AccelJoinFailed AccelJoin = "failed"
)

// StatusData is the data of a response to CmdStatus. Every key is always
// present; keys may be added.
type StatusData struct {
	// Version is the semver of the daemon.
	Version string `json:"version"`
	// DeviceID is the device of the tunnel, or without one the device that
	// was last read; nil when that did not work or has not happened yet.
	DeviceID *string `json:"device_id"`
	// AutoCheck says whether the daemon looks for updates by itself.
	AutoCheck bool        `json:"auto_check"`
	Tunnel    TunnelState `json:"tunnel"`
	// Route is the name of the selected route of the tunnel, nil without a
	// tunnel. RouteActive is the one that carries its traffic.
	Route *string `json:"route"`
	// LastHandshake is the time of the last handshake of the tunnel as UTC
	// RFC 3339 with seconds, nil when there is none or it is not known.
	LastHandshake *string `json:"last_handshake"`
	// EmployeeStateDir is the employee state directory, as state.json has
	// it.
	EmployeeStateDir string `json:"employee_state_dir"`
	// VMHostname, TLSCertificateSHA256 and DesktopURL are those of the
	// device of DeviceID, as the device bundle has them; nil when DeviceID
	// is.
	VMHostname           *string `json:"vm_hostname"`
	TLSCertificateSHA256 *string `json:"tls_certificate_sha256"`
	DesktopURL           *string `json:"desktop_url"`
	// PendingUpdate is the semver of an update that waits to be installed,
	// nil without one.
	PendingUpdate *string `json:"pending_update"`
	// Routes are the names of the routes of the device of DeviceID, in the
	// order of the device bundle (the first is the default); nil when
	// DeviceID is. A pointer, as the other members that may be null: a
	// client tells a daemon without this member from a device without
	// routes by nil.
	Routes *[]string `json:"routes"`
	// RouteActive is the name of the route that carries the traffic of the
	// tunnel, nil without a tunnel. It differs from Route while the daemon
	// falls back from 加速 to 普通, and stays 普通 while it probes 加速. A
	// daemon before Story 7.3 does not send it.
	RouteActive *string `json:"route_active"`
	// AccelJoin says how far the daemon is with joining 加速; empty from a
	// daemon before Story 7.3, which does not send it.
	AccelJoin AccelJoin `json:"accel_join"`
	// Problem is the result code for why there is no tunnel although there
	// is to be one, when the employee can do something about it:
	// codes.RouteConflict; nil otherwise, and from a daemon before Story 2.2,
	// which does not send it. The code of the response is OK all the same.
	Problem *codes.Code `json:"problem"`
	// UpdateProblem is codes.UpdateRolledBack when the last update was undone
	// and none has waited to be installed since, whatever the state of the
	// tunnel; nil otherwise, and from a daemon before Story 4.4, which does
	// not send it. The code of the response is OK all the same.
	UpdateProblem *codes.Code `json:"update_problem"`
}

// LogsData is the data of a response to CmdLogs: one page of the log. Every
// key is always present; keys may be added.
type LogsData struct {
	// Lines are whole lines of the log, the oldest first, without their
	// newlines.
	Lines []string `json:"lines"`
	// Truncated says that the line of this page is longer than a page: it is
	// the only one, and only its beginning.
	Truncated bool `json:"truncated"`
}

// object decodes line as exactly one JSON object. Keys are kept as they are
// and the last of several equal keys counts.
func object(line []byte) (map[string]json.RawMessage, bool) {
	if !utf8.Valid(line) {
		return nil, false
	}
	var m map[string]json.RawMessage
	if json.Unmarshal(line, &m) != nil || m == nil {
		return nil, false
	}
	return m, true
}

// text decodes a JSON string.
func text(raw json.RawMessage) (string, bool) {
	if len(raw) == 0 || raw[0] != '"' {
		return "", false
	}
	var s string
	if json.Unmarshal(raw, &s) != nil {
		return "", false
	}
	return s, true
}

// parseHello reports whether line is a Hello of a compatible client.
func parseHello(line []byte) bool {
	m, ok := object(line)
	if !ok {
		return false
	}
	v, ok := text(m["v"])
	if !ok {
		return false
	}
	major, minor, ok := strings.Cut(v, ".")
	if !ok || !isDecimal(major) || !isDecimal(minor) {
		return false
	}
	own, _, _ := strings.Cut(Version, ".")
	return major == own
}

// parseRequest decodes line. id is the ID to answer with; it can be known
// even when the request is not valid.
func parseRequest(line []byte) (req Request, id *string, ok bool) {
	m, ok := object(line)
	if !ok {
		return Request{}, nil, false
	}
	given, ok := text(m["id"])
	if !ok || !validID(given) {
		return Request{}, nil, false
	}
	cmd, ok := text(m["cmd"])
	if !ok {
		return Request{}, &given, false
	}
	args := m["args"]
	switch {
	case len(args) == 0 || string(args) == "null":
		args = json.RawMessage("{}")
	case args[0] != '{':
		return Request{}, &given, false
	}
	return Request{ID: given, Cmd: cmd, Args: args}, &given, true
}

func validID(id string) bool {
	if len(id) < 1 || len(id) > maxID {
		return false
	}
	for i := range len(id) {
		if id[i] <= ' ' || id[i] > '~' {
			return false
		}
	}
	return true
}

// isDecimal reports whether s is a decimal number without leading zeros.
func isDecimal(s string) bool {
	if s == "" || len(s) > 1 && s[0] == '0' {
		return false
	}
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// encode returns v as one line of JSON, newline included.
func encode(v any) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false) // strings go back the way they came
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// failure returns the line of a response that has nothing but a code. It
// always fits.
func failure(id *string, code codes.Code) []byte {
	line, err := encode(Response{ID: id, Code: code})
	if err != nil {
		panic("control: " + err.Error()) // strings and nulls cannot fail
	}
	return line
}

// longestID is a request ID whose encoding is the longest: every character of
// it is escaped.
var longestID = strings.Repeat(`"`, maxID)

// Fits reports whether the response line with res is at most MaxLine bytes,
// whatever the ID of the request. A handler that pages asks it.
func Fits(res Result) bool {
	_, ok := success(longestID, res)
	return ok
}

// success returns the line of a response with the result of a handler, or
// false when the result cannot be sent.
func success(id string, res Result) ([]byte, bool) {
	if _, ok := codes.Lookup(res.Code); !ok {
		return nil, false
	}
	data, err := encode(res.Data)
	if err != nil {
		return nil, false
	}
	data = bytes.TrimSpace(data)
	if !bytes.HasPrefix(data, []byte("{")) && string(data) != "null" {
		return nil, false
	}
	resp := Response{ID: &id, Code: res.Code, Data: data}
	if res.Next != "" {
		resp.Next = &res.Next
	}
	line, err := encode(resp)
	if err != nil || len(line) > MaxLine {
		return nil, false
	}
	return line, true
}
