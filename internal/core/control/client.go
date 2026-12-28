package control

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/blue126/remotecc-client/internal/core/codes"
	"github.com/blue126/remotecc-client/internal/port"
)

// ClientTimeout is the longest a client waits for one answer of the daemon,
// the answer to the handshake included. The commands that use it, status
// above all, answer at once; a command that waits, such as up, needs a
// longer one. [ASSUMPTION]
const ClientTimeout = 10 * time.Second

// CommandTimeout is the longest SendCommand waits for the answer to its
// command, but for those of an update (see AnswerTimeout). It is longer than
// the 120 s that up waits for a handshake, so that the answer of up arrives.
// [ASSUMPTION]
const CommandTimeout = 130 * time.Second

// UpdateTimeout is CommandTimeout for check-update and apply-update. A trial
// run and the recovery after it take up to 4 minutes.
const UpdateTimeout = 5 * time.Minute

// AnswerTimeout is the longest SendCommand waits for the answer to cmd.
func AnswerTimeout(cmd string) time.Duration {
	switch cmd {
	case CmdCheckUpdate, CmdApplyUpdate:
		return UpdateTimeout
	}
	return CommandTimeout
}

// Errors of a Client. Their texts are fixed and hold nothing of the daemon.
var (
	// ErrProtocol reports a line of the daemon that breaks the protocol, or
	// a connection that ended before the answer.
	ErrProtocol = errors.New("control: the daemon broke the protocol")
	// ErrVersion reports a daemon whose major version differs.
	ErrVersion = errors.New("control: the daemon speaks another major version")
)

// NoAnswerError reports a daemon that took the connection but gave no answer
// in time, or, once the command was written, no answer that could be read:
// the connection ended, or the answer broke the protocol, as one with a
// newer result code would. A daemon took the connection, so this is no sign
// that none runs; CodeOf still gives DAEMON_NOT_RUNNING for it, and a caller
// that tells the two apart looks for it first. Its error is that of the
// read or write: a context error, or ErrProtocol.
type NoAnswerError struct {
	// Sent says that the command had been written: the daemon may have
	// acted on it, and only a later status shows whether it did.
	Sent bool
	err  error
}

func (e *NoAnswerError) Error() string {
	if e.Sent {
		return "control: the command was sent but its answer was lost: " + e.err.Error()
	}
	return "control: the daemon did not answer in time: " + e.err.Error()
}

func (e *NoAnswerError) Unwrap() error { return e.err }

// unanswered wraps err in a *NoAnswerError when the command was sent, or
// when err is a timeout; other errors are returned as they are.
func unanswered(err error, sent bool) error {
	if err == nil || !sent && !errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	return &NoAnswerError{Sent: sent, err: err}
}

// Refused is the refusal line that a daemon sends in place of its Hello.
type Refused struct {
	// Code is codes.NotAuthorized, codes.ControlBusy or
	// codes.ProtocolMismatch.
	Code codes.Code
}

func (r *Refused) Error() string {
	return "control: the daemon refused the connection: " + string(r.Code)
}

// refusals are the codes a daemon refuses a connection with.
var refusals = []codes.Code{codes.NotAuthorized, codes.ControlBusy, codes.ProtocolMismatch}

// Client is one connection to the daemon, after the handshake. Its methods
// must not be called concurrently.
type Client struct {
	conn    net.Conn
	lines   *lineReader
	timeout time.Duration
	next    int  // the number of the next request
	sent    bool // the request of the last Call was written
}

// Open does the handshake on conn and returns the client. It takes over
// conn: on failure conn is closed.
//
// A refusal of the daemon is a *Refused, even when the Hello of the client
// could not be written: the daemon refuses before it reads anything, and
// may have closed the connection meanwhile. A daemon of another major
// version is ErrVersion; anything else that is not a Hello is ErrProtocol.
// Nothing takes longer than ClientTimeout, nor beyond ctx.
func Open(ctx context.Context, conn net.Conn) (*Client, error) {
	return open(ctx, conn, ClientTimeout)
}

func open(ctx context.Context, conn net.Conn, timeout time.Duration) (*Client, error) {
	c := &Client{conn: conn, lines: &lineReader{r: conn}, timeout: timeout, next: 1}
	stop := c.limit(ctx)
	defer stop()

	hello, err := encode(Hello{V: Version})
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	// Written alongside the read: over a connection without a buffer, a
	// daemon that refuses does not read and the write would block.
	written := make(chan error, 1)
	go func() {
		_, err := conn.Write(hello)
		written <- err
	}()
	line, readErr := c.lines.next()
	var refused *Refused
	if readErr == nil {
		err = parseGreeting(line)
		errors.As(err, &refused)
	}
	if readErr != nil || err != nil {
		// The daemon reads nothing more; this ends a write that waits.
		_ = conn.SetWriteDeadline(time.Unix(1, 0))
	}
	writeErr := <-written
	switch {
	case refused != nil:
		_ = conn.Close()
		return nil, refused
	case readErr != nil:
		_ = conn.Close()
		return nil, c.cause(ctx, readErr)
	case err != nil:
		_ = conn.Close()
		return nil, err
	case writeErr != nil: // a Hello without ours cannot be
		_ = conn.Close()
		return nil, c.cause(ctx, writeErr)
	}
	return c, nil
}

// parseGreeting tells a Hello from a refusal. It returns nil for the Hello
// of a compatible daemon.
func parseGreeting(line []byte) error {
	m, ok := object(line)
	if !ok {
		return ErrProtocol
	}
	if _, isHello := m["v"]; isHello {
		v, ok := text(m["v"])
		major, minor, found := strings.Cut(v, ".")
		if !ok || !found || !isDecimal(major) || !isDecimal(minor) {
			return ErrProtocol
		}
		if own, _, _ := strings.Cut(Version, "."); major != own {
			return ErrVersion
		}
		return nil
	}
	resp, ok := parseResponse(line)
	if !ok || resp.ID != nil {
		return ErrProtocol
	}
	for _, code := range refusals {
		if resp.Code == code {
			return &Refused{Code: code}
		}
	}
	return ErrProtocol
}

// parseResponse decodes a response line. Every key must be there.
func parseResponse(line []byte) (Response, bool) {
	m, ok := object(line)
	if !ok {
		return Response{}, false
	}
	for _, key := range []string{"id", "code", "data", "next"} {
		if _, ok := m[key]; !ok {
			return Response{}, false
		}
	}
	var resp Response
	if json.Unmarshal(line, &resp) != nil {
		return Response{}, false
	}
	if _, ok := codes.Lookup(resp.Code); !ok {
		return Response{}, false
	}
	if d := string(resp.Data); d != "null" && !strings.HasPrefix(d, "{") {
		return Response{}, false
	}
	return resp, true
}

// Call sends one command and returns the response to it, whatever its code.
// args are the arguments of cmd, nil for none. A response that does not
// answer this request is ErrProtocol. Nothing takes longer than the timeout
// of the client, nor beyond ctx. After an error the client is of no use but
// to be closed.
func (c *Client) Call(ctx context.Context, cmd string, args any) (Response, error) {
	stop := c.limit(ctx)
	defer stop()
	c.sent = false
	id := strconv.Itoa(c.next)
	c.next++
	req := Request{ID: id, Cmd: cmd}
	if args != nil {
		raw, err := json.Marshal(args)
		if err != nil {
			return Response{}, err
		}
		req.Args = raw
	}
	line, err := encode(req)
	if err != nil {
		return Response{}, err
	}
	if len(line) > MaxLine {
		return Response{}, ErrProtocol
	}
	if _, err := c.conn.Write(line); err != nil {
		return Response{}, c.cause(ctx, err)
	}
	c.sent = true
	answer, err := c.lines.next()
	if err != nil {
		return Response{}, c.cause(ctx, err)
	}
	resp, ok := parseResponse(answer)
	if !ok || resp.ID == nil || *resp.ID != id {
		return Response{}, ErrProtocol
	}
	return resp, nil
}

// Status asks for the status of the daemon.
func (c *Client) Status(ctx context.Context) (StatusData, error) {
	resp, err := c.Call(ctx, CmdStatus, nil)
	if err != nil {
		return StatusData{}, err
	}
	var data StatusData
	if resp.Code != codes.OK || json.Unmarshal(resp.Data, &data) != nil || string(resp.Data) == "null" {
		return StatusData{}, ErrProtocol
	}
	return data, nil
}

// LogLine is one line of the log of the daemon.
type LogLine struct {
	Text string
	// Truncated says that Text is only the beginning of the line.
	Truncated bool
}

// Logs asks for the recent log of the daemon, page by page, and returns its
// lines, the oldest first. The code is codes.OK once all pages have arrived.
// Any other code is the answer of the daemon to a page, such as
// codes.CommandRejected from a daemon that does not know the command, or
// when the log was rotated away meanwhile; the lines are those until then,
// as they are with an error.
func (c *Client) Logs(ctx context.Context) ([]LogLine, codes.Code, error) {
	var lines []LogLine
	for cursor := ""; ; {
		resp, err := c.Call(ctx, CmdLogs, LogsArgs{Cursor: cursor})
		if err != nil {
			return lines, "", err
		}
		if resp.Code != codes.OK {
			return lines, resp.Code, nil
		}
		var data LogsData
		if json.Unmarshal(resp.Data, &data) != nil || string(resp.Data) == "null" {
			return lines, "", ErrProtocol
		}
		for i, text := range data.Lines {
			lines = append(lines, LogLine{Text: text, Truncated: data.Truncated && i == len(data.Lines)-1})
		}
		if resp.Next == nil {
			return lines, codes.OK, nil
		}
		if !validCursor(*resp.Next) || *resp.Next == cursor {
			return lines, "", ErrProtocol
		}
		cursor = *resp.Next
	}
}

// Close closes the connection.
func (c *Client) Close() error { return c.conn.Close() }

// limit bounds what follows by the timeout and by ctx. The returned function
// ends the limit.
func (c *Client) limit(ctx context.Context) func() {
	deadline := time.Now().Add(c.timeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = c.conn.SetDeadline(deadline)
	cancel := context.AfterFunc(ctx, func() { _ = c.conn.SetDeadline(time.Unix(1, 0)) })
	return func() {
		cancel()
		_ = c.conn.SetDeadline(time.Time{})
	}
}

// cause returns the error of a failed read or write: that of ctx, a timeout,
// or ErrProtocol for a connection that ended.
func (c *Client) cause(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return context.DeadlineExceeded
	}
	return ErrProtocol
}

// QueryStatus connects to the daemon through d and asks for its status once.
// CodeOf gives the result code of an error. A daemon that took the
// connection but did not answer in time is a *NoAnswerError.
func QueryStatus(ctx context.Context, d port.ControlDialer) (StatusData, error) {
	return queryStatus(ctx, d, nil)
}

// LogsResult is what QueryStatusAndLogs got of the log.
type LogsResult struct {
	Lines []LogLine
	// Code is codes.OK when Lines are all of the recent log. Otherwise it
	// says why they are not, as Client.Logs does, or is that of CodeOf when
	// the connection failed on the way.
	Code codes.Code
}

// QueryStatusAndLogs is QueryStatus and then Client.Logs, on the same
// connection. The error is that of the status alone.
func QueryStatusAndLogs(ctx context.Context, d port.ControlDialer) (StatusData, LogsResult, error) {
	var logs LogsResult
	s, err := queryStatus(ctx, d, func(c *Client) {
		var err error
		if logs.Lines, logs.Code, err = c.Logs(ctx); err != nil {
			logs.Code = CodeOf(err)
		}
	})
	return s, logs, err
}

func queryStatus(ctx context.Context, d port.ControlDialer, then func(*Client)) (StatusData, error) {
	conn, err := d.Dial(ctx)
	if err != nil {
		return StatusData{}, err
	}
	c, err := Open(ctx, conn)
	if err != nil {
		return StatusData{}, unanswered(err, false)
	}
	defer c.Close()
	s, err := c.Status(ctx)
	if err == nil && then != nil {
		then(c)
	}
	return s, unanswered(err, false)
}

// SendCommand connects to the daemon through d and sends one command, cmd
// with args (nil for none), and returns the code of the answer, whatever it
// is. The handshake takes no longer than ClientTimeout, the answer no longer
// than AnswerTimeout, and nothing beyond ctx. CodeOf gives the result code
// of an error. A daemon that took the connection but did not answer in time,
// and any failure to read the answer once the command was written, is a
// *NoAnswerError.
func SendCommand(ctx context.Context, d port.ControlDialer, cmd string, args any) (codes.Code, error) {
	return sendCommand(ctx, d, cmd, args, ClientTimeout, AnswerTimeout(cmd))
}

func sendCommand(ctx context.Context, d port.ControlDialer, cmd string, args any, handshake, answer time.Duration) (codes.Code, error) {
	conn, err := d.Dial(ctx)
	if err != nil {
		return "", err
	}
	c, err := open(ctx, conn, handshake)
	if err != nil {
		return "", unanswered(err, false)
	}
	defer c.Close()
	c.timeout = answer
	resp, err := c.Call(ctx, cmd, args)
	if err != nil {
		return "", unanswered(err, c.sent)
	}
	return resp.Code, nil
}

// CodeOf returns the result code for an error of QueryStatus, of SendCommand, of Open or of a
// ControlDialer: NOT_AUTHORIZED for a connection that the system or the
// daemon refused for the account, the code of another refusal,
// PROTOCOL_MISMATCH for another major version, and DAEMON_NOT_RUNNING for
// everything else, since no daemon that works answered. That includes a
// *NoAnswerError, which a caller that can say more looks for first.
func CodeOf(err error) codes.Code {
	var refused *Refused
	switch {
	case err == nil:
		return codes.OK
	case errors.Is(err, port.ErrRefused):
		return codes.NotAuthorized
	case errors.As(err, &refused):
		return refused.Code
	case errors.Is(err, ErrVersion):
		return codes.ProtocolMismatch
	}
	return codes.DaemonNotRunning
}
