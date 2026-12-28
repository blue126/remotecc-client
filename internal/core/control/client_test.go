package control

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/blue126/remotecc-client/internal/core/codes"
	"github.com/blue126/remotecc-client/internal/port"
	"github.com/blue126/remotecc-client/internal/port/fake"
)

// scripted returns the client end of a connection whose other end runs
// daemon, which closes it when done.
func scripted(t *testing.T, daemon func(conn net.Conn, r *bufio.Reader)) net.Conn {
	t.Helper()
	client, server := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer server.Close()
		daemon(server, bufio.NewReader(server))
	}()
	t.Cleanup(func() {
		_ = client.Close()
		<-done
	})
	return client
}

// greets reads the Hello of the client and answers with line.
func greets(line string) func(net.Conn, *bufio.Reader) {
	return func(conn net.Conn, r *bufio.Reader) {
		if _, err := r.ReadString('\n'); err == nil {
			_, _ = conn.Write([]byte(line + "\n"))
		}
	}
}

// says writes line at once, without reading, as a daemon that refuses.
func says(line string) func(net.Conn, *bufio.Reader) {
	return func(conn net.Conn, _ *bufio.Reader) { _, _ = conn.Write([]byte(line + "\n")) }
}

func TestClientStatusFromServer(t *testing.T) {
	h := start(t, options{handlers: map[string]Handler{CmdStatus: Handle(
		func(context.Context, NoArgs) (Result, error) {
			device := "demo"
			return Result{Code: codes.OK, Data: StatusData{Version: "1.2.3", DeviceID: &device, Tunnel: TunnelStateUp, EmployeeStateDir: "/s/demo"}}, nil
		})}})
	ctx := context.Background()
	conn, _, err := h.lis.Dial(ctx, employee)
	if err != nil {
		t.Fatal(err)
	}
	c, err := Open(ctx, conn)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for range 2 { // one connection, several requests
		s, err := c.Status(ctx)
		if err != nil || s.Version != "1.2.3" || *s.DeviceID != "demo" || s.Tunnel != TunnelStateUp || s.EmployeeStateDir != "/s/demo" {
			t.Errorf("%+v, %v", s, err)
		}
	}
	resp, err := c.Call(ctx, CmdRoute, RouteArgs{Name: "x"})
	if err != nil || resp.Code != codes.CommandRejected || resp.ID == nil || *resp.ID != "3" {
		t.Errorf("%+v, %v", resp, err)
	}
}

func TestClientRefusedByServer(t *testing.T) {
	h := start(t, options{})
	ctx := context.Background()
	conn, _, err := h.lis.Dial(ctx, port.Identity{Kind: port.IdentityUID, Value: "777"})
	if err != nil {
		t.Fatal(err)
	}
	_, err = Open(ctx, conn)
	var refused *Refused
	if !errors.As(err, &refused) || refused.Code != codes.NotAuthorized || CodeOf(err) != codes.NotAuthorized {
		t.Errorf("%v", err)
	}
}

func TestClientGreetings(t *testing.T) {
	for name, tc := range map[string]struct {
		daemon func(net.Conn, *bufio.Reader)
		want   codes.Code
		is     error
	}{
		"hello":              {greets(`{"v":"1.0"}`), codes.OK, nil},
		"newer minor":        {greets(`{"v":"1.7","extra":true}`), codes.OK, nil},
		"not authorized":     {says(denied), codes.NotAuthorized, nil},
		"busy":               {says(busy), codes.ControlBusy, nil},
		"version mismatch":   {greets(mismatch), codes.ProtocolMismatch, nil},
		"other major":        {greets(`{"v":"2.0"}`), codes.ProtocolMismatch, ErrVersion},
		"bad version":        {greets(`{"v":"1"}`), codes.DaemonNotRunning, ErrProtocol},
		"number version":     {greets(`{"v":1.0}`), codes.DaemonNotRunning, ErrProtocol},
		"refusal with an id": {says(`{"id":"1","code":"NOT_AUTHORIZED","data":null,"next":null}`), codes.DaemonNotRunning, ErrProtocol},
		"other code":         {says(rejected), codes.DaemonNotRunning, ErrProtocol},
		"refusal OK":         {says(`{"id":null,"code":"OK","data":null,"next":null}`), codes.DaemonNotRunning, ErrProtocol},
		"missing key":        {says(`{"id":null,"code":"NOT_AUTHORIZED","data":null}`), codes.DaemonNotRunning, ErrProtocol},
		"unknown code":       {says(`{"id":null,"code":"NOT_A_CODE","data":null,"next":null}`), codes.DaemonNotRunning, ErrProtocol},
		"garbage":            {says(`hello`), codes.DaemonNotRunning, ErrProtocol},
		"closed":             {func(net.Conn, *bufio.Reader) {}, codes.DaemonNotRunning, ErrProtocol},
		"line too long":      {says(string(make([]byte, MaxLine))), codes.DaemonNotRunning, ErrProtocol},
	} {
		t.Run(name, func(t *testing.T) {
			c, err := Open(context.Background(), scripted(t, tc.daemon))
			if got := CodeOf(err); got != tc.want {
				t.Errorf("%v: code %s, want %s", err, got, tc.want)
			}
			if tc.is != nil && !errors.Is(err, tc.is) {
				t.Errorf("%v, want %v", err, tc.is)
			}
			if (c == nil) == (err == nil) {
				t.Errorf("client %v with error %v", c, err)
			}
		})
	}
}

// failingConn cannot be written to, but can be read.
type failingConn struct{ net.Conn }

func (failingConn) Write([]byte) (int, error) { return 0, errors.New("broken pipe") }

// TestClientReadsRefusalAfterWriteFailure: the daemon refuses and closes
// before the Hello arrives; the refusal still counts.
func TestClientReadsRefusalAfterWriteFailure(t *testing.T) {
	conn := scripted(t, says(denied))
	_, err := Open(context.Background(), failingConn{conn})
	if CodeOf(err) != codes.NotAuthorized {
		t.Errorf("%v", err)
	}
	conn = scripted(t, says(`{"v":"1.0"}`))
	if _, err := Open(context.Background(), failingConn{conn}); err == nil || CodeOf(err) != codes.DaemonNotRunning {
		t.Errorf("a Hello without ours: %v", err)
	}
}

func TestClientTimeout(t *testing.T) {
	silent := func(_ net.Conn, r *bufio.Reader) { _, _ = r.ReadString('\n'); _, _ = r.ReadString('\n') }
	begin := time.Now()
	_, err := open(context.Background(), scripted(t, silent), 50*time.Millisecond)
	if !errors.Is(err, context.DeadlineExceeded) || CodeOf(err) != codes.DaemonNotRunning {
		t.Errorf("%v", err)
	}
	if time.Since(begin) > 5*time.Second {
		t.Errorf("took %v", time.Since(begin))
	}

	// A daemon that greets and then never answers.
	conn := scripted(t, func(conn net.Conn, r *bufio.Reader) {
		greets(`{"v":"1.0"}`)(conn, r)
		_, _ = r.ReadString('\n')
		_, _ = r.ReadString('\n')
	})
	c, err := open(context.Background(), conn, 50*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Status(context.Background()); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("%v", err)
	}
	if ClientTimeout != 10*time.Second {
		t.Errorf("timeout %v", ClientTimeout)
	}
}

func TestClientCancel(t *testing.T) {
	silent := func(_ net.Conn, r *bufio.Reader) { _, _ = r.ReadString('\n'); _, _ = r.ReadString('\n') }
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(20*time.Millisecond, cancel)
	if _, err := Open(ctx, scripted(t, silent)); !errors.Is(err, context.Canceled) {
		t.Errorf("%v", err)
	}
}

func TestClientResponses(t *testing.T) {
	for name, tc := range map[string]struct {
		answer string
		ok     bool
	}{
		"status":         {`{"id":"1","code":"OK","data":{"version":"1.2.3","tunnel":"up","new":1},"next":null}`, true},
		"other id":       {`{"id":"2","code":"OK","data":{"version":"1.2.3"},"next":null}`, false},
		"null id":        {`{"id":null,"code":"COMMAND_REJECTED","data":null,"next":null}`, false},
		"not OK":         {`{"id":"1","code":"INTERNAL_ERROR","data":null,"next":null}`, false},
		"null data":      {`{"id":"1","code":"OK","data":null,"next":null}`, false},
		"array data":     {`{"id":"1","code":"OK","data":[],"next":null}`, false},
		"wrong type":     {`{"id":"1","code":"OK","data":{"tunnel":1},"next":null}`, false},
		"without next":   {`{"id":"1","code":"OK","data":{}}`, false},
		"garbage":        {`]`, false},
		"closed instead": {``, false},
	} {
		t.Run(name, func(t *testing.T) {
			conn := scripted(t, func(conn net.Conn, r *bufio.Reader) {
				greets(`{"v":"1.0"}`)(conn, r)
				if _, err := r.ReadString('\n'); err == nil && tc.answer != "" {
					_, _ = conn.Write([]byte(tc.answer + "\n"))
				}
			})
			c, err := Open(context.Background(), conn)
			if err != nil {
				t.Fatal(err)
			}
			s, err := c.Status(context.Background())
			if (err == nil) != tc.ok {
				t.Errorf("%+v, %v", s, err)
			}
			if err != nil && CodeOf(err) != codes.DaemonNotRunning {
				t.Errorf("code %s", CodeOf(err))
			}
		})
	}
}

func TestCodeOf(t *testing.T) {
	for err, want := range map[error]codes.Code{
		nil:                                           codes.OK,
		fmt.Errorf("x: %w", port.ErrNoEndpoint):       codes.DaemonNotRunning,
		fmt.Errorf("x: %w", port.ErrRefused):          codes.NotAuthorized,
		&Refused{Code: codes.ControlBusy}:             codes.ControlBusy,
		fmt.Errorf("x: %w", ErrVersion):               codes.ProtocolMismatch,
		ErrProtocol:                                   codes.DaemonNotRunning,
		context.DeadlineExceeded:                      codes.DaemonNotRunning,
		errors.New("anything"):                        codes.DaemonNotRunning,
		fmt.Errorf("%w", fake.ErrControlNotListening): codes.DaemonNotRunning,
	} {
		if got := CodeOf(err); got != want {
			t.Errorf("%v: %s, want %s", err, got, want)
		}
	}
}

func TestQueryStatus(t *testing.T) {
	h := start(t, options{})
	d := &fake.ControlDialer{Listener: h.lis, Peer: employee}
	s, err := QueryStatus(context.Background(), d)
	if err != nil || s.Version != "1.2.3" {
		t.Errorf("%+v, %v", s, err)
	}
	if _, err := QueryStatus(context.Background(), &fake.ControlDialer{}); CodeOf(err) != codes.DaemonNotRunning {
		t.Errorf("%v", err)
	}
	if _, err := QueryStatus(context.Background(), &fake.ControlDialer{Err: port.ErrRefused}); CodeOf(err) != codes.NotAuthorized {
		t.Errorf("%v", err)
	}
}

func TestSendCommand(t *testing.T) {
	got := make(chan AutoCheckArgs, 1)
	h := start(t, options{handlers: map[string]Handler{CmdSetAutoCheck: Handle(
		func(_ context.Context, args AutoCheckArgs) (Result, error) {
			got <- args
			return Result{Code: codes.InternalError}, nil
		})}})
	d := &fake.ControlDialer{Listener: h.lis, Peer: employee}
	code, err := SendCommand(context.Background(), d, CmdSetAutoCheck, AutoCheckArgs{State: SwitchOff})
	if err != nil || code != codes.InternalError {
		t.Errorf("%s, %v", code, err)
	}
	if args := <-got; args.State != SwitchOff {
		t.Errorf("args %+v", args)
	}
	// Without a handler: the code of the daemon, not an error.
	if code, err := SendCommand(context.Background(), d, CmdUp, nil); err != nil || code != codes.CommandRejected {
		t.Errorf("%s, %v", code, err)
	}
	for _, tc := range []struct {
		d    *fake.ControlDialer
		want codes.Code
	}{
		{&fake.ControlDialer{}, codes.DaemonNotRunning},
		{&fake.ControlDialer{Err: port.ErrRefused}, codes.NotAuthorized},
		{&fake.ControlDialer{Handler: func(c net.Conn) {
			_, _ = c.Write([]byte(`{"id":null,"code":"CONTROL_BUSY","data":null,"next":null}` + "\n"))
			_ = c.Close()
		}}, codes.ControlBusy},
	} {
		if _, err := SendCommand(context.Background(), tc.d, CmdDown, nil); CodeOf(err) != tc.want {
			t.Errorf("%v: %s, want %s", err, CodeOf(err), tc.want)
		}
	}
}

// The answer may take longer than the handshake may: up waits for a
// handshake of the tunnel.
func TestSendCommandWaitsLongerForTheAnswer(t *testing.T) {
	if CommandTimeout <= 120*time.Second || CommandTimeout <= ClientTimeout {
		t.Errorf("timeout %v", CommandTimeout)
	}
	late := func(conn net.Conn) {
		defer conn.Close()
		r := bufio.NewReader(conn)
		greets(`{"v":"1.0"}`)(conn, r)
		if _, err := r.ReadString('\n'); err != nil {
			return
		}
		time.Sleep(200 * time.Millisecond)
		_, _ = conn.Write([]byte(`{"id":"1","code":"TUNNEL_DOWN","data":null,"next":null}` + "\n"))
	}
	d := &fake.ControlDialer{Handler: late}
	code, err := sendCommand(context.Background(), d, CmdUp, nil, 50*time.Millisecond, 5*time.Second)
	if err != nil || code != codes.TunnelDown {
		t.Errorf("%s, %v", code, err)
	}
	// An answer that comes too late.
	if _, err := sendCommand(context.Background(), d, CmdUp, nil, time.Second, 50*time.Millisecond); !errors.Is(err, context.DeadlineExceeded) ||
		CodeOf(err) != codes.DaemonNotRunning {
		t.Errorf("%v", err)
	}
	// A handshake that comes too late.
	silent := func(conn net.Conn) {
		defer conn.Close()
		_, _ = bufio.NewReader(conn).ReadString('\n')
		time.Sleep(time.Second)
	}
	begin := time.Now()
	if _, err := sendCommand(context.Background(), &fake.ControlDialer{Handler: silent}, CmdUp, nil, 50*time.Millisecond, 5*time.Second); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("%v", err)
	}
	if time.Since(begin) > 900*time.Millisecond {
		t.Errorf("took %v", time.Since(begin))
	}
	d.Wait()
}

// The commands of an update have longer: a trial run of 2 minutes and a
// recovery of 2 minutes fit in.
func TestAnswerTimeout(t *testing.T) {
	for _, c := range []string{CmdStatus, CmdUp, CmdDown, CmdRoute, CmdSetAutoCheck, CmdLogs} {
		if got := AnswerTimeout(c); got != CommandTimeout {
			t.Errorf("%s: %v", c, got)
		}
	}
	for _, c := range []string{CmdCheckUpdate, CmdApplyUpdate} {
		if got := AnswerTimeout(c); got != 5*time.Minute {
			t.Errorf("%s: %v", c, got)
		}
	}
	if UpdateTimeout >= requestTimeout {
		t.Errorf("the daemon ends a request after %v, before the client gives up", requestTimeout)
	}
}

// dialAs dials the server of h as peer.
type dialAs struct {
	h    *harness
	peer port.Identity
}

func (d dialAs) Dial(ctx context.Context) (net.Conn, error) {
	conn, _, err := d.h.lis.Dial(ctx, d.peer)
	return conn, err
}

// Another account gets NOT_AUTHORIZED for the commands of an update, and
// their handlers are not called; the employee's are.
func TestUpdateCommandsOfAnotherAccount(t *testing.T) {
	var calls atomic.Int32
	handler := Handle(func(context.Context, NoArgs) (Result, error) {
		calls.Add(1)
		return Result{Code: codes.OK}, nil
	})
	h := start(t, options{handlers: map[string]Handler{CmdCheckUpdate: handler, CmdApplyUpdate: handler}})
	ctx := context.Background()
	for _, cmd := range []string{CmdCheckUpdate, CmdApplyUpdate} {
		if _, err := SendCommand(ctx, dialAs{h, port.Identity{Kind: port.IdentityUID, Value: "777"}}, cmd, nil); CodeOf(err) != codes.NotAuthorized {
			t.Errorf("%s: %v", cmd, err)
		}
		if n := calls.Swap(0); n != 0 {
			t.Errorf("%s: %d calls for another account", cmd, n)
		}
		if code, err := SendCommand(ctx, dialAs{h, employee}, cmd, nil); err != nil || code != codes.OK || calls.Swap(0) != 1 {
			t.Errorf("%s of the employee: %s, %v", cmd, code, err)
		}
	}
}

// A daemon that took the connection and then did not answer in time, or
// whose answer to a command that was written got lost, is a NoAnswerError,
// with Sent once the command was written; a dial that fails and a refusal
// are not.
func TestNoAnswer(t *testing.T) {
	// answers runs a daemon that greets, reads the request and then calls
	// after.
	answers := func(after func(conn net.Conn)) *fake.ControlDialer {
		return &fake.ControlDialer{Handler: func(conn net.Conn) {
			defer conn.Close()
			r := bufio.NewReader(conn)
			greets(`{"v":"1.0"}`)(conn, r)
			if _, err := r.ReadString('\n'); err != nil {
				return
			}
			after(conn)
		}}
	}
	waits := func(conn net.Conn) { _, _ = conn.Read(make([]byte, 1)) } // until the client gives up
	silent := &fake.ControlDialer{Handler: func(conn net.Conn) {
		defer conn.Close()
		_, _ = bufio.NewReader(conn).ReadString('\n')
		_, _ = conn.Read(make([]byte, 1))
	}}
	for name, tc := range map[string]struct {
		d        *fake.ControlDialer
		noAnswer bool
		sent     bool
	}{
		"no handshake":    {silent, true, false},
		"late answer":     {answers(waits), true, true},
		"connection ends": {answers(func(net.Conn) {}), true, true},
		"newer code": {answers(func(conn net.Conn) {
			_, _ = conn.Write([]byte(`{"id":"1","code":"SOME_LATER_CODE","data":null,"next":null}` + "\n"))
		}), true, true},
		"no daemon": {&fake.ControlDialer{}, false, false},
		"refused":   {&fake.ControlDialer{Err: port.ErrRefused}, false, false},
		"busy": {&fake.ControlDialer{Handler: func(c net.Conn) {
			_, _ = c.Write([]byte(`{"id":null,"code":"CONTROL_BUSY","data":null,"next":null}` + "\n"))
			_ = c.Close()
		}}, false, false},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := sendCommand(context.Background(), tc.d, CmdUp, nil, 50*time.Millisecond, 50*time.Millisecond)
			var late *NoAnswerError
			if errors.As(err, &late) != tc.noAnswer || tc.noAnswer && late.Sent != tc.sent {
				t.Errorf("%v (%T)", err, err)
			}
			if tc.noAnswer && CodeOf(err) != codes.DaemonNotRunning {
				t.Errorf("code %s", CodeOf(err))
			}
			tc.d.Wait()
		})
	}

	// A status query: a timeout is a NoAnswerError, a connection that ends
	// is not.
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	d := answers(waits)
	_, err := QueryStatus(ctx, d)
	var late *NoAnswerError
	if !errors.As(err, &late) || late.Sent || !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("late status: %v", err)
	}
	d.Wait()
	d = answers(func(net.Conn) {})
	if _, err := QueryStatus(context.Background(), d); err == nil || errors.As(err, &late) {
		t.Errorf("ended status: %v", err)
	}
	d.Wait()
}

// pagedLogs hands out pages in turn; the cursor of a page is its number.
func pagedLogs(pages ...Result) Handler {
	return Handle(func(_ context.Context, args LogsArgs) (Result, error) {
		n := 0
		if args.Cursor != "" {
			n = int(args.Cursor[0] - '0')
		}
		res := pages[n]
		if n < len(pages)-1 {
			res.Next = string(rune('0' + n + 1))
		}
		return res, nil
	})
}

func page(truncated bool, lines ...string) Result {
	return Result{Code: codes.OK, Data: LogsData{Lines: lines, Truncated: truncated}}
}

func TestClientLogs(t *testing.T) {
	status := Handle(func(context.Context, NoArgs) (Result, error) {
		return Result{Code: codes.OK, Data: StatusData{Version: "1.2.3"}}, nil
	})
	rejected := Result{Code: codes.CommandRejected}
	for name, tc := range map[string]struct {
		logs Handler
		want string
		code codes.Code
	}{
		"empty":         {pagedLogs(page(false)), "[]", codes.OK},
		"pages":         {pagedLogs(page(false, "a", "b"), page(true, "c"), page(false, "<\"d")), `[{a false} {b false} {c true} {<"d false}]`, codes.OK},
		"rotated away":  {pagedLogs(page(false, "a"), rejected), "[{a false}]", codes.CommandRejected},
		"older daemon":  {Handler{}, "[]", codes.CommandRejected},
		"no logs data":  {pagedLogs(page(false, "a"), Result{Code: codes.OK}), "[{a false}]", codes.DaemonNotRunning},
		"failed":        {pagedLogs(page(false, "a"), Result{}), "[{a false}]", codes.InternalError},
		"the same page": {Handle(func(context.Context, LogsArgs) (Result, error) { r := page(false, "a"); r.Next = "x"; return r, nil }), "[{a false} {a false}]", codes.DaemonNotRunning},
	} {
		t.Run(name, func(t *testing.T) {
			h := start(t, options{handlers: map[string]Handler{CmdStatus: status, CmdLogs: tc.logs}})
			dials := 0
			dialer := &fake.ControlDialer{Handler: func(conn net.Conn) {
				dials++
				server, _, err := h.lis.Dial(context.Background(), employee)
				if err != nil {
					t.Error(err)
					return
				}
				go func() { _, _ = io.Copy(server, conn); _ = server.Close() }()
				_, _ = io.Copy(conn, server)
				_ = conn.Close()
			}}
			s, logs, err := QueryStatusAndLogs(context.Background(), dialer)
			if err != nil || s.Version != "1.2.3" {
				t.Fatalf("%+v, %v", s, err)
			}
			if got := fmt.Sprint(logs.Lines); got != tc.want || logs.Code != tc.code {
				t.Errorf("%s, %s; want %s, %s", got, logs.Code, tc.want, tc.code)
			}
			if dials != 1 {
				t.Errorf("%d connections", dials)
			}
		})
	}
}

func TestQueryStatusAndLogsWithoutStatus(t *testing.T) {
	_, logs, err := QueryStatusAndLogs(context.Background(), &fake.ControlDialer{Err: port.ErrNoEndpoint})
	if !errors.Is(err, port.ErrNoEndpoint) || logs.Lines != nil {
		t.Errorf("%+v, %v", logs, err)
	}
}

// TestFits compares with the longest line there is.
func TestFits(t *testing.T) {
	res := page(false, "")
	res.Next = strings.Repeat("c", maxCursor)
	line, _ := success(longestID, res)
	if !validID(longestID) || len(line) < maxID*2 {
		t.Fatalf("%s", line)
	}
	room := MaxLine - len(line)
	for extra, want := range map[int]bool{0: true, 1: false} {
		res.Data = LogsData{Lines: []string{strings.Repeat("x", room+extra)}}
		if got := Fits(res); got != want {
			t.Errorf("%d bytes more than fit: %v", extra, got)
		}
	}
}
