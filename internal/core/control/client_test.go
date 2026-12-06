package control

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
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
