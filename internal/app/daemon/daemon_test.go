package daemon

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"slices"
	"testing"
	"time"

	"github.com/blue126/remotecc-client/internal/core/paths"
	"github.com/blue126/remotecc-client/internal/port"
	"github.com/blue126/remotecc-client/internal/port/fake"
)

// patience bounds every wait in real time.
const patience = 20 * time.Second

var employee = port.Identity{Kind: port.IdentityUID, Value: "501"}

func deps(lis *fake.ControlListener) Deps {
	return Deps{
		Version:  "1.2.3",
		Employee: employee,
		Control:  lis,
		Peers:    &fake.PeerCred{ByConn: fake.PeerOf},
		Clock:    fake.NewClock(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)),
	}
}

// run starts Run and returns what stops it and what it returns.
func run(t *testing.T, d Deps) (cancel context.CancelFunc, wait func() error) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	result := make(chan error, 1)
	go func() { result <- Run(ctx, d) }()
	return cancel, func() error {
		t.Helper()
		select {
		case err := <-result:
			return err
		case <-time.After(patience):
			t.Fatal("Run did not return")
			return nil
		}
	}
}

// await waits for ch to be ready or closed.
func await(t *testing.T, ch <-chan struct{}) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(patience):
		t.Fatal("waited too long")
	}
}

// exchange sends line and returns the answer.
func exchange(t *testing.T, c net.Conn, r *bufio.Reader, line string) string {
	t.Helper()
	if _, err := io.WriteString(c, line+"\n"); err != nil {
		t.Fatal(err)
	}
	answer, err := r.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	return answer
}

func TestRun(t *testing.T) {
	lis := &fake.ControlListener{}
	listening := make(chan struct{}, 1)
	lis.OnAccept = func() error {
		select {
		case listening <- struct{}{}:
		default:
		}
		return nil
	}
	cancel, wait := run(t, deps(lis))
	await(t, listening)

	endpoint := paths.ControlEndpoint()
	want := []fake.ControlCall{
		{Op: fake.ControlCleanup, Endpoint: endpoint},
		{Op: fake.ControlListen, Endpoint: endpoint, Employee: employee},
		{Op: fake.ControlAccept},
	}
	if got := lis.Calls(); endpoint == "" || !slices.Equal(got, want) {
		t.Errorf("steps %v, want %v", got, want)
	}

	ctx, done := context.WithTimeout(context.Background(), patience)
	defer done()
	for _, peer := range []port.Identity{employee, {Kind: port.IdentityUID, Value: "0"}} {
		c, _, err := lis.Dial(ctx, peer)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(patience))
		r := bufio.NewReader(c)
		if got := exchange(t, c, r, `{"v":"1.0"}`); got != `{"v":"1.0"}`+"\n" {
			t.Errorf("handshake: %s", got)
		}
		if got := exchange(t, c, r, `{"id":"1","cmd":"status"}`); got != `{"id":"1","code":"OK","data":{"version":"1.2.3"},"next":null}`+"\n" {
			t.Errorf("status: %s", got)
		}
		for _, cmd := range []string{"up", "down", "route", "check-update", "apply-update", "set-auto-check", "logs", "dial"} {
			if got := exchange(t, c, r, `{"id":"2","cmd":"`+cmd+`"}`); got != `{"id":"2","code":"COMMAND_REJECTED","data":null,"next":null}`+"\n" {
				t.Errorf("%s: %s", cmd, got)
			}
		}
		// Valid arguments do not change that.
		for _, req := range []string{
			`"up","args":{}`, `"down","args":{}`, `"route","args":{"name":"主线路"}`, `"check-update","args":{}`, `"apply-update","args":null`,
			`"set-auto-check","args":{"state":"on"}`, `"logs","args":{}`, `"logs","args":{"cursor":"a"}`,
		} {
			if got := exchange(t, c, r, `{"id":"2","cmd":`+req+`}`); got != `{"id":"2","code":"COMMAND_REJECTED","data":null,"next":null}`+"\n" {
				t.Errorf("%s: %s", req, got)
			}
		}
	}

	cancel()
	if err := wait(); err != nil {
		t.Errorf("Run: %v", err)
	}
	if !lis.Closed() {
		t.Error("the listener is open")
	}
}

func TestRunWithSID(t *testing.T) {
	lis := &fake.ControlListener{}
	listening := make(chan struct{}, 1)
	lis.OnAccept = func() error { listening <- struct{}{}; return nil }
	d := deps(lis)
	d.Employee = port.Identity{Kind: port.IdentitySID, Value: "S-1-281474976710655-21"}
	cancel, wait := run(t, d)
	await(t, listening)
	if got := lis.Calls()[1].Employee; got != d.Employee {
		t.Errorf("Listen for %v", got)
	}
	cancel()
	if err := wait(); err != nil {
		t.Error(err)
	}
}

func TestRunRejectsEmployee(t *testing.T) {
	for _, id := range []port.Identity{
		{},
		{Kind: port.IdentityUID},
		{Kind: port.IdentityUID, Value: "4294967295"},
		{Kind: port.IdentityUID, Value: "0501"},
		{Kind: port.IdentitySID, Value: "S-1-5"},
		{Kind: port.IdentitySID, Value: "S-1-281474976710656-21"},
	} {
		lis := &fake.ControlListener{}
		d := deps(lis)
		d.Employee = id
		_, wait := run(t, d)
		if err := wait(); err == nil {
			t.Errorf("%v: no error", id)
		}
		if calls := lis.Calls(); len(calls) != 0 {
			t.Errorf("%v: %v", id, calls)
		}
	}
}

func TestRunStepFails(t *testing.T) {
	failure := errors.New("no")
	fail := func(context.Context) error { return failure }
	for name, tc := range map[string]struct {
		lis   *fake.ControlListener
		steps int
	}{
		"cleanup": {&fake.ControlListener{OnCleanup: fail}, 1},
		"listen":  {&fake.ControlListener{OnListen: fail}, 2},
		"accept":  {&fake.ControlListener{OnAccept: func() error { return net.ErrClosed }}, 3},
	} {
		_, wait := run(t, deps(tc.lis))
		err := wait()
		if tc.steps < 3 && !errors.Is(err, failure) || tc.steps == 3 && !errors.Is(err, net.ErrClosed) {
			t.Errorf("%s: %v", name, err)
		}
		if calls := tc.lis.Calls(); len(calls) != tc.steps {
			t.Errorf("%s: %v", name, calls)
		}
		if tc.steps == 3 && !tc.lis.Closed() {
			t.Errorf("%s: the listener is open", name)
		}
	}
}

// TestRunCancelledWhileOpening cancels while a step blocks; the step then
// fails, with or without the error of the context, or succeeds after all.
func TestRunCancelledWhileOpening(t *testing.T) {
	for name, result := range map[string]error{
		"context error": context.Canceled, "other error": errors.New("interrupted"), "success": nil,
	} {
		for step, steps := range map[string]int{"cleanup": 1, "listen": 2} {
			t.Run(step+", "+name, func(t *testing.T) {
				entered := make(chan struct{})
				block := func(ctx context.Context) error {
					close(entered)
					<-ctx.Done()
					return result
				}
				lis := &fake.ControlListener{}
				if step == "cleanup" {
					lis.OnCleanup = block
				} else {
					lis.OnListen = block
				}
				cancel, wait := run(t, deps(lis))
				await(t, entered)
				cancel()
				if err := wait(); err != nil {
					t.Errorf("Run: %v", err)
				}
				if calls := lis.Calls(); len(calls) != steps {
					t.Errorf("steps %v", calls)
				}
				if opened := step == "listen" && result == nil; lis.Closed() != opened {
					t.Errorf("closed %v, opened %v", lis.Closed(), opened)
				}
			})
		}
	}
}
