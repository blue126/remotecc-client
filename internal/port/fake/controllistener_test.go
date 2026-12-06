package fake

import (
	"context"
	"errors"
	"io"
	"net"
	"slices"
	"testing"

	"github.com/blue126/remotecc-client/internal/port"
)

func TestControlListener(t *testing.T) {
	ctx := context.Background()
	employee := port.Identity{Kind: port.IdentityUID, Value: "501"}
	peer := port.Identity{Kind: port.IdentityUID, Value: "502"}
	refused := errors.New("refused")
	fail := true
	l := &ControlListener{
		OnAccept: func() error {
			if fail {
				fail = false
				return refused
			}
			return nil
		},
	}
	if _, _, err := l.Dial(ctx, peer); !errors.Is(err, ErrControlNotListening) {
		t.Errorf("Dial before Listen: %v", err)
	}
	if err := l.Cleanup(ctx, "e"); err != nil {
		t.Fatal(err)
	}
	ln, err := l.Listen(ctx, "e", employee)
	if err != nil {
		t.Fatal(err)
	}
	if ln.Addr().String() != "e" || l.Closed() {
		t.Errorf("address %v, closed %v", ln.Addr(), l.Closed())
	}
	if _, err := l.Listen(ctx, "e", employee); !errors.Is(err, ErrControlInUse) {
		t.Errorf("second Listen: %v", err)
	}
	if _, err := ln.Accept(); !errors.Is(err, refused) {
		t.Errorf("injected: %v", err)
	}

	gone, cancel := context.WithCancel(ctx)
	cancel()
	if _, _, err := l.Dial(gone, peer); !errors.Is(err, context.Canceled) {
		t.Errorf("Dial, cancelled: %v", err)
	}

	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			t.Error(err)
		}
		accepted <- c
	}()
	client, server, err := l.Dial(ctx, peer)
	if err != nil {
		t.Fatal(err)
	}
	conn := <-accepted
	if conn != net.Conn(server) {
		t.Error("Accept returned another connection")
	}
	creds := &PeerCred{Identity: employee, ByConn: PeerOf}
	if id, err := creds.Identify(conn); id != peer || err != nil {
		t.Errorf("Identify: %v, %v", id, err)
	}
	if _, err := creds.Identify(client); err == nil {
		t.Error("identified a connection of another kind")
	}
	go func() { _, _ = io.WriteString(client, "hi") }()
	if _, err := io.ReadFull(conn, make([]byte, 2)); err != nil || server.Reads() != 1 {
		t.Errorf("read: %v, %d reads", err, server.Reads())
	}

	if err := ln.Close(); err != nil || !l.Closed() {
		t.Errorf("Close: %v, closed %v", err, l.Closed())
	}
	if err := ln.Close(); !errors.Is(err, net.ErrClosed) {
		t.Errorf("second Close: %v", err)
	}
	if _, err := ln.Accept(); !errors.Is(err, net.ErrClosed) {
		t.Errorf("Accept after Close: %v", err)
	}
	if _, _, err := l.Dial(ctx, peer); !errors.Is(err, net.ErrClosed) {
		t.Errorf("Dial after Close: %v", err)
	}
	var ops []ControlOp
	for _, c := range l.Calls() {
		ops = append(ops, c.Op)
	}
	if want := []ControlOp{ControlCleanup, ControlListen, ControlListen, ControlAccept, ControlAccept, ControlAccept}; !slices.Equal(ops, want) {
		t.Errorf("steps %v", ops)
	}
	if c := l.Calls()[1]; c.Endpoint != "e" || c.Employee != employee {
		t.Errorf("Listen recorded as %v", c)
	}

	failing := &ControlListener{
		OnCleanup: func(context.Context) error { return refused },
		OnListen:  func(context.Context) error { return refused },
	}
	if err := failing.Cleanup(ctx, "e"); !errors.Is(err, refused) {
		t.Errorf("Cleanup: %v", err)
	}
	if ln, err := failing.Listen(ctx, "e", employee); ln != nil || !errors.Is(err, refused) {
		t.Errorf("Listen: %v, %v", ln, err)
	}
	if failing.Closed() {
		t.Error("a failed Listen opened something")
	}
}

func TestPeerCredFixedIdentity(t *testing.T) {
	id := port.Identity{Kind: port.IdentitySID, Value: "S-1-5-18"}
	if got, err := (&PeerCred{Identity: id}).Identify(nil); got != id || err != nil {
		t.Errorf("%v, %v", got, err)
	}
	if got, err := (&PeerCred{Identity: id, Err: io.EOF}).Identify(nil); got != (port.Identity{}) || err != io.EOF {
		t.Errorf("%v, %v", got, err)
	}
}
