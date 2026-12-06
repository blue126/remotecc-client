//go:build unix

package control

import (
	"context"
	"errors"
	"net"
	"testing"

	"github.com/blue126/remotecc-client/internal/core/codes"
	"github.com/blue126/remotecc-client/internal/port"
)

// TestUnixClientRefusal: Open reads the refusal on a real Unix socket, also
// when its Hello can no longer be written because the server has refused and
// closed already.
func TestUnixClientRefusal(t *testing.T) {
	for _, tt := range []struct {
		name string
		new  func(*testing.T) transport
	}{
		{"socketpair", socketpair},
		{"listener", listener},
	} {
		for _, o := range []order{clientFirst, serverFirst} {
			t.Run(tt.name+"/"+string(o), func(t *testing.T) {
				s := startUnix(t, tt.new(t), func(net.Conn) (port.Identity, error) { return stranger, nil })
				for range unixAttempts {
					client, end := s.tr.dial(t)
					var err error
					if o == clientFirst {
						done := make(chan struct{})
						go func() {
							defer close(done)
							_, err = Open(context.Background(), client)
						}()
						s.await(s.admit(end), phaseEnded, 1)
						<-done
					} else {
						s.await(s.admit(end), phaseEnded, 1)
						_, err = Open(context.Background(), client)
					}
					var refused *Refused
					if !errors.As(err, &refused) || refused.Code != codes.NotAuthorized {
						t.Fatalf("%v, want the refusal NOT_AUTHORIZED", err)
					}
				}
			})
		}
	}
}
