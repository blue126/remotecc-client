package control

import (
	"errors"
	"strings"
	"testing"

	"github.com/blue126/remotecc-client/internal/port"
)

func TestEmployeeForm(t *testing.T) {
	uid := func(v string) port.Identity { return port.Identity{Kind: port.IdentityUID, Value: v} }
	sid := func(v string) port.Identity { return port.Identity{Kind: port.IdentitySID, Value: v} }
	for _, id := range []port.Identity{
		uid("0"), uid("501"), uid("4294967294"),
		sid("S-1-5-21-1-2-3-1001"), sid("S-1-5-18"), sid("S-1-0-0"),
		sid("S-1-281474976710655-1"), sid("S-1-5-4294967295"),
		sid("S-1-5" + strings.Repeat("-1", 15)),
	} {
		if _, err := NewServer(Config{Employee: id}); err != nil {
			t.Errorf("%v: %v", id, err)
		}
	}
	for _, id := range []port.Identity{
		{}, {Value: "501"}, {Kind: "gid", Value: "501"}, {Kind: "UID", Value: "501"},
		uid(""), uid("4294967295"), uid("18446744073709551616"), uid("0501"), uid("00"), uid("-1"),
		uid("+1"), uid(" 501"), uid("501\n"), uid("0x1f5"), uid("5_0"), uid("５"), uid("S-1-5-18"),
		sid(""), sid("501"), sid("S-1"), sid("S-1-"), sid("S-1-5"), sid("S-1-5-"), sid("S-1--5"),
		sid("s-1-5-18"), sid("S-2-5-18"), sid("S-01-5-18"), sid("S-1-05-18"), sid("S-1-5-018"),
		sid("S-1-5-18-"), sid("S-1-5-18 "), sid("S-1-5-a"), sid("S-1-5--1"), sid("S-1-0x5-18"),
		sid("S-1-281474976710656-1"), sid("S-1-5-4294967296"),
		sid("S-1-5" + strings.Repeat("-1", 16)),
	} {
		if s, err := NewServer(Config{Employee: id}); !errors.Is(err, ErrEmployee) || s != nil {
			t.Errorf("%v: %v", id, err)
		}
	}
}
