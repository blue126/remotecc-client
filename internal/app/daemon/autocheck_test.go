package daemon

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"maps"
	"strings"
	"testing"

	"github.com/blue126/remotecc-client/internal/core/control"
	"github.com/blue126/remotecc-client/internal/core/state"
)

// setAutoCheck sends set-auto-check with the state given.
func (e *env) setAutoCheck(s control.Switch) *call {
	e.t.Helper()
	args, err := json.Marshal(control.AutoCheckArgs{State: s})
	if err != nil {
		e.t.Fatal(err)
	}
	cl := e.dial(employee)
	c := &call{e: e, client: cl, out: cl.send(`{"id":"1","cmd":"set-auto-check","args":` + string(args) + `}`)}
	e.settle()
	return c
}

// stateFields returns the members of state.json as it is now.
func (e *env) stateFields() map[string]json.RawMessage {
	e.t.Helper()
	data, err := e.fs.ReadFile(e.files.State.Path)
	if err != nil {
		e.t.Fatal(err)
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(data, &m); err != nil {
		e.t.Fatal(err)
	}
	return m
}

func sameJSON(a, b json.RawMessage) bool { return bytes.Equal(a, b) }

// wantAutoCheck checks auto_check in status and in state.json, read as the
// daemon reads it.
func (e *env) wantAutoCheck(want bool) {
	e.t.Helper()
	var s control.StatusData
	if err := json.Unmarshal([]byte(e.status()), &s); err != nil {
		e.t.Fatal(err)
	}
	if s.AutoCheck != want {
		e.t.Errorf("status auto_check %v, want %v", s.AutoCheck, want)
	}
	store, err := state.New(e.fs, e.roots)
	if err != nil {
		e.t.Fatal(err)
	}
	st, err := store.State()
	if err != nil {
		e.t.Fatal(err)
	}
	if st.AutoCheck != want {
		e.t.Errorf("stored auto_check %v, want %v", st.AutoCheck, want)
	}
}

// R5: set-auto-check writes state.json atomically, only on a change, keeps
// what else is in it, and status reports the new value.
func TestSetAutoCheck(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := connected(t)
		e.wantLog(begun...)
		before := e.stateFields()

		e.setAutoCheck(control.SwitchOff).want("OK")
		e.wantWrites(1)
		w := e.fs.Writes()[len(e.fs.Writes())-1]
		if w.Op != "WriteFileAtomic" || w.Path != e.files.State.Path || w.Perm != e.files.State.Mode {
			t.Errorf("write %s %s %v", w.Op, w.Path, w.Perm)
		}
		want := maps.Clone(before)
		want["auto_check"] = json.RawMessage("false")
		if after := e.stateFields(); !maps.EqualFunc(after, want, sameJSON) {
			t.Errorf("state.json %s\nwas %s", w.Data, e.written(e.files.State))
		}
		e.wantAutoCheck(false)
		e.wantLog("auto_check_changed off")

		// The same again: answered, but nothing is written or logged.
		e.setAutoCheck(control.SwitchOff).want("OK")
		e.wantWrites(0)
		e.wantAutoCheck(false)
		e.wantLog()

		e.setAutoCheck(control.SwitchOn).want("OK")
		e.wantWrites(1)
		if got := e.stateFields(); !maps.EqualFunc(got, before, sameJSON) {
			t.Errorf("state.json %v\nwant %v", got, before)
		}
		e.wantAutoCheck(true)
		e.wantLog("auto_check_changed on")
		e.wantTunnel("up") // the tunnel is not touched
		e.finish()
	})
}

// Without a tunnel it works the same.
func TestSetAutoCheckWhileDown(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := disconnected(t)
		before := e.counts()
		e.setAutoCheck(control.SwitchOff).want("OK")
		e.wantCounts(before, counts{reads: 1}) // state.json
		e.wantWrites(1)
		e.wantAutoCheck(false)
		e.wantTunnel("down")
		e.finish()
	})
}

// R5: a failed read or write leaves state.json and the status as they were.
func TestSetAutoCheckFails(t *testing.T) {
	each(t, map[string]struct {
		edit   func(e *env)
		writes int
		log    string
	}{
		"write":   {func(e *env) { e.fs.FailWrite(e.files.State.Path, fs.ErrPermission, false) }, 1, "auto_check_change_failed state_failed cause=permission_denied"},
		"read":    {func(e *env) { e.fs.FailRead(e.files.State.Path, fs.ErrPermission) }, 0, "auto_check_change_failed state_unreadable cause=permission_denied"},
		"corrupt": {func(e *env) { e.put(e.files.State, "{") }, 0, "auto_check_change_failed state_corrupt"},
	}, func(t *testing.T, tc struct {
		edit   func(e *env)
		writes int
		log    string
	}) {
		e := connected(t)
		e.wantLog(begun...)
		tc.edit(e)
		before := e.written(e.files.State) // the test's own write is the last one
		e.setAutoCheck(control.SwitchOff).want("INTERNAL_ERROR")
		e.wantWrites(tc.writes)
		e.fs.FailWrite(e.files.State.Path, nil, false)
		e.fs.FailRead(e.files.State.Path, nil)
		if got, _ := e.fs.ReadFile(e.files.State.Path); string(got) != before {
			t.Errorf("state.json %s\nwas %s", got, before)
		}
		var s control.StatusData
		if err := json.Unmarshal([]byte(e.status()), &s); err != nil || !s.AutoCheck {
			t.Errorf("status %+v, %v", s, err)
		}
		e.wantLog(tc.log)
		e.finish()
	})
}

// Calls that overlap are taken one at a time: what status reports is what
// state.json holds.
func TestSetAutoCheckConcurrently(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := connected(t)
		var calls []*call
		for i := range 8 {
			s := control.SwitchOn
			if i%2 == 0 {
				s = control.SwitchOff
			}
			cl := e.dial(employee)
			args, _ := json.Marshal(control.AutoCheckArgs{State: s})
			calls = append(calls, &call{e: e, client: cl, out: cl.send(`{"id":"1","cmd":"set-auto-check","args":` + string(args) + `}`)})
		}
		for _, c := range calls {
			c.want("OK")
		}
		e.own = len(e.fs.Writes()) - 1 // however many there were
		var s control.StatusData
		if err := json.Unmarshal([]byte(e.status()), &s); err != nil {
			t.Fatal(err)
		}
		e.wantAutoCheck(s.AutoCheck)
		e.finish()
	})
}

// A connect attempt reads state.json, but not for auto_check: a read older
// than set-auto-check must not change what status reports.
func TestConnectKeepsAutoCheck(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := disconnected(t)
		e.setAutoCheck(control.SwitchOff).want("OK")
		e.wantWrites(1)
		e.wantAutoCheck(false)
		// What an attempt that read state.json before the write saw.
		old := strings.Replace(e.written(e.files.State), `"auto_check":false`, `"auto_check":true`, 1)
		if !strings.Contains(old, `"auto_check":true`) {
			t.Fatalf("state.json %s", old)
		}
		e.put(e.files.State, old)
		e.handshake = e.clock.Now()
		e.do("up", "OK")
		var s control.StatusData
		if err := json.Unmarshal([]byte(e.status()), &s); err != nil || s.AutoCheck || s.Tunnel != control.TunnelStateUp {
			t.Errorf("status %+v, %v", s, err)
		}
		e.finish()
	})
}
