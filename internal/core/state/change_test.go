package state

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/blue126/remotecc-client/internal/port"
)

func sameJSON(t *testing.T, a, b string) bool {
	t.Helper()
	parse := func(s string) (v any) {
		dec := json.NewDecoder(strings.NewReader(s))
		dec.UseNumber()
		if err := dec.Decode(&v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	return reflect.DeepEqual(parse(a), parse(b))
}

func TestChangeState(t *testing.T) {
	e := installed(t)
	if w := e.written(func() {
		if err := e.s.SetRoute("备用线路"); err != nil {
			t.Error(err)
		}
	}); !slices.Equal(w, []string{e.files.State.Path}) {
		t.Errorf("wrote %v", w)
	}
	if w := e.written(func() {
		if err := e.s.SetAutoCheck(false); err != nil {
			t.Error(err)
		}
	}); !slices.Equal(w, []string{e.files.State.Path}) {
		t.Errorf("wrote %v", w)
	}
	want := State{SchemaVersion: 1, Route: "备用线路", Employee: Employee{"uid", "501"}, EmployeeStateDir: "/Users/e/.remotecc/demo"}
	if st, err := e.newStore().State(); err != nil || st != want {
		t.Errorf("%+v, %v", st, err)
	}
	if err := e.s.SetAutoCheck(true); err != nil {
		t.Error(err)
	}
	if st, _ := e.s.State(); !st.AutoCheck {
		t.Error("not on again")
	}
	if e.raw(e.files.Device) != baseDevice || e.raw(e.files.AntiRollback) != baseRecord {
		t.Error("another file changed")
	}
	info, err := e.fs.Lstat(e.files.State.Path)
	if err != nil || info.Mode() != 0o600 {
		t.Errorf("%v, %v", info.Mode(), err)
	}
}

func TestUnchangedIsNotWritten(t *testing.T) {
	e := installed(t)
	e.refused(nil, func() error { return e.s.SetRoute("主线路") })
	e.refused(nil, func() error { return e.s.SetAutoCheck(true) })
}

func TestInvalidRoute(t *testing.T) {
	e := installed(t)
	for _, route := range []string{"", strings.Repeat("线", 33), "a\nb", "a\x00", "\u0085", "\xff"} {
		e.refused(ErrInvalid, func() error { return e.s.SetRoute(route) })
	}
	for _, route := range []string{strings.Repeat("线", 32), "a b", `"\<>&` + "\u2028"} {
		if err := e.s.SetRoute(route); err != nil {
			t.Errorf("%q: %v", route, err)
		}
		if st, err := e.s.State(); err != nil || st.Route != route {
			t.Errorf("%q: %+v, %v", route, st, err)
		}
	}
}

func TestUnknownFieldsStay(t *testing.T) {
	unknown := `{"big":123456789012345678901234567890,"f":1.50e+3,"s":"<&>\u2028","n":null,"a":[ 1 , {"b":2}],"d":{"x":1,"x":2}}`
	e := installed(t)
	st := replace(t, replace(t, baseState, `"route":`, `"Route":7,"later":`+unknown+`,"route":`), `"kind":`, `"Kind":[1],"later":`+unknown+`,"kind":`)
	e.put(e.files.State, st)
	if got, err := e.s.State(); err != nil || got.Route != "主线路" {
		t.Fatalf("%+v, %v", got, err)
	}
	if err := e.s.SetRoute("x"); err != nil {
		t.Fatal(err)
	}
	if got, want := e.raw(e.files.State), replace(t, st, `"主线路"`, `"x"`); !sameJSON(t, got, want) {
		t.Errorf("%s\nwant %s", got, want)
	}
	if err := e.s.SetAutoCheck(false); err != nil {
		t.Fatal(err)
	}
	if got, want := e.raw(e.files.State), replace(t, replace(t, st, `"主线路"`, `"x"`), `"auto_check":true`, `"auto_check":false`); !sameJSON(t, got, want) {
		t.Errorf("%s\nwant %s", got, want)
	}

	record := replace(t, baseRecord, `"issued_at":`, `"Issued_At":1,"later":`+unknown+`,"issued_at":`)
	e.put(e.files.AntiRollback, record)
	if err := e.s.RaiseIssuedAt("demo", date("2026-12-01T00:00:00Z")); err != nil {
		t.Fatal(err)
	}
	if got, want := e.raw(e.files.AntiRollback), replace(t, record, "2026-11-20T08:00:00Z", "2026-12-01T00:00:00Z"); !sameJSON(t, got, want) {
		t.Errorf("%s\nwant %s", got, want)
	}
}

func TestWriteErrors(t *testing.T) {
	marker := errors.New("secret-marker")
	for _, tg := range targets() {
		for _, change := range tg.changes {
			for _, replaced := range []bool{false, true} {
				e := installed(t)
				file := tg.file(e.files)
				e.fs.FailWrite(file.Path, marker, replaced)
				err := change(e.s)
				if !errors.Is(err, marker) || errors.Unwrap(err) != marker || !errors.Is(err, ErrWrite) || strings.Contains(fmt.Sprintf("%v %+v", err, err), "marker") {
					t.Errorf("%s: %v", tg.name, err)
				}
				for _, read := range tg.reads {
					if err := read(e.s); err != nil {
						t.Errorf("%s: %v", tg.name, err)
					}
				}
				if changed := e.raw(file) != tg.base; changed != replaced {
					t.Errorf("%s: changed %v, want %v", tg.name, changed, replaced)
				}
			}
		}
	}

	// The same store sees what is in the file.
	e := installed(t)
	e.fs.FailWrite(e.files.State.Path, marker, false)
	_ = e.s.SetRoute("x")
	if st, _ := e.s.State(); st.Route != "主线路" {
		t.Errorf("%+v", st)
	}
	e.fs.FailWrite(e.files.State.Path, marker, true)
	_ = e.s.SetRoute("x")
	if st, _ := e.s.State(); st.Route != "x" {
		t.Errorf("%+v", st)
	}
}

func TestSizeOfChanges(t *testing.T) {
	// The new route is one byte longer than "a".
	short := withField(t, baseState, "route", `"a"`)
	for size, want := range map[int]error{65535: nil, 65536: ErrTooLarge} {
		e := installed(t)
		e.put(e.files.State, padded(t, short, size))
		if want != nil {
			e.refused(want, func() error { return e.s.SetRoute("bb") })
			continue
		}
		if err := e.s.SetRoute("bb"); err != nil {
			t.Error(err)
		}
		if n := len(e.raw(e.files.State)); n != 65536 {
			t.Errorf("%d bytes", n)
		}
		if st, err := e.s.State(); err != nil || st.Route != "bb" {
			t.Errorf("%+v, %v", st, err)
		}
	}

	// A full record takes no other device and forgets none.
	entry := len(`,"new":"2026-12-01T00:00:00Z"`)
	for size, want := range map[int]error{65536 - entry: nil, 65537 - entry: ErrTooLarge} {
		e := installed(t)
		e.put(e.files.AntiRollback, padded(t, baseRecord, size))
		add := func() error { return e.s.RaiseIssuedAt("new", date("2026-12-01T00:00:00Z")) }
		if want != nil {
			e.refused(want, add)
			b := testBundle()
			b.DeviceID, b.IssuedAt = "new", date("2026-12-01T00:00:00Z")
			e.refused(want, func() error { _, err := e.s.PrepareInstall(b, testState()); return err })
			continue
		}
		if err := add(); err != nil || len(e.raw(e.files.AntiRollback)) != 65536 {
			t.Errorf("%v, %d bytes", err, len(e.raw(e.files.AntiRollback)))
		}
		if a, err := e.s.AntiRollback(); err != nil || len(a.IssuedAt) != 3 {
			t.Errorf("%+v, %v", a.IssuedAt, err)
		}
	}
}

func TestRaiseHighestRelease(t *testing.T) {
	type call struct{ version, recorded string }
	var calls []call
	above := func(answer bool, err error) func(string, string) (bool, error) {
		return func(version, recorded string) (bool, error) {
			calls = append(calls, call{version, recorded})
			return answer, err
		}
	}
	never := func(string, string) (bool, error) {
		t.Error("compared")
		return true, nil
	}

	e := installed(t)
	e.refused(nil, func() error { return e.s.RaiseHighestRelease("1.2.3", above(false, nil)) })
	marker := errors.New("marker")
	e.refused(marker, func() error { return e.s.RaiseHighestRelease("1.2.4", above(true, marker)) })
	for _, bad := range []string{"", "\xff"} {
		e.refused(ErrInvalid, func() error { return e.s.RaiseHighestRelease(bad, never) })
	}

	// Only the one field changes.
	record := replace(t, baseRecord, `"issued_at":`, `"later":{"x":[1.0]},"issued_at":`)
	e.put(e.files.AntiRollback, record)
	if w := e.written(func() {
		if err := e.s.RaiseHighestRelease("1.10.0", above(true, nil)); err != nil {
			t.Error(err)
		}
	}); !slices.Equal(w, []string{e.files.AntiRollback.Path}) {
		t.Errorf("wrote %v", w)
	}
	if got, want := e.raw(e.files.AntiRollback), replace(t, record, `"1.2.3"`, `"1.10.0"`); !sameJSON(t, got, want) {
		t.Errorf("%s\nwant %s", got, want)
	}
	if want := []call{{"1.2.3", "1.2.3"}, {"1.2.4", "1.2.3"}, {"1.10.0", "1.2.3"}}; !slices.Equal(calls, want) {
		t.Errorf("compared %v, want %v", calls, want)
	}

	// Without a recorded release there is nothing to compare with.
	e.put(e.files.AntiRollback, withField(t, baseRecord, "highest_release", `""`))
	if err := e.s.RaiseHighestRelease("0.1.0", never); err != nil {
		t.Error(err)
	}
	if a, err := e.s.AntiRollback(); err != nil || a.HighestRelease != "0.1.0" || len(a.IssuedAt) != 2 || len(a.RejectedReleases) != 2 {
		t.Errorf("%+v, %v", a, err)
	}
}

func TestRejectRelease(t *testing.T) {
	e := installed(t)
	e.refused(nil, func() error { return e.s.RejectRelease("1.2.4") }) // there already
	for _, bad := range []string{"", "\xff"} {
		e.refused(ErrInvalid, func() error { return e.s.RejectRelease(bad) })
	}

	// Only the one field changes.
	record := replace(t, baseRecord, `"issued_at":`, `"later":{"x":[1.0]},"issued_at":`)
	e.put(e.files.AntiRollback, record)
	if w := e.written(func() {
		if err := e.s.RejectRelease("1.3.0"); err != nil {
			t.Error(err)
		}
	}); !slices.Equal(w, []string{e.files.AntiRollback.Path}) {
		t.Errorf("wrote %v", w)
	}
	if got, want := e.raw(e.files.AntiRollback), replace(t, record, `"1.3.0-rc.1"`, `"1.3.0-rc.1","1.3.0"`); !sameJSON(t, got, want) {
		t.Errorf("%s\nwant %s", got, want)
	}

	// The first one.
	e.put(e.files.AntiRollback, withField(t, baseRecord, "rejected_releases", `[]`))
	if err := e.s.RejectRelease("1.3.0"); err != nil {
		t.Error(err)
	}
	if a, err := e.s.AntiRollback(); err != nil || !slices.Equal(a.RejectedReleases, []string{"1.3.0"}) {
		t.Errorf("%+v, %v", a, err)
	}
}

// The first failure is only recorded, and the second one rejects.
func TestFailRelease(t *testing.T) {
	e := installed(t)
	for _, bad := range []string{"", "\xff"} {
		e.refused(ErrInvalid, func() error { _, err := e.s.FailRelease(bad); return err })
	}
	record := replace(t, baseRecord, `"issued_at":`, `"later":{"x":[1.0]},"issued_at":`)
	e.put(e.files.AntiRollback, record)
	step := func(version string, rejected bool, want string) {
		t.Helper()
		if got, err := e.s.FailRelease(version); got != rejected || err != nil {
			t.Errorf("%s: %v, %v", version, got, err)
		}
		if got := e.raw(e.files.AntiRollback); !sameJSON(t, got, want) {
			t.Errorf("%s: %s\nwant %s", version, got, want)
		}
	}
	step("1.2.4", true, record) // rejected already
	once := replace(t, record, `"later":`, `"failed_releases":["1.3.0"],"later":`)
	step("1.3.0", false, once)
	both := replace(t, once, `["1.3.0"]`, `["1.3.0","1.3.1"]`)
	step("1.3.1", false, both)
	twice := replace(t, both, `"1.3.0-rc.1"`, `"1.3.0-rc.1","1.3.0"`)
	step("1.3.0", true, twice)
	step("1.3.0", true, twice)
	if a, err := e.s.AntiRollback(); err != nil || !slices.Equal(a.FailedReleases, []string{"1.3.0", "1.3.1"}) {
		t.Errorf("%+v, %v", a, err)
	}
	// Other changes keep it.
	if err := raiseHighest(e.s); err != nil {
		t.Error(err)
	}
	if a, err := e.s.AntiRollback(); err != nil || len(a.FailedReleases) != 2 {
		t.Errorf("%+v, %v", a, err)
	}
}

func TestRaiseIssuedAt(t *testing.T) {
	const first = "0001-01-01T00:00:00Z"
	e := newEnv(t)
	step := func(id, at string, want error) {
		t.Helper()
		f := func() error { return e.s.RaiseIssuedAt(id, date(at)) }
		if want != nil {
			e.refused(want, f)
			return
		}
		if w := e.written(func() {
			if err := f(); err != nil {
				t.Errorf("%s %s: %v", id, at, err)
			}
		}); !slices.Equal(w, []string{e.files.AntiRollback.Path}) {
			t.Errorf("wrote %v", w)
		}
		if got, ok, err := e.newStore().IssuedAt(id); err != nil || !ok || !got.Equal(date(at)) {
			t.Errorf("%s: %v, %v, %v", id, got, ok, err)
		}
	}
	step("demo", first, nil)
	step("demo", first, nil)
	step("demo", "2026-11-20T08:00:00Z", nil)
	step("demo", "2026-11-20T08:00:00Z", nil)
	step("demo", "2026-11-20T07:59:59Z", ErrSuperseded)
	step("demo", first, ErrSuperseded)
	step("other", "2020-01-01T00:00:00Z", nil)
	step("demo", "2026-11-20T08:00:01Z", nil)
	step("demo", "9999-12-31T23:59:59Z", nil)
	if a, err := e.s.AntiRollback(); err != nil || !maps.Equal(a.IssuedAt, map[string]string{"demo": "9999-12-31T23:59:59Z", "other": "2020-01-01T00:00:00Z"}) ||
		a.HighestRelease != "" || len(a.RejectedReleases) != 0 {
		t.Errorf("%+v, %v", a, err)
	}

	// Another zone is the same time.
	e = installed(t)
	if err := e.s.RaiseIssuedAt("demo", date("2026-12-01T08:00:00Z").In(time.FixedZone("", 3600))); err != nil {
		t.Error(err)
	}
	if a, _ := e.s.AntiRollback(); a.IssuedAt["demo"] != "2026-12-01T08:00:00Z" {
		t.Errorf("%+v", a)
	}

	for _, at := range []time.Time{date("2026-12-01T08:00:00.5Z"), time.Date(0, 12, 31, 23, 59, 59, 0, time.UTC), time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)} {
		e.refused(ErrInvalid, func() error { return e.s.RaiseIssuedAt("demo", at) })
	}
	for _, id := range []string{"", "A", "a/b", "\xff", strings.Repeat("a", 29)} {
		e.refused(ErrInvalid, func() error { return e.s.RaiseIssuedAt(id, date("2026-12-02T00:00:00Z")) })
	}
}

func TestRaiseAfterUnconfirmedWrite(t *testing.T) {
	e := installed(t)
	e.fs.FailWrite(e.files.AntiRollback.Path, errors.New("x"), true)
	if err := e.s.RaiseIssuedAt("demo", date("2026-12-01T00:00:00Z")); !errors.Is(err, ErrWrite) {
		t.Errorf("%v", err)
	}
	e.fs.FailWrite(e.files.AntiRollback.Path, nil, false)
	e.refused(ErrSuperseded, func() error { return e.s.RaiseIssuedAt("demo", date("2026-11-30T00:00:00Z")) })
	if w := e.written(func() {
		if err := e.s.RaiseIssuedAt("demo", date("2026-12-01T00:00:00Z")); err != nil {
			t.Error(err)
		}
	}); len(w) != 1 {
		t.Errorf("wrote %v", w)
	}
}

func TestConcurrentChanges(t *testing.T) {
	for range 50 {
		e := installed(t)
		start := make(chan struct{})
		var wg sync.WaitGroup
		run := func(f func() error) {
			wg.Go(func() {
				<-start
				if err := f(); err != nil && !errors.Is(err, ErrSuperseded) {
					t.Error(err)
				}
			})
		}
		run(func() error { return e.s.SetRoute("x") })
		run(func() error { return e.s.SetAutoCheck(false) })
		base := date("2026-12-01T00:00:00Z")
		for i := range 8 {
			run(func() error { return e.s.RaiseIssuedAt("demo", base.Add(time.Duration(i)*time.Second)) })
			run(func() error { return e.s.RaiseIssuedAt(fmt.Sprintf("d%d", i), base) })
		}
		run(func() error { return readState(e.s) })
		run(func() error { return readRecord(e.s) })
		close(start)
		wg.Wait()
		s := e.newStore()
		if st, err := s.State(); err != nil || st.Route != "x" || st.AutoCheck {
			t.Fatalf("%+v, %v", st, err)
		}
		a, err := s.AntiRollback()
		if err != nil || len(a.IssuedAt) != 10 || a.IssuedAt["demo"] != "2026-12-01T00:00:07Z" {
			t.Fatalf("%+v, %v", a, err)
		}
	}
}

// pausingFS runs pause before its first write to path.
type pausingFS struct {
	port.PrivFS
	path  string
	done  atomic.Bool // not a sync.Once, which would hold up the other writers
	pause func()
}

func (f *pausingFS) WriteFileAtomic(path string, data []byte, perm fs.FileMode) error {
	if path == f.path && f.done.CompareAndSwap(false, true) {
		f.pause()
	}
	return f.PrivFS.WriteFileAtomic(path, data, perm)
}

func TestConcurrentCommit(t *testing.T) {
	e := installed(t)
	checked, raised := make(chan struct{}), make(chan struct{})
	// Commit stops between its checks and its first write until the records
	// are raised, or long enough for that to happen if nothing holds it up.
	e.s.fs = &pausingFS{PrivFS: e.fs, path: e.files.AntiRollback.Path, pause: func() {
		close(checked)
		select {
		case <-raised:
		case <-time.After(200 * time.Millisecond):
		}
	}}
	p, err := e.s.PrepareInstall(testBundle(), testState())
	if err != nil {
		t.Fatal(err)
	}
	var commit, raises sync.WaitGroup
	commit.Go(func() {
		if err := p.Commit(); err != nil {
			t.Error(err)
		}
	})
	<-checked
	for id, at := range map[string]string{"demo": "2026-12-01T00:00:00Z", "other": "2026-12-02T00:00:00Z", "third": "2026-12-03T00:00:00Z"} {
		raises.Go(func() {
			if err := e.s.RaiseIssuedAt(id, date(at)); err != nil {
				t.Error(err)
			}
		})
	}
	raises.Wait()
	close(raised)
	commit.Wait()
	want := map[string]string{"demo": "2026-12-01T00:00:00Z", "other": "2026-12-02T00:00:00Z", "third": "2026-12-03T00:00:00Z"}
	if a, err := e.newStore().AntiRollback(); err != nil || !maps.Equal(a.IssuedAt, want) {
		t.Errorf("%+v, %v", a.IssuedAt, err)
	}
}

func TestSetSwitch(t *testing.T) {
	e := installed(t)
	e.refused(nil, func() error { return e.s.SetSwitch(nil) }) // there is none
	trying := Switch{Phase: SwitchTrying, From: "1.2.3", To: "1.3.0"}
	returned := Switch{Phase: SwitchReturned, From: "1.2.3", To: "1.3.0", Starts: 2, Upset: true, Judged: true}
	for raw, sw := range map[string]Switch{
		`{"phase":"trying","from":"1.2.3","to":"1.3.0","starts":0}`:                              trying,
		`{"phase":"returned","from":"1.2.3","to":"1.3.0","starts":2,"upset":true,"judged":true}`: returned,
	} {
		if err := e.s.SetSwitch(&sw); err != nil {
			t.Fatal(err)
		}
		if got, want := e.raw(e.files.State), withField(t, baseState, "update_switch", raw); !sameJSON(t, got, want) {
			t.Errorf("%s\nwant %s", got, want)
		}
		if st, err := e.newStore().State(); err != nil || st.Switch == nil || *st.Switch != sw || st.Route != "主线路" {
			t.Errorf("%+v, %v", st, err)
		}
		e.refused(nil, func() error { return e.s.SetSwitch(&sw) })
		// Other changes keep it.
		if err := errors.Join(e.s.SetRoute("x"), e.s.SetRoute("主线路")); err != nil {
			t.Fatal(err)
		}
		if st, _ := e.s.State(); st.Switch == nil || *st.Switch != sw {
			t.Errorf("after a change of the route: %+v", st.Switch)
		}
	}
	for _, bad := range []Switch{
		{}, {Phase: "later", From: "a", To: "b"}, {Phase: SwitchTrying, From: "a", To: "a"}, {Phase: SwitchTrying, To: "b"},
		{Phase: SwitchTrying, From: "a"}, {Phase: SwitchTrying, From: "a", To: "b", Starts: -1}, {Phase: SwitchTrying, From: "\xff", To: "b"},
	} {
		e.refused(ErrInvalid, func() error { return e.s.SetSwitch(&bad) })
	}
	if err := e.s.SetSwitch(nil); err != nil {
		t.Fatal(err)
	}
	if got := e.raw(e.files.State); !sameJSON(t, got, baseState) {
		t.Errorf("%s", got)
	}
}

// A record that this version does not understand counts as none, and the rest
// of the file as it is. It can be replaced and removed.
func TestUnknownSwitch(t *testing.T) {
	for _, raw := range []string{
		`null`, `1`, `[]`, `{}`, `{"phase":"later","from":"1.2.3","to":"1.3.0","starts":0}`, `{"phase":"trying","from":"1.2.3","to":"1.3.0"}`,
		`{"phase":"trying","from":"1.2.3","to":"1.3.0","starts":"0"}`, `{"phase":"trying","from":"1.2.3","to":"1.3.0","starts":-1}`,
		`{"phase":"trying","from":1,"to":"1.3.0","starts":0}`, `{"phase":"trying","from":"1.3.0","to":"1.3.0","starts":0}`,
		`{"phase":"trying","from":"1.2.3","to":"1.3.0","starts":0,"upset":1}`, `{"phase":"returned","from":"1.2.3","to":"1.3.0","starts":0,"judged":null}`,
	} {
		e := installed(t)
		content := withField(t, baseState, "update_switch", raw)
		e.put(e.files.State, content)
		if st, err := e.s.State(); err != nil || st.Switch != nil || st.Route != "主线路" {
			t.Errorf("%s: %+v, %v", raw, st, err)
		}
		if err := e.s.SetAutoCheck(false); err != nil {
			t.Error(err)
		}
		if got, want := e.raw(e.files.State), withField(t, content, "auto_check", "false"); !sameJSON(t, got, want) {
			t.Errorf("%s: %s", raw, got)
		}
		if err := e.s.SetSwitch(nil); err != nil {
			t.Error(err)
		}
		if got, want := e.raw(e.files.State), withField(t, baseState, "auto_check", "false"); !sameJSON(t, got, want) {
			t.Errorf("%s: %s", raw, got)
		}
	}
	// More members do not matter.
	e := installed(t)
	e.put(e.files.State, withField(t, baseState, "update_switch", `{"phase":"trying","from":"1.2.3","to":"1.3.0","starts":1,"new":{}}`))
	if st, err := e.s.State(); err != nil || st.Switch == nil || st.Switch.Starts != 1 {
		t.Errorf("%+v, %v", st, err)
	}
}

// Install writes the file anew: a record from before it is about another
// installation.
func TestInstallDropsSwitch(t *testing.T) {
	e := installed(t)
	if err := e.s.SetSwitch(&Switch{Phase: SwitchTrying, From: "1.2.3", To: "1.3.0"}); err != nil {
		t.Fatal(err)
	}
	p, err := e.s.PrepareInstall(testBundle(), testState())
	if err != nil {
		t.Fatal(err)
	}
	p.KeepChoices()
	if err := p.Commit(); err != nil {
		t.Fatal(err)
	}
	if raw := e.raw(e.files.State); strings.Contains(raw, "switch") {
		t.Errorf("%s", raw)
	}
}

// The record in the contract is the one that a switch begins with.
func TestSwitchInContract(t *testing.T) {
	doc, err := os.ReadFile("../../../docs/contracts/releases.md")
	if err != nil {
		t.Fatal(err)
	}
	_, rest, ok := strings.Cut(strings.ReplaceAll(string(doc), "\r\n", "\n"), "<!-- sample:switch -->\n```json\n")
	sample, _, ok2 := strings.Cut(rest, "\n```")
	if !ok || !ok2 {
		t.Fatal("no sample")
	}
	e := installed(t)
	if err := e.s.SetSwitch(&Switch{Phase: SwitchTrying, From: "1.2.3", To: "1.3.0"}); err != nil {
		t.Fatal(err)
	}
	if got := field(t, e.raw(e.files.State), "update_switch"); got != sample {
		t.Errorf("wrote %s, the contract has %s", got, sample)
	}
}
