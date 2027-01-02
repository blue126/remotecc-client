package state

import (
	"errors"
	"fmt"
	"io/fs"
	"math"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/blue126/remotecc-client/internal/core/bundle"
	"github.com/blue126/remotecc-client/internal/core/paths"
	"github.com/blue126/remotecc-client/internal/port"
)

func jsonFields(typ reflect.Type) []string {
	var names []string
	for i := range typ.NumField() {
		names = append(names, typ.Field(i).Tag.Get("json"))
	}
	slices.Sort(names)
	return names
}

func TestFieldsAreTheClosedList(t *testing.T) {
	want := map[reflect.Type][]string{
		reflect.TypeFor[State]():           {"auto_check", "employee", "employee_state_dir", "route", "schema_version", "update_switch,omitempty"},
		reflect.TypeFor[Switch]():          {"from", "judged,omitempty", "phase", "starts", "to", "upset,omitempty"},
		reflect.TypeFor[Employee]():        {"kind", "value"},
		reflect.TypeFor[Device]():          {"client_public_key", "desktop_url", "device_address", "device_id", "endpoints", "gateway", "hub_public_key", "mtu", "schema_version", "tls_certificate_sha256", "vm_hostname"},
		reflect.TypeFor[bundle.Endpoint](): {"host", "name"},
		reflect.TypeFor[AntiRollback]():    {"failed_releases,omitempty", "highest_release", "issued_at", "rejected_releases", "schema_version"},
	}
	for typ, names := range want {
		if got := jsonFields(typ); !slices.Equal(got, names) {
			t.Errorf("%v has %v, want %v", typ, got, names)
		}
	}
	seen := map[string]reflect.Type{}
	for _, typ := range []reflect.Type{reflect.TypeFor[State](), reflect.TypeFor[Device](), reflect.TypeFor[AntiRollback]()} {
		for _, name := range jsonFields(typ) {
			if other := seen[name]; other != nil && name != "schema_version" {
				t.Errorf("%s is in %v and %v", name, other, typ)
			}
			seen[name] = typ
		}
	}
}

func TestNewRefusesRoots(t *testing.T) {
	for _, roots := range []paths.Roots{{}, {Program: "p", Data: "d"}, {Program: testRoots().Program}} {
		if s, err := New(newEnv(t).fs, roots); !errors.Is(err, paths.ErrRoots) || s != nil {
			t.Errorf("%+v: %v", roots, err)
		}
	}
}

func TestReadBaseFiles(t *testing.T) {
	e := installed(t)
	st, err := e.s.State()
	wantState := State{
		SchemaVersion: 1, Route: "主线路", AutoCheck: true,
		Employee: Employee{port.IdentityUID, "501"}, EmployeeStateDir: "/Users/e/.remotecc/demo",
	}
	if err != nil || st != wantState {
		t.Errorf("%+v, %v", st, err)
	}
	if st.Employee.Identity() != (port.Identity{Kind: port.IdentityUID, Value: "501"}) {
		t.Errorf("%+v", st.Employee.Identity())
	}
	d, err := e.s.Device()
	wantDevice := Device{
		SchemaVersion: 1, DeviceID: "demo", VMHostname: "oci-hub-vm1", HubPublicKey: key32(9), ClientPublicKey: key32(8),
		DeviceAddress: "198.51.100.20/32", Gateway: "192.0.2.10",
		Endpoints: []bundle.Endpoint{{Name: "主线路", Host: "hub.example.com"}, {Name: "备用线路", Host: "203.0.113.30"}}, MTU: 1420,
		DesktopURL: "https://192.0.2.10:8443/", TLSCertificateSHA256: leafHex,
	}
	if err != nil || !reflect.DeepEqual(d, wantDevice) {
		t.Errorf("%+v, %v", d, err)
	}
	a, err := e.s.AntiRollback()
	wantRecord := AntiRollback{
		SchemaVersion: 1, HighestRelease: "1.2.3", RejectedReleases: []string{"1.2.4", "1.3.0-rc.1"},
		IssuedAt: map[string]string{"demo": "2026-11-20T08:00:00Z", "other": "2026-11-21T08:00:00Z"},
	}
	if err != nil || !reflect.DeepEqual(a, wantRecord) {
		t.Errorf("%+v, %v", a, err)
	}
	at, ok, err := e.s.IssuedAt("demo")
	if err != nil || !ok || !at.Equal(date("2026-11-20T08:00:00Z")) {
		t.Errorf("%v, %v, %v", at, ok, err)
	}
	if at, ok, err := e.s.IssuedAt("unknown"); err != nil || ok || !at.IsZero() {
		t.Errorf("%v, %v, %v", at, ok, err)
	}

	// What was returned is not shared.
	d.Endpoints[0].Name = "x"
	a.RejectedReleases[0], a.IssuedAt["demo"] = "x", "x"
	if d, _ := e.s.Device(); !reflect.DeepEqual(d, wantDevice) {
		t.Errorf("%+v", d)
	}
	if a, _ := e.s.AntiRollback(); !reflect.DeepEqual(a, wantRecord) {
		t.Errorf("%+v", a)
	}
}

func TestReadsAreNotCached(t *testing.T) {
	e := installed(t)
	for i, route := range []string{"a", "b", "c"} {
		e.put(e.files.State, withField(t, baseState, "route", `"`+route+`"`))
		before := len(e.fs.Reads())
		if st, err := e.s.State(); err != nil || st.Route != route {
			t.Errorf("%d: %+v, %v", i, st, err)
		}
		if n := len(e.fs.Reads()) - before; n != 1 {
			t.Errorf("%d reads", n)
		}
	}
}

func TestMissing(t *testing.T) {
	e := newEnv(t)
	for _, f := range []func(*Store) error{readState, readDevice, setRoute, setCheck} {
		e.refused(ErrNotInstalled, func() error { return f(e.s) })
		e.refused(fs.ErrNotExist, func() error { return f(e.s) })
	}
	if a, err := e.s.AntiRollback(); err != nil || !reflect.DeepEqual(a, AntiRollback{SchemaVersion: 1, RejectedReleases: []string{}, IssuedAt: map[string]string{}}) {
		t.Errorf("%+v, %v", a, err)
	}
	if _, ok, err := e.s.IssuedAt("demo"); ok || err != nil {
		t.Errorf("%v, %v", ok, err)
	}
}

func TestMissingRecord(t *testing.T) {
	marker := errors.New("secret-marker")
	const there, broken = "there", "read error"
	for _, tc := range []struct {
		state, device string
		want          error
	}{
		{there, absent, ErrCorrupt},
		{absent, there, ErrCorrupt},
		{there, there, ErrCorrupt},
		{there, broken, ErrCorrupt},
		{broken, there, ErrCorrupt},
		{"garbage", absent, ErrCorrupt},
		{absent, "garbage", ErrCorrupt},
		{absent, broken, marker},
		{broken, absent, marker},
		{broken, broken, marker},
	} {
		t.Run(tc.state+","+tc.device, func(t *testing.T) {
			e := newEnv(t)
			set := func(f paths.File, how, base string) {
				switch how {
				case absent:
				case there:
					e.put(f, base)
				case broken:
					e.fs.FailRead(f.Path, marker)
				default:
					e.put(f, how)
				}
			}
			set(e.files.State, tc.state, baseState)
			set(e.files.Device, tc.device, baseDevice)
			for _, f := range []func(*Store) error{readRecord, readIssued, raise} {
				var err error
				if w := e.written(func() { err = f(e.s) }); len(w) != 0 {
					t.Errorf("wrote %v", w)
				}
				if !errors.Is(err, tc.want) || errors.Is(err, ErrNotInstalled) || errors.Is(err, fs.ErrNotExist) || errors.Is(err, ErrCorrupt) != (tc.want == ErrCorrupt) {
					t.Errorf("%v, want %v", err, tc.want)
				}
			}
		})
	}
}

func TestReadError(t *testing.T) {
	for _, tg := range targets() {
		e := installed(t)
		marker := errors.New("secret-marker")
		e.fs.FailRead(tg.file(e.files).Path, marker)
		for _, f := range slices.Concat(tg.reads, tg.changes) {
			var err error
			if w := e.written(func() { err = f(e.s) }); len(w) != 0 {
				t.Errorf("%s: wrote %v", tg.name, w)
			}
			if !errors.Is(err, marker) || errors.Unwrap(err) != marker || !errors.Is(err, ErrRead) || errors.Is(err, ErrNotInstalled) || errors.Is(err, ErrCorrupt) {
				t.Errorf("%s: %v", tg.name, err)
			}
			if strings.Contains(fmt.Sprintf("%v %+v %s", err, err, err), "marker") {
				t.Errorf("%s: %v", tg.name, err)
			}
		}
	}
}

// corrupt returns corrupt contents of any state file.
func corrupt(t *testing.T, base string) map[string]string {
	out := map[string]string{
		"empty": "", "space": " \n", "not json": "nope", "half": base[:len(base)-1], "array": "[" + base + "]", "null": "null",
		"string": `"x"`, "trailing data": base + "x", "two objects": base + base, "byte order mark": "\ufeff" + base,
		"comma":          replace(t, base, `"schema_version":1,`, `"schema_version":1,,`),
		"utf-8":          replace(t, base, `"schema_version":1,`, `"schema_version":1,"x":"`+"\xff"+`",`),
		"lone surrogate": replace(t, base, `"schema_version":1,`, `"schema_version":1,"x":"\ud800",`),
		"oversize":       base + strings.Repeat(" ", 65537-len(base)),
	}
	for _, v := range []string{"0", "-1", "-0", "1.0", "1e0", "2.0", "2e0", `"1"`, `"2"`, "true", "null", "[2]", "{}"} {
		out["version "+v] = withField(t, base, "schema_version", v)
	}
	out["version key case"] = replace(t, base, `"schema_version"`, `"Schema_Version"`)
	return out
}

// badFields returns corrupt contents with a valid version.
func badFields(t *testing.T, base string, names ...string) map[string]string {
	out := map[string]string{}
	for _, name := range names {
		out[name+" missing"] = withField(t, base, name, "")
		for _, v := range []string{"null", "1.5", `[]`, `{}`, `[{}]`, `{"a":1}`} {
			switch {
			case name == "issued_at" && v == "{}", name == "rejected_releases" && v == "[]":
				continue
			}
			out[name+" "+v] = withField(t, base, name, v)
		}
		out[name+" case"] = replace(t, base, `"`+name+`":`, `"`+strings.ToUpper(name[:1])+name[1:]+`":`)
	}
	return out
}

// checkCorrupt asserts that content is refused by everything but a whole
// replacement, in this and in a higher version.
func checkCorrupt(t *testing.T, tg target, content string, versioned bool) {
	t.Helper()
	run := func(content string, change error) {
		e := installed(t)
		e.put(tg.file(e.files), content)
		for _, f := range tg.reads {
			e.refused(ErrCorrupt, func() error { return f(e.s) })
		}
		for _, f := range tg.changes {
			e.refused(change, func() error { return f(e.s) })
		}
	}
	run(content, ErrCorrupt)
	if versioned {
		run(replace(t, content, `"schema_version":1`, `"schema_version":2`), ErrNewerSchema)
	}
}

// checkAccepted asserts that content can be read, in this and in a higher
// version.
func checkAccepted(t *testing.T, tg target, content string) {
	t.Helper()
	e := installed(t)
	e.put(tg.file(e.files), content)
	for _, f := range tg.reads {
		if err := f(e.s); err != nil {
			t.Errorf("%v", err)
		}
	}
	e.put(tg.file(e.files), newer(t, content))
	for _, f := range tg.reads {
		if err := f(e.s); err != nil {
			t.Errorf("newer: %v", err)
		}
	}
}

func TestCorruptContent(t *testing.T) {
	for _, tg := range targets() {
		for name, content := range corrupt(t, tg.base) {
			t.Run(tg.name+" "+name, func(t *testing.T) { checkCorrupt(t, tg, content, name == "oversize") })
		}
		t.Run(tg.name+" largest", func(t *testing.T) {
			checkAccepted(t, tg, tg.base+strings.Repeat(" ", 65536-len(tg.base)))
			checkAccepted(t, tg, padded(t, tg.base, 65536))
			checkCorrupt(t, tg, padded(t, tg.base, 65537), true)
		})
	}
}

func TestCorruptFields(t *testing.T) {
	names := map[string][]string{
		"state":  {"route", "auto_check", "employee", "employee_state_dir"},
		"device": {"device_id", "vm_hostname", "hub_public_key", "client_public_key", "device_address", "gateway", "endpoints", "mtu", "desktop_url", "tls_certificate_sha256"},
		"record": {"highest_release", "rejected_releases", "issued_at"},
	}
	for _, tg := range targets() {
		for name, content := range badFields(t, tg.base, names[tg.name]...) {
			t.Run(tg.name+" "+name, func(t *testing.T) { checkCorrupt(t, tg, content, true) })
		}
	}
}

func TestFieldBoundaries(t *testing.T) {
	q := func(s string) string { return string(quote(s)) }
	uid := func(v string) string { return `{"kind":"uid","value":` + q(v) + `}` }
	sid := `{"kind":"sid","value":"S-1-5-21-1-2-3-1001"}`
	eps := func(n int) string {
		var list []string
		for i := range n {
			list = append(list, fmt.Sprintf(`{"name":"n%d","host":"h%d.example.com"}`, i, i))
		}
		return "[" + strings.Join(list, ",") + "]"
	}
	ep := func(name, host string) string { return `[{"name":` + q(name) + `,"host":` + q(host) + `}]` }
	long := strings.Repeat("a", 63)
	host253 := strings.Repeat(long+".", 3) + strings.Repeat("a", 61)
	record := func(id, at string) string { return `{` + q(id) + `:` + q(at) + `}` }

	type edits []string // name, raw, name, raw …
	for _, tc := range []struct {
		target    int
		good, bad []edits
	}{
		{0, []edits{
			{"route", `"x"`}, {"route", q(strings.Repeat("线", 32))}, {"route", `"a b"`}, {"route", `"\u00a0"`}, {"route", `"ro\u0075te"`},
			{"auto_check", "false"},
			{"employee", uid("0")}, {"employee", uid("4294967294")},
			{"employee", sid, "employee_state_dir", q(`C:\Users\e`)}, {"employee", sid, "employee_state_dir", q(`c:/e`)},
			{"employee", sid, "employee_state_dir", q(`\\srv\home\e`)},
			{"employee_state_dir", `"/"`}, {"employee_state_dir", q("/" + strings.Repeat("a", 1023))},
			{"employee_state_dir", q("/" + strings.Repeat("目", 341))}, {"employee_state_dir", `"/a\n"`},
		}, []edits{
			{"route", `""`}, {"route", q(strings.Repeat("线", 33))}, {"route", `"a\nb"`}, {"route", `"\u0000"`}, {"route", `"\u007f"`}, {"route", `"\u0085"`},
			{"auto_check", `"true"`}, {"auto_check", "1"},
			{"employee", `"501"`}, {"employee", `{"kind":"uid"}`}, {"employee", `{"value":"501"}`}, {"employee", `{"kind":"uid","value":501}`},
			{"employee", `{"kind":null,"value":"501"}`}, {"employee", `{"Kind":"uid","value":"501"}`}, {"employee", `{"kind":"UID","value":"501"}`},
			{"employee", `{"kind":"gid","value":"501"}`}, {"employee", uid("")}, {"employee", uid("4294967295")}, {"employee", uid("0501")},
			{"employee", uid("S-1-5-18")}, {"employee", `{"kind":"sid","value":"501"}`},
			{"employee", sid}, {"employee", sid, "employee_state_dir", q(`\e`)}, {"employee", sid, "employee_state_dir", q(`C:e`)},
			{"employee", sid, "employee_state_dir", q(`\\srv`)}, {"employee", sid, "employee_state_dir", q(`\\?\C:\e`)},
			{"employee_state_dir", q(`C:\Users\e`)}, {"employee_state_dir", `""`}, {"employee_state_dir", `"a/b"`}, {"employee_state_dir", `"~/a"`},
			{"employee_state_dir", q("/" + strings.Repeat("a", 1024))}, {"employee_state_dir", q("/" + strings.Repeat("目", 342))}, {"employee_state_dir", `"/a\u0000"`},
		}},
		{1, []edits{
			{"device_id", `"a"`}, {"device_id", q("a" + strings.Repeat("-", 27))},
			{"vm_hostname", `"oci-hub-a"`}, {"vm_hostname", q("oci-hub-a" + strings.Repeat("9", 19))},
			{"hub_public_key", q(key32(1))}, {"client_public_key", q(key32(255))},
			{"device_address", `"0.0.0.0/32"`}, {"device_address", `"255.255.255.255/32"`}, {"gateway", `"0.0.0.0"`}, {"gateway", `"198.51.100.21"`},
			{"endpoints", eps(1)}, {"endpoints", eps(8)}, {"endpoints", ep(strings.Repeat("线", 32), "a.b")}, {"endpoints", ep("n", host253)},
			{"endpoints", ep("n", long+".a")}, {"endpoints", ep("n", "203.0.113.255")}, {"endpoints", `[{"name":"n","host":"a.b","x":1}]`},
			{"endpoints", `[{"name":"a","host":"a.b"},{"name":"A","host":"a.b"}]`},
			{"mtu", "1280"}, {"mtu", "1500"},
			{"desktop_url", `"https://203.0.113.9:8443/"`}, {"tls_certificate_sha256", q(strings.Repeat("f", 64))},
		}, []edits{
			{"desktop_url", `""`}, {"desktop_url", `"http://192.0.2.10:8443/"`}, {"desktop_url", `"https://192.0.2.10:8443"`}, {"desktop_url", `"https://hub.example.com:8443/"`},
			{"tls_certificate_sha256", `""`}, {"tls_certificate_sha256", q(strings.Repeat("F", 64))}, {"tls_certificate_sha256", q(strings.Repeat("f", 63))}, {"tls_certificate_sha256", q(strings.Repeat("f", 64) + "\n")},
			{"device_id", `""`}, {"device_id", `"9a"`}, {"device_id", `"A"`}, {"device_id", `"a\n"`}, {"device_id", q("a" + strings.Repeat("-", 28))},
			{"vm_hostname", `"oci-hub-"`}, {"vm_hostname", `"vm1"`}, {"vm_hostname", q("oci-hub-a" + strings.Repeat("9", 20))},
			{"hub_public_key", q(key32(0))}, {"client_public_key", q(key32(0))}, {"hub_public_key", q(key32(8))}, {"client_public_key", q(key32(9))},
			{"hub_public_key", q(b64(make([]byte, 31)))}, {"hub_public_key", q(b64([]byte(strings.Repeat("k", 33))))}, {"hub_public_key", q(strings.TrimRight(key32(9), "="))},
			{"hub_public_key", q(key32(9) + "\n")}, {"client_public_key", q(strings.Replace(key32(8), "C", "\n", 1))},
			{"client_public_key", q(key32(8)[:42] + "h=")}, // not the canonical last digit
			{"device_address", `"198.51.100.20"`}, {"device_address", `"198.51.100.20/31"`}, {"device_address", `"198.51.100.256/32"`}, {"device_address", `"198.51.100.020/32"`},
			{"device_address", `"2001:db8::1/128"`}, {"device_address", `"192.0.2.10/32"`}, {"gateway", `"198.51.100.20"`}, {"gateway", `"192.0.2.10/32"`}, {"gateway", `"192.0.2.256"`}, {"gateway", `"::ffff:192.0.2.1"`},
			{"endpoints", eps(0)}, {"endpoints", eps(9)}, {"endpoints", `["a"]`}, {"endpoints", `[null]`}, {"endpoints", `[{"name":"n"}]`}, {"endpoints", `[{"host":"a.b"}]`},
			{"endpoints", `[{"name":"n","Host":"a.b"}]`}, {"endpoints", `[{"name":1,"host":"a.b"}]`},
			{"endpoints", `[{"name":"n","host":"a.b"},{"name":"n","host":"c.d"}]`}, {"endpoints", ep("", "a.b")}, {"endpoints", ep("a b", "a.b")}, {"endpoints", ep("a\u3000b", "a.b")},
			{"endpoints", ep("a\x7f", "a.b")}, {"endpoints", ep(strings.Repeat("线", 33), "a.b")},
			{"endpoints", ep("n", "")}, {"endpoints", ep("n", "a")}, {"endpoints", ep("n", "A.b")}, {"endpoints", ep("n", "a.b.")}, {"endpoints", ep("n", "a.b:1")},
			{"endpoints", ep("n", "a"+long+".a")}, {"endpoints", ep("n", host253+"a")}, {"endpoints", ep("n", "203.0.113.256")}, {"endpoints", ep("n", "a.1")}, {"endpoints", ep("n", "192.0.2.010")},
			{"mtu", "1279"}, {"mtu", "1501"}, {"mtu", "1280.0"}, {"mtu", "1.28e3"}, {"mtu", `"1280"`}, {"mtu", "-1280"}, {"mtu", "99999999999999999999"},
		}},
		{2, []edits{
			{"highest_release", `""`}, {"rejected_releases", `[]`}, {"rejected_releases", `[""]`}, {"failed_releases", `[]`}, {"failed_releases", `["1.2.5"]`}, {"issued_at", `{}`},
			{"issued_at", record("a", "0001-01-01T00:00:00Z")}, {"issued_at", record("a"+strings.Repeat("-", 27), "9999-12-31T23:59:59Z")}, {"issued_at", record("a", "2024-02-29T00:00:00Z")},
		}, []edits{
			{"highest_release", "null"}, {"rejected_releases", `[1]`}, {"rejected_releases", `[null]`}, {"rejected_releases", `"1.2.3"`}, {"rejected_releases", `["a",["b"]]`}, {"failed_releases", "null"}, {"failed_releases", `[1]`}, {"failed_releases", `"1.2.3"`},
			{"issued_at", record("", "2026-11-20T08:00:00Z")}, {"issued_at", record("A", "2026-11-20T08:00:00Z")}, {"issued_at", record("a"+strings.Repeat("-", 28), "2026-11-20T08:00:00Z")},
			{"issued_at", record("a", "")}, {"issued_at", record("a", "0000-12-31T23:59:59Z")}, {"issued_at", record("a", "2026-11-20T08:00:00.5Z")}, {"issued_at", record("a", "2026-11-20T08:00:00,5Z")},
			{"issued_at", record("a", "2026-11-20T08:00:00+00:00")}, {"issued_at", record("a", "2026-11-20 08:00:00Z")}, {"issued_at", record("a", "2026-02-29T00:00:00Z")},
			{"issued_at", record("a", "2026-11-20T24:00:00Z")}, {"issued_at", record("a", "2026-11-20T08:00:60Z")}, {"issued_at", `{"a":1}`}, {"issued_at", `{"a":null}`}, {"issued_at", `[]`},
		}},
	} {
		tg := targets()[tc.target]
		apply := func(e edits) string {
			doc := tg.base
			for i := 0; i < len(e); i += 2 {
				doc = withField(t, doc, e[i], e[i+1])
			}
			return doc
		}
		for _, e := range tc.good {
			t.Run("good "+strings.Join(e, " "), func(t *testing.T) { checkAccepted(t, tg, apply(e)) })
		}
		for _, e := range tc.bad {
			t.Run("bad "+strings.Join(e, " "), func(t *testing.T) { checkCorrupt(t, tg, apply(e), true) })
		}
	}
}

func TestDuplicateKeys(t *testing.T) {
	e := installed(t)
	e.put(e.files.State, replace(t, replace(t, replace(t, baseState, `"route":`, `"route":1,"route":"x","ro\u0075te":`),
		`"schema_version":1`, `"schema_version":2,"schema_version":1`), `"kind":`, `"kind":7,"kind":`))
	if st, err := e.s.State(); err != nil || st.Route != "主线路" || st.SchemaVersion != 1 || st.Employee.Kind != "uid" {
		t.Errorf("%+v, %v", st, err)
	}
	e.put(e.files.Device, replace(t, baseDevice, `{"name":"主线路","host":"hub.example.com"}`,
		`{"name":"x","host":1,"name":"主线路","host":"hub.example.com"}`))
	if d, err := e.s.Device(); err != nil || d.Endpoints[0] != (bundle.Endpoint{Name: "主线路", Host: "hub.example.com"}) {
		t.Errorf("%+v, %v", d, err)
	}
	e.put(e.files.AntiRollback, replace(t, baseRecord, `"demo":`, `"demo":"x","demo":`))
	if at, ok, err := e.s.IssuedAt("demo"); err != nil || !ok || !at.Equal(date("2026-11-20T08:00:00Z")) {
		t.Errorf("%v, %v, %v", at, ok, err)
	}
	e.put(e.files.State, replace(t, baseState, `"schema_version":1`, `"schema_version":1,"schema_version":2`))
	e.refused(ErrNewerSchema, func() error { return setRoute(e.s) })
}

func TestReadNewerFiles(t *testing.T) {
	e := installed(t)
	wantState, err1 := e.s.State()
	wantDevice, err2 := e.s.Device()
	wantRecord, err3 := e.s.AntiRollback()
	if err := errors.Join(err1, err2, err3); err != nil {
		t.Fatal(err) // TestReadBaseFiles compares them with literals
	}
	wantState.SchemaVersion, wantDevice.SchemaVersion, wantRecord.SchemaVersion = 2, 2, 2
	for _, tg := range targets() {
		e.put(tg.file(e.files), withField(t, newer(t, tg.base), "later", `{"a":[1]}`))
	}
	if st, err := e.s.State(); err != nil || st != wantState {
		t.Errorf("%+v, %v", st, err)
	}
	if d, err := e.s.Device(); err != nil || !reflect.DeepEqual(d, wantDevice) {
		t.Errorf("%+v, %v", d, err)
	}
	if a, err := e.s.AntiRollback(); err != nil || !reflect.DeepEqual(a, wantRecord) {
		t.Errorf("%+v, %v", a, err)
	}
	if at, ok, err := e.s.IssuedAt("demo"); err != nil || !ok || !at.Equal(date("2026-11-20T08:00:00Z")) {
		t.Errorf("%v, %v, %v", at, ok, err)
	}
}

// TestRulesAreFrozen holds the accepted values of device.json and issued_at
// to what version 1 of the files accepts. They come from bundle.Constraints,
// but must not follow a change there: a narrower rule would make the files of
// installed devices corrupt, and a wider one would write files that the
// previous version cannot read (AD-5). When a manifest rule has to change,
// give the state files their own copy of the old one.
func TestRulesAreFrozen(t *testing.T) {
	const (
		octet = `(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])`
		ipv4  = octet + `(?:\.` + octet + `){3}`
		key   = `^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$`
		label = `[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?`
	)
	n := func(v int) *int { return &v }
	for _, tc := range []struct {
		name string
		rule rule
		want bundle.Constraint
	}{
		{"device_id", deviceIDRule, bundle.Constraint{Pattern: `^[a-z][a-z0-9-]{0,27}$`}},
		{"vm_hostname", vmHostnameRule, bundle.Constraint{Pattern: `^oci-hub-[a-z][a-z0-9-]{0,19}$`}},
		{"hub_public_key", hubKeyRule, bundle.Constraint{Pattern: key}},
		{"client_public_key", clientKeyRule, bundle.Constraint{Pattern: key}},
		{"device_address", addressRule, bundle.Constraint{Pattern: `^` + ipv4 + `/32$`}},
		{"gateway", gatewayRule, bundle.Constraint{Pattern: `^` + ipv4 + `$`}},
		{"endpoints", endpointsRule, bundle.Constraint{MinItems: n(1), MaxItems: n(8)}},
		{"mtu", mtuRule, bundle.Constraint{Minimum: n(1280), Maximum: n(1500)}},
		{"issued_at", issuedAtRule, bundle.Constraint{Pattern: `^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$`}},
		{"host", hostRule, bundle.Constraint{MaxLength: 253, Pattern: `^` + label + `(?:\.` + label + `)+$`}},
	} {
		got := tc.rule.Constraint
		got.Object, got.Field, got.Description = "", "", "" // not part of the rule
		if !reflect.DeepEqual(got, tc.want) || tc.rule.pattern.String() != tc.want.Pattern {
			t.Errorf("%s: %+v, want %+v", tc.name, got, tc.want)
		}
	}
	if bundle.MaxEndpointNameRunes != 32 {
		t.Errorf("endpoint names have up to %d code points, want 32", bundle.MaxEndpointNameRunes)
	}
}

func TestNewerVersions(t *testing.T) {
	for _, v := range []string{"2", "10", "9223372036854775807", "9223372036854775808", "1" + strings.Repeat("0", 100)} {
		e := installed(t)
		e.put(e.files.State, withField(t, withField(t, baseState, "schema_version", v), "later", `{"a":[1]}`))
		st, err := e.s.State()
		if err != nil || st.SchemaVersion < 2 || len(v) > 18 && st.SchemaVersion != math.MaxInt {
			t.Errorf("%s: %+v, %v", v, st, err)
		}
		e.refused(ErrNewerSchema, func() error { return setRoute(e.s) })
		// Not even when nothing changes, or the value is not valid.
		e.refused(ErrNewerSchema, func() error { return e.s.SetAutoCheck(true) })
		e.refused(ErrNewerSchema, func() error { return e.s.SetRoute("") })
	}
}
