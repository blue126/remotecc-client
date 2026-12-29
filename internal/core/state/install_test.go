package state

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/blue126/remotecc-client/internal/core/bundle"
	"github.com/blue126/remotecc-client/internal/core/paths"
	"github.com/blue126/remotecc-client/internal/core/trust"
	"github.com/blue126/remotecc-client/internal/port"
)

func prepare(s *Store) error { _, err := s.PrepareInstall(testBundle(), testState()); return err }

// install prepares without writing, then commits.
func (e *env) install(b *bundle.Bundle, st State) error {
	e.t.Helper()
	var p *Prepared
	var err error
	if w := e.written(func() { p, err = e.s.PrepareInstall(b, st) }); len(w) != 0 {
		e.t.Errorf("PrepareInstall wrote %v", w)
	}
	if err != nil {
		return err
	}
	return p.Commit()
}

func (e *env) order() []string {
	return []string{e.files.AntiRollback.Path, e.files.Device.Path, e.files.State.Path}
}

func (e *env) expectInstalled() {
	e.t.Helper()
	s := e.newStore()
	wantState := testState()
	wantState.SchemaVersion = 1
	if st, err := s.State(); err != nil || st != wantState {
		e.t.Errorf("%+v, %v", st, err)
	}
	b := testBundle()
	want := Device{
		SchemaVersion: 1, DeviceID: "demo", VMHostname: "oci-hub-vm1", HubPublicKey: key32(9), ClientPublicKey: wgPublic(e.t),
		DeviceAddress: "198.51.100.20/32", Gateway: "192.0.2.10", Endpoints: b.Root.Endpoints, MTU: 1280,
		DesktopURL: "https://192.0.2.10:8443/", TLSCertificateSHA256: leafHex,
	}
	if d, err := s.Device(); err != nil || !reflect.DeepEqual(d, want) {
		e.t.Errorf("%+v, %v", d, err)
	}
	if at, ok, err := s.IssuedAt("demo"); err != nil || !ok || !at.Equal(b.IssuedAt) {
		e.t.Errorf("%v, %v, %v", at, ok, err)
	}
}

func TestInstall(t *testing.T) {
	replaceAll := func(e *env, f paths.File, how string) {
		switch how {
		case absent:
			e.remove(f)
		case "unknown fields":
			e.put(f, withField(t, withField(t, e.raw(f), "later", `1`), "Route", `1`))
		case "oversize":
			e.put(f, e.raw(f)+strings.Repeat(" ", 65537))
		case "missing fields":
			e.put(f, `{"schema_version":1}`)
		case "same":
		default:
			e.put(f, how)
		}
	}
	for _, how := range []string{absent, "same", "unknown fields", "oversize", "missing fields", "", "[]", `{"schema_version":0}`, `{"schema_version":2.0}`} {
		for _, which := range []string{"state", "device", "both"} {
			t.Run(how+" "+which, func(t *testing.T) {
				e := installed(t)
				if which != "device" {
					replaceAll(e, e.files.State, how)
				}
				if which != "state" {
					replaceAll(e, e.files.Device, how)
				}
				if w := e.written(func() {
					if err := e.install(testBundle(), testState()); err != nil {
						t.Error(err)
					}
				}); !slices.Equal(w, e.order()) {
					t.Errorf("wrote %v", w)
				}
				e.expectInstalled()
				for _, f := range []paths.File{e.files.State, e.files.Device} {
					if raw := e.raw(f); strings.Contains(raw, "later") || strings.Contains(raw, "Route") {
						t.Errorf("%s", raw)
					}
				}
				if a, err := e.s.AntiRollback(); err != nil || a.HighestRelease != "1.2.3" || len(a.RejectedReleases) != 2 || a.IssuedAt["other"] != "2026-11-21T08:00:00Z" {
					t.Errorf("%+v, %v", a, err)
				}
			})
		}
	}
	t.Run("first", func(t *testing.T) {
		e := newEnv(t)
		if err := e.install(testBundle(), testState()); err != nil {
			t.Fatal(err)
		}
		e.expectInstalled()
		// The same bundle again.
		if err := e.install(testBundle(), testState()); err != nil {
			t.Fatal(err)
		}
		e.expectInstalled()
	})
	t.Run("only the record is left", func(t *testing.T) {
		e := installed(t)
		e.remove(e.files.State)
		e.remove(e.files.Device)
		if err := e.install(testBundle(), testState()); err != nil {
			t.Fatal(err)
		}
		e.expectInstalled()
	})
	t.Run("sid", func(t *testing.T) {
		e := newEnv(t)
		st := testState()
		st.Employee, st.EmployeeStateDir = Employee{port.IdentitySID, "S-1-5-21-1-2-3-1001"}, `C:\Users\<e> & co\`+"\u2028"
		if err := e.install(testBundle(), st); err != nil {
			t.Fatal(err)
		}
		st.SchemaVersion = 1
		if got, err := e.s.State(); err != nil || got != st {
			t.Errorf("%+v, %v", got, err)
		}
	})
}

// TestVersionTable is the table of the spec, cell by cell.
func TestVersionTable(t *testing.T) {
	for _, tg := range targets() {
		for _, content := range []struct {
			name         string
			text         string
			newer        bool
			read, change error
		}{
			{"valid", tg.base, false, nil, nil},
			{"corrupt fields", `{"schema_version":1}`, false, ErrCorrupt, ErrCorrupt},
			{"corrupt size", tg.base + strings.Repeat(" ", 65537-len(tg.base)), false, ErrCorrupt, ErrCorrupt},
			{"corrupt text", "{", false, ErrCorrupt, ErrCorrupt},
			{"newer", newer(t, tg.base), true, nil, ErrNewerSchema},
			{"newer unknown fields", withField(t, newer(t, tg.base), "later", "[1]"), true, nil, ErrNewerSchema},
			{"newer corrupt fields", `{"schema_version":2}`, true, ErrCorrupt, ErrNewerSchema},
			{"newer corrupt size", newer(t, tg.base) + strings.Repeat(" ", 65537-len(tg.base)), true, ErrCorrupt, ErrNewerSchema},
		} {
			t.Run(tg.name+" "+content.name, func(t *testing.T) {
				fresh := func() *env {
					e := installed(t)
					e.put(tg.file(e.files), content.text)
					return e
				}
				for _, f := range tg.reads {
					e := fresh()
					e.refused(content.read, func() error { return f(e.s) })
				}
				for _, f := range tg.changes {
					e := fresh()
					if content.change != nil {
						e.refused(content.change, func() error { return f(e.s) })
					} else if w := e.written(func() {
						if err := f(e.s); err != nil {
							t.Error(err)
						}
					}); !slices.Equal(w, []string{tg.file(e.files).Path}) {
						t.Errorf("wrote %v", w)
					}
				}
				e := fresh()
				switch {
				case content.newer:
					e.refused(ErrNewerSchema, func() error { return prepare(e.s) })
				case tg.name == "record" && content.change != nil:
					// The record is raised by an install, never replaced.
					e.refused(content.change, func() error { return prepare(e.s) })
				default:
					if w := e.written(func() {
						if err := e.install(testBundle(), testState()); err != nil {
							t.Error(err)
						}
					}); !slices.Equal(w, e.order()) {
						t.Errorf("wrote %v", w)
					}
					e.expectInstalled()
				}
			})
		}
	}
}

func TestPrepareInstallRefuses(t *testing.T) {
	try := func(name string, want error, change func(e *env, b *bundle.Bundle, st *State)) {
		t.Run(name, func(t *testing.T) {
			e := installed(t)
			b, st := testBundle(), testState()
			change(e, b, &st)
			e.refused(want, func() error {
				p, err := e.s.PrepareInstall(b, st)
				if p != nil {
					t.Error("a result and an error")
				}
				return err
			})
		})
	}
	ofBundle := func(name string, want error, change func(b *bundle.Bundle)) {
		try(name, want, func(_ *env, b *bundle.Bundle, _ *State) { change(b) })
	}
	ofState := func(name string, change func(st *State)) {
		try(name, ErrInvalid, func(_ *env, _ *bundle.Bundle, st *State) { change(st) })
	}
	ofBundle("older", ErrSuperseded, func(b *bundle.Bundle) { b.IssuedAt = date("2026-11-20T07:59:59Z") })
	ofBundle("fraction", ErrInvalid, func(b *bundle.Bundle) { b.IssuedAt = b.IssuedAt.Add(time.Nanosecond) })
	ofBundle("zero hub key", ErrInvalid, func(b *bundle.Bundle) { b.Root.HubPublicKey = [32]byte{} })
	ofBundle("own hub key", ErrInvalid, func(b *bundle.Bundle) {
		key, _ := decodeKey(wgPublic(t))
		b.Root.HubPublicKey = key
	})
	ofBundle("device id", ErrInvalid, func(b *bundle.Bundle) { b.DeviceID = "A" })
	ofBundle("vm hostname", ErrInvalid, func(b *bundle.Bundle) { b.VMHostname = "vm1" })
	ofBundle("gateway", ErrInvalid, func(b *bundle.Bundle) { b.Root.Gateway = netip.Addr{} })
	ofBundle("gateway 6", ErrInvalid, func(b *bundle.Bundle) { b.Root.Gateway = netip.MustParseAddr("2001:db8::1") })
	ofBundle("gateway mapped", ErrInvalid, func(b *bundle.Bundle) { b.Root.Gateway = netip.MustParseAddr("::ffff:192.0.2.10") })
	ofBundle("address", ErrInvalid, func(b *bundle.Bundle) { b.Root.DeviceAddress = netip.Prefix{} })
	ofBundle("address net", ErrInvalid, func(b *bundle.Bundle) { b.Root.DeviceAddress = netip.MustParsePrefix("198.51.100.0/24") })
	ofBundle("address is gateway", ErrInvalid, func(b *bundle.Bundle) { b.Root.DeviceAddress = netip.MustParsePrefix("192.0.2.10/32") })
	ofBundle("no endpoints", ErrInvalid, func(b *bundle.Bundle) { b.Root.Endpoints = nil })
	ofBundle("endpoint name", ErrInvalid, func(b *bundle.Bundle) { b.Root.Endpoints[0].Name = "\xff" })
	ofBundle("mtu", ErrInvalid, func(b *bundle.Bundle) { b.Root.MTU = 0 })
	for name, key := range map[string]string{"no": "", "line": b64(testWG), "short": b64(testWG[1:]) + "\n", "other": "x\n", "breaks": b64(testWG)[:10] + "\n" + b64(testWG)[10:] + "\n"} {
		ofBundle("wg.key "+name, ErrInvalid, func(b *bundle.Bundle) { b.Root.WGKeyFile = bundle.NewSecret([]byte(key)) })
	}
	ofState("route", func(st *State) { st.Route = "" })
	ofState("route text", func(st *State) { st.Route = "\xff" })
	ofState("employee", func(st *State) { st.Employee.Value = "0501" })
	ofState("no employee", func(st *State) { st.Employee = Employee{} })
	ofState("dir", func(st *State) { st.EmployeeStateDir = "a" })
	ofState("dir text", func(st *State) { st.EmployeeStateDir = "/\xff" })
	ofState("dir of another kind", func(st *State) { st.EmployeeStateDir = `C:\e` })

	files := map[string]func(*env) paths.File{
		"state":  func(e *env) paths.File { return e.files.State },
		"device": func(e *env) paths.File { return e.files.Device },
		"record": func(e *env) paths.File { return e.files.AntiRollback },
	}
	for name, file := range files {
		try("newer "+name, ErrNewerSchema, func(e *env, _ *bundle.Bundle, _ *State) { e.put(file(e), `{"schema_version":2}`) })
		try("newer "+name+" without a record", ErrNewerSchema, func(e *env, _ *bundle.Bundle, _ *State) {
			e.put(file(e), `{"schema_version":2}`)
			if name != "record" {
				e.remove(e.files.AntiRollback)
			}
		})
	}
	try("corrupt record", ErrCorrupt, func(e *env, _ *bundle.Bundle, _ *State) { e.put(e.files.AntiRollback, "{}") })
	try("no record", ErrCorrupt, func(e *env, _ *bundle.Bundle, _ *State) { e.remove(e.files.AntiRollback) })
	t.Run("read error", func(t *testing.T) {
		for name, file := range files {
			e := installed(t)
			marker := errors.New("secret-marker")
			e.fs.FailRead(file(e).Path, marker)
			var err error
			if w := e.written(func() { err = prepare(e.s) }); len(w) != 0 {
				t.Errorf("%s: wrote %v", name, w)
			}
			if !errors.Is(err, marker) || strings.Contains(err.Error(), "marker") {
				t.Errorf("%s: %v", name, err)
			}
		}
	})
	t.Run("no bundle", func(t *testing.T) {
		e := installed(t)
		e.refused(ErrInvalid, func() error { _, err := e.s.PrepareInstall(nil, testState()); return err })
	})
}

func TestCommitStopsAtTheFirstError(t *testing.T) {
	marker := errors.New("secret-marker")
	for i := range 3 {
		for _, replaced := range []bool{false, true} {
			e := installed(t)
			path := e.order()[i]
			e.fs.FailWrite(path, marker, replaced)
			var err error
			if w := e.written(func() { err = e.install(testBundle(), testState()) }); !slices.Equal(w, e.order()[:i+1]) {
				t.Errorf("%d: wrote %v", i, w)
			}
			if !errors.Is(err, marker) || !errors.Is(err, ErrWrite) || strings.Contains(err.Error(), "marker") {
				t.Errorf("%d: %v", i, err)
			}
			old := []string{baseRecord, baseDevice, baseState}
			for j, f := range []paths.File{e.files.AntiRollback, e.files.Device, e.files.State} {
				changed := e.raw(f) != old[j]
				if want := j < i || j == i && replaced; changed != want {
					t.Errorf("%d: %s changed: %v", i, f.Path, changed)
				}
			}
			// The same bundle again repairs it.
			e.fs.FailWrite(path, nil, false)
			if err := e.install(testBundle(), testState()); err != nil {
				t.Errorf("%d: %v", i, err)
			}
			e.expectInstalled()
		}
	}
}

func TestCommitChecksAgain(t *testing.T) {
	for name, tc := range map[string]struct {
		want  error
		after func(e *env)
	}{
		"raised": {ErrSuperseded, func(e *env) {
			if err := e.s.RaiseIssuedAt("demo", date("2026-11-22T08:00:01Z")); err != nil {
				t.Fatal(err)
			}
		}},
		"newer state":    {ErrNewerSchema, func(e *env) { e.put(e.files.State, `{"schema_version":3}`) }},
		"newer device":   {ErrNewerSchema, func(e *env) { e.put(e.files.Device, `{"schema_version":3}`) }},
		"newer record":   {ErrNewerSchema, func(e *env) { e.put(e.files.AntiRollback, `{"schema_version":3}`) }},
		"corrupt record": {ErrCorrupt, func(e *env) { e.put(e.files.AntiRollback, "") }},
		"full record": {ErrTooLarge, func(e *env) {
			e.put(e.files.AntiRollback, padded(t, withField(t, baseRecord, "issued_at", "{}"), 65536))
		}},
	} {
		e := installed(t)
		p, err := e.s.PrepareInstall(testBundle(), testState())
		if err != nil {
			t.Fatal(err)
		}
		tc.after(e)
		t.Log(name)
		e.refused(tc.want, p.Commit)
	}
}

func TestCommitKeepsWhatWasRecordedSince(t *testing.T) {
	e := installed(t)
	b, st := testBundle(), testState()
	p, err := e.s.PrepareInstall(b, st)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.s.RaiseIssuedAt("third", date("2026-11-30T00:00:00Z")); err != nil {
		t.Fatal(err)
	}
	// What the caller does to the bundle does not matter any more.
	b.Root.Endpoints[0].Name, b.DeviceID, b.IssuedAt = "x", "x", time.Time{}
	if err := p.Commit(); err != nil {
		t.Fatal(err)
	}
	e.expectInstalled()
	if a, err := e.s.AntiRollback(); err != nil || len(a.IssuedAt) != 3 {
		t.Errorf("%+v, %v", a, err)
	}
}

// KeepChoices keeps auto_check, and the route while the bundle has it, from
// the state.json that Commit replaces, as it is when Commit runs; without
// it, or without a valid state.json, the state given to PrepareInstall is
// written.
func TestCommitKeepsChoices(t *testing.T) {
	for name, tc := range map[string]struct {
		keep      bool
		route     string // set after PrepareInstall; "" leaves 主线路, not in the bundle
		old       string // replaces state.json when set
		wantRoute string
		wantCheck bool
	}{
		"kept":       {keep: true, route: "line2", wantRoute: "line2", wantCheck: false},
		"route gone": {keep: true, wantRoute: "线路一", wantCheck: false},
		"not kept":   {keep: false, route: "line2", wantRoute: "线路一", wantCheck: true},
		"corrupt":    {keep: true, old: "{", wantRoute: "线路一", wantCheck: true},
		"not valid":  {keep: true, old: withField(t, withField(t, baseState, "auto_check", "false"), "route", `""`), wantRoute: "线路一", wantCheck: true},
	} {
		t.Run(name, func(t *testing.T) {
			e := installed(t)
			p, err := e.s.PrepareInstall(testBundle(), testState())
			if err != nil {
				t.Fatal(err)
			}
			if tc.keep {
				p.KeepChoices()
			}
			// What changes after PrepareInstall counts: the daemon may change
			// state.json until it is stopped.
			if err := e.s.SetAutoCheck(false); err != nil {
				t.Fatal(err)
			}
			if tc.route != "" {
				if err := e.s.SetRoute(tc.route); err != nil {
					t.Fatal(err)
				}
			}
			if tc.old != "" {
				e.put(e.files.State, tc.old)
			}
			if err := p.Commit(); err != nil {
				t.Fatal(err)
			}
			want := testState()
			want.SchemaVersion, want.Route, want.AutoCheck = 1, tc.wantRoute, tc.wantCheck
			if st, err := e.newStore().State(); err != nil || st != want {
				t.Errorf("%+v, %v, want %+v", st, err, want)
			}
		})
	}
}

// ---- device bundles ----

const vectorDir = "../../../docs/contracts/testdata/bundle-v3"

func vectorFile(t *testing.T, elem ...string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(append([]string{vectorDir}, elem...)...))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func vectorKeys(t *testing.T) trust.BundleKeys {
	t.Helper()
	lines := strings.SplitAfter(string(vectorFile(t, "bundle-keyset.pub")), "\n")
	var keys []trust.PublicKey
	for i := 0; i+1 < len(lines); i += 2 {
		k, err := trust.ParsePublicKey([]byte(lines[i] + lines[i+1]))
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, k)
	}
	set, err := trust.NewBundleKeys(keys...)
	if err != nil {
		t.Fatal(err)
	}
	return set
}

func TestInstallOfVectors(t *testing.T) {
	var idx struct {
		Vectors []struct {
			Name  string
			Layer int
		}
	}
	if err := json.Unmarshal(vectorFile(t, "vectors.json"), &idx); err != nil {
		t.Fatal(err)
	}
	accepted := 0
	for _, v := range idx.Vectors {
		if v.Layer != 0 {
			continue
		}
		accepted++
		data := vectorFile(t, v.Name, bundle.OuterZipName)
		b, err := bundle.Open(data, vectorFile(t, v.Name, bundle.OuterDigestName), vectorKeys(t))
		if err != nil {
			t.Fatal(err)
		}
		zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
		if err != nil {
			t.Fatal(err)
		}
		members := map[string][]byte{}
		for _, f := range zr.File {
			r, err := f.Open()
			if err != nil {
				t.Fatal(err)
			}
			if members[f.Name], err = io.ReadAll(r); err != nil {
				t.Fatal(err)
			}
		}
		var m bundle.ManifestV3
		if err := json.Unmarshal(members[bundle.FileManifest], &m); err != nil {
			t.Fatal(err)
		}
		want := Device{
			SchemaVersion: 1, DeviceID: m.DeviceID, VMHostname: m.VMHostname, HubPublicKey: m.WireGuardPublicKey,
			ClientPublicKey: m.ClientWireGuardPublicKey, DeviceAddress: m.WireGuardAddress, Gateway: m.SSHGateway,
			Endpoints: m.Endpoints, MTU: bundle.DefaultMTU,
			DesktopURL: m.DesktopURL, TLSCertificateSHA256: m.TLSCertificateSHA256,
		}
		if m.MTU != nil {
			want.MTU = *m.MTU
		}
		if d, err := DeviceFromBundle(b); err != nil || !reflect.DeepEqual(d, want) {
			t.Errorf("%s: %+v, %v\nwant %+v", v.Name, d, err, want)
		}

		e := newEnv(t)
		if err := e.install(b, testState()); err != nil {
			t.Fatal(err)
		}
		if d, err := e.s.Device(); err != nil || !reflect.DeepEqual(d, want) {
			t.Errorf("%s: %+v, %v", v.Name, d, err)
		}
		if a, err := e.s.AntiRollback(); err != nil || a.IssuedAt[m.DeviceID] != m.IssuedAt {
			t.Errorf("%s: %+v, %v", v.Name, a, err)
		}

		// Neither the private keys nor the bundle itself.
		p, err := e.s.PrepareInstall(b, testState())
		if err != nil {
			t.Fatal(err)
		}
		d, _ := DeviceFromBundle(b)
		out := fmt.Sprintf("%v %+v %#v %s", p, p, d, e.raw(e.files.State)+e.raw(e.files.Device)+e.raw(e.files.AntiRollback))
		secrets := []string{
			strings.TrimSpace(string(members[bundle.FileWGKey])), string(members[bundle.FileManifest]),
			string(members[bundle.FileSignature]), string(members[bundle.FileKnownHosts]),
		}
		for _, l := range strings.Split(string(members[bundle.FileClientKey]), "\n") {
			if len(l) > 16 {
				secrets = append(secrets, l)
			}
		}
		for _, secret := range secrets {
			if secret == "" || strings.Contains(out, secret) || strings.Contains(out, fmt.Sprint([]byte(secret))) {
				t.Errorf("%s: %q", v.Name, secret)
			}
		}
	}
	if accepted != 4 {
		t.Errorf("%d vectors, want 4", accepted)
	}
}

func TestDeviceFromBundle(t *testing.T) {
	// The VM is not named after the device.
	b := testBundle()
	b.DeviceID, b.VMHostname = "laptop-2", "oci-hub-someone"
	d, err := DeviceFromBundle(b)
	if err != nil || d.DeviceID != "laptop-2" || d.VMHostname != "oci-hub-someone" || d.ClientPublicKey != wgPublic(t) {
		t.Errorf("%+v, %v", d, err)
	}
	d.Endpoints[0].Name = "x"
	if b.Root.Endpoints[0].Name == "x" {
		t.Error("the endpoints are shared")
	}
	if d, err := DeviceFromBundle(nil); !errors.Is(err, ErrInvalid) || !reflect.DeepEqual(d, Device{}) {
		t.Errorf("%+v, %v", d, err)
	}
	b.Root.HubPublicKey = [32]byte{}
	if d, err := DeviceFromBundle(b); !errors.Is(err, ErrInvalid) || !reflect.DeepEqual(d, Device{}) {
		t.Errorf("%+v, %v", d, err)
	}
}

// RaiseHighestRelease raises the highest release in the write that raises the
// issue time, and never lowers it. Without it the field stays.
func TestInstallRaisesHighestRelease(t *testing.T) {
	marker := errors.New("marker")
	for name, tc := range map[string]struct {
		recorded, version string
		above             bool
		failed            error
		want              string
	}{
		"higher":          {"1.2.3", "1.10.0", true, nil, "1.10.0"},
		"not higher":      {"1.2.3", "1.2.2", false, nil, "1.2.3"},
		"none recorded":   {"", "0.1.0", false, nil, "0.1.0"},
		"not asked for":   {"1.2.3", "", false, nil, "1.2.3"},
		"cannot compare":  {"1.2.3", "x", false, marker, "1.2.3"},
		"not valid UTF-8": {"1.2.3", "\xff", true, ErrInvalid, "1.2.3"},
	} {
		t.Run(name, func(t *testing.T) {
			e := installed(t)
			e.put(e.files.AntiRollback, withField(t, withField(t, baseRecord, "highest_release", fmt.Sprintf("%q", tc.recorded)), "later", "1"))
			p, err := e.s.PrepareInstall(testBundle(), testState())
			if err != nil {
				t.Fatal(err)
			}
			if tc.version != "" {
				p.RaiseHighestRelease(tc.version, func(version, recorded string) (bool, error) {
					if version != tc.version || recorded != tc.recorded {
						t.Errorf("compared %q with %q", version, recorded)
					}
					if tc.failed == marker {
						return false, marker
					}
					return tc.above, nil
				})
			}
			want := e.order()
			if tc.failed != nil {
				want = nil
			}
			if w := e.written(func() {
				if err := p.Commit(); !errors.Is(err, tc.failed) {
					t.Errorf("%v", err)
				}
			}); !slices.Equal(w, want) {
				t.Errorf("wrote %v", w)
			}
			a, err := e.s.AntiRollback()
			if err != nil || a.HighestRelease != tc.want || len(a.RejectedReleases) != 2 || field(t, e.raw(e.files.AntiRollback), "later") != "1" {
				t.Errorf("%+v, %v", a, err)
			}
		})
	}
}
