package state

import (
	"bytes"
	"crypto/ecdh"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io/fs"
	"net/netip"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/blue126/remotecc-client/internal/core/bundle"
	"github.com/blue126/remotecc-client/internal/core/paths"
	"github.com/blue126/remotecc-client/internal/port"
	"github.com/blue126/remotecc-client/internal/port/fake"
)

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func key32(n byte) string { return b64(bytes.Repeat([]byte{n}, 32)) }

// leafHex is the certificate digest of the test devices.
var leafHex = strings.Repeat("0a", 32)

var (
	baseState  = `{"schema_version":1,"route":"主线路","auto_check":true,"employee":{"kind":"uid","value":"501"},"employee_state_dir":"/Users/e/.remotecc/demo"}`
	baseDevice = `{"schema_version":1,"device_id":"demo","vm_hostname":"oci-hub-vm1","hub_public_key":"` + key32(9) + `","client_public_key":"` + key32(8) +
		`","device_address":"198.51.100.20/32","gateway":"192.0.2.10","endpoints":[{"name":"主线路","host":"hub.example.com"},{"name":"备用线路","host":"203.0.113.30"}],"mtu":1420,"desktop_url":"https://192.0.2.10:8443/","tls_certificate_sha256":"` + leafHex + `"}`
	baseRecord = `{"schema_version":1,"highest_release":"1.2.3","rejected_releases":["1.2.4","1.3.0-rc.1"],"issued_at":{"demo":"2026-11-20T08:00:00Z","other":"2026-11-21T08:00:00Z"}}`
)

func date(s string) time.Time {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		panic(err)
	}
	return t
}

// replace replaces exactly one occurrence.
func replace(t *testing.T, s, old, new string) string {
	t.Helper()
	if strings.Count(s, old) != 1 {
		t.Fatalf("%q is %d times in %q", old, strings.Count(s, old), s)
	}
	return strings.Replace(s, old, new, 1)
}

// withField sets a top-level field to raw JSON; "" removes it.
func withField(t *testing.T, doc, name, raw string) string {
	t.Helper()
	var m map[string]json.RawMessage
	if err := json.Unmarshal([]byte(doc), &m); err != nil {
		t.Fatal(err)
	}
	if raw == "" {
		delete(m, name)
	} else {
		m[name] = json.RawMessage(raw)
	}
	out, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

func field(t *testing.T, doc, name string) string {
	t.Helper()
	var m map[string]json.RawMessage
	if err := json.Unmarshal([]byte(doc), &m); err != nil {
		t.Fatal(err)
	}
	return string(m[name])
}

func newer(t *testing.T, doc string) string { return withField(t, doc, "schema_version", "2") }

// padded adds an unknown field so that doc, rewritten by the Store, has size
// bytes.
func padded(t *testing.T, doc string, size int) string {
	t.Helper()
	n := size - len(withField(t, doc, "zz_pad", `""`))
	if n < 0 {
		t.Fatal("already larger")
	}
	doc = withField(t, doc, "zz_pad", strconv.Quote(strings.Repeat("p", n)))
	if len(doc) != size {
		t.Fatalf("%d bytes, want %d", len(doc), size)
	}
	return doc
}

func testRoots() paths.Roots {
	if runtime.GOOS == "windows" {
		return paths.Roots{Program: `C:\p`, Data: `D:\d`}
	}
	return paths.Roots{Program: "/p", Data: "/d"}
}

type env struct {
	t     *testing.T
	fs    *fake.PrivFS
	files paths.StateFileSet
	s     *Store
}

// newEnv returns an empty installation.
func newEnv(t *testing.T) *env {
	t.Helper()
	e := &env{t: t, fs: fake.NewPrivFS()}
	var err error
	if e.files, err = paths.StateFiles(testRoots()); err != nil {
		t.Fatal(err)
	}
	if err := e.fs.MkdirAll(testRoots().Data, 0o755); err != nil {
		t.Fatal(err)
	}
	e.s = e.newStore()
	return e
}

// installed returns an installation with the base files.
func installed(t *testing.T) *env {
	e := newEnv(t)
	e.put(e.files.State, baseState)
	e.put(e.files.Device, baseDevice)
	e.put(e.files.AntiRollback, baseRecord)
	return e
}

func (e *env) newStore() *Store {
	s, err := New(e.fs, testRoots())
	if err != nil {
		e.t.Fatal(err)
	}
	return s
}

func (e *env) put(f paths.File, data string) {
	e.t.Helper()
	if err := e.fs.WriteFileAtomic(f.Path, []byte(data), f.Mode); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) remove(f paths.File) {
	e.t.Helper()
	if err := e.fs.Remove(f.Path); err != nil {
		e.t.Fatal(err)
	}
}

const absent = "<absent>"

func (e *env) raw(f paths.File) string {
	e.t.Helper()
	data, err := e.fs.ReadFile(f.Path)
	if errors.Is(err, fs.ErrNotExist) {
		return absent
	}
	if err != nil {
		e.t.Fatal(err)
	}
	return string(data)
}

// written runs f and returns the paths it wrote.
func (e *env) written(f func()) []string {
	e.t.Helper()
	before := len(e.fs.Writes())
	f()
	out := []string{}
	for _, c := range e.fs.Writes()[before:] {
		if c.Op != "WriteFileAtomic" || c.Perm != 0o600 {
			e.t.Errorf("%s with mode %v", c.Op, c.Perm)
		}
		out = append(out, c.Path)
	}
	return out
}

// refused runs f, which has to fail with want, write nothing and change no
// file.
func (e *env) refused(want error, f func() error) {
	e.t.Helper()
	all := []paths.File{e.files.State, e.files.Device, e.files.AntiRollback}
	before := map[paths.File]string{}
	for _, file := range all {
		before[file] = e.raw(file)
	}
	var err error
	if w := e.written(func() { err = f() }); len(w) != 0 {
		e.t.Errorf("wrote %v", w)
	}
	if !errors.Is(err, want) {
		e.t.Errorf("error %v, want %v", err, want)
	}
	for _, file := range all {
		if e.raw(file) != before[file] {
			e.t.Errorf("%s changed", file.Path)
		}
	}
}

func readState(s *Store) error  { _, err := s.State(); return err }
func readDevice(s *Store) error { _, err := s.Device(); return err }
func readRecord(s *Store) error { _, err := s.AntiRollback(); return err }
func readIssued(s *Store) error { _, _, err := s.IssuedAt("demo"); return err }

func setRoute(s *Store) error { return s.SetRoute("备用线路") }
func setCheck(s *Store) error { return s.SetAutoCheck(false) }
func setSwitch(s *Store) error {
	return s.SetSwitch(&Switch{Phase: SwitchTrying, From: "1.2.3", To: "1.3.0"})
}
func raise(s *Store) error { return s.RaiseIssuedAt("demo", date("2026-12-01T00:00:00Z")) }
func raiseHighest(s *Store) error {
	return s.RaiseHighestRelease("1.2.4", func(string, string) (bool, error) { return true, nil })
}
func reject(s *Store) error { return s.RejectRelease("1.3.0") }
func fail(s *Store) error   { _, err := s.FailRelease("1.3.0"); return err }

// target is a state file and what may be done with it.
type target struct {
	name    string
	base    string
	file    func(paths.StateFileSet) paths.File
	reads   []func(*Store) error
	changes []func(*Store) error
}

func targets() []target {
	return []target{
		{"state", baseState, func(f paths.StateFileSet) paths.File { return f.State }, []func(*Store) error{readState}, []func(*Store) error{setRoute, setCheck, setSwitch}},
		{"device", baseDevice, func(f paths.StateFileSet) paths.File { return f.Device }, []func(*Store) error{readDevice}, nil},
		{"record", baseRecord, func(f paths.StateFileSet) paths.File { return f.AntiRollback }, []func(*Store) error{readRecord, readIssued}, []func(*Store) error{raise, raiseHighest, reject, fail}},
	}
}

var testWG = bytes.Repeat([]byte{0x48}, 32)

func wgPublic(t *testing.T) string {
	t.Helper()
	k, err := ecdh.X25519().NewPrivateKey(testWG)
	if err != nil {
		t.Fatal(err)
	}
	return b64(k.PublicKey().Bytes())
}

func testBundle() *bundle.Bundle {
	return &bundle.Bundle{
		DeviceID: "demo", VMHostname: "oci-hub-vm1", IssuedAt: date("2026-11-22T08:00:00Z"),
		DesktopURL: "https://192.0.2.10:8443/", TLSCertificateSHA256: [32]byte(bytes.Repeat([]byte{0x0a}, 32)),
		Root: bundle.RootPart{
			WGKeyFile:     bundle.NewSecret([]byte(b64(testWG) + "\n")),
			HubPublicKey:  [32]byte(bytes.Repeat([]byte{9}, 32)),
			DeviceAddress: netip.MustParsePrefix("198.51.100.20/32"),
			Gateway:       netip.MustParseAddr("192.0.2.10"),
			TunnelName:    bundle.TunnelName("demo"),
			Endpoints:     []bundle.Endpoint{{Name: "线路一", Host: "hub.example.com"}, {Name: "line2", Host: "203.0.113.30"}},
			MTU:           1280,
		},
	}
}

func testState() State {
	return State{
		Route: "线路一", AutoCheck: true, Employee: Employee{Kind: port.IdentityUID, Value: "502"},
		EmployeeStateDir: "/Users/new/.remotecc/demo",
	}
}
