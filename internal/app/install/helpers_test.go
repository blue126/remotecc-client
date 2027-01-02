package install

import (
	"bufio"
	"context"
	"encoding/json"
	"io/fs"
	"net"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/blue126/remotecc-client/internal/buildinfo"
	"github.com/blue126/remotecc-client/internal/core/codes"
	"github.com/blue126/remotecc-client/internal/core/control"
	"github.com/blue126/remotecc-client/internal/core/paths"
	"github.com/blue126/remotecc-client/internal/core/state"
	"github.com/blue126/remotecc-client/internal/core/trust"
	"github.com/blue126/remotecc-client/internal/port"
	"github.com/blue126/remotecc-client/internal/port/fake"
	"github.com/blue126/remotecc-client/test/e2e/fakerelease"
)

const (
	root      = "/Library/Application Support/remotecc"
	home      = "/Users/alice"
	downloads = home + "/Downloads"
	exePath   = "/usr/local/bin/remotecc"
	program   = "PROGRAM-BYTES"
	// The device of the vector ok-base.
	deviceID  = "demo"
	issuedAt  = "2026-11-20T08:00:00Z"
	clientKey = "AAb/3Jq8KwmenCuiityg7yVKexyXabi7gBVBSQpGpXU="
)

var (
	roots = paths.Roots{Program: root, Data: root}
	alice = port.User{Name: "alice", UID: 501, GID: 20, Home: home}
	bob   = port.User{Name: "bob", UID: 502, GID: 20, Home: "/Users/bob"}
	admin = port.User{Name: "root", UID: 0, GID: 0, Home: "/var/root"}
)

// recUserFS records what install does to the files of the employee.
type recUserFS struct {
	port.UserFS
	mu     sync.Mutex
	writes []string
	reads  map[string]int
	// afterRead, when set, runs after each ReadFile, with the path.
	afterRead func(p string)
	// failWrite makes WriteFileAtomic of a path fail without a change.
	failWrite map[string]error
	// failRead makes ReadFile and Inspect of a path fail.
	failRead map[string]error
	// failRename makes Rename of a source path fail without a change.
	failRename map[string]error
	// failRemove makes Remove of a path fail without a change.
	failRemove map[string]error
	// inspects counts Inspect by path.
	inspects map[string]int
}

func (r *recUserFS) Inspect(p string) (port.FileStat, error) {
	r.mu.Lock()
	r.inspects[p]++
	err := r.failRead[p]
	r.mu.Unlock()
	if err != nil {
		return port.FileStat{}, err
	}
	return r.UserFS.Inspect(p)
}

// touched reports whether a path below dir was read or described.
func (r *recUserFS) touched(dir string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for p := range r.reads {
		if strings.HasPrefix(p, dir) {
			return true
		}
	}
	for p := range r.inspects {
		if strings.HasPrefix(p, dir) {
			return true
		}
	}
	return false
}

func (r *recUserFS) wrote(op, p string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.writes = append(r.writes, op+" "+p)
}

func (r *recUserFS) ReadFile(p string) ([]byte, error) {
	r.mu.Lock()
	failed := r.failRead[p]
	r.mu.Unlock()
	data, err := r.UserFS.ReadFile(p)
	if failed != nil {
		data, err = nil, failed
	}
	r.mu.Lock()
	r.reads[p]++
	after := r.afterRead
	r.mu.Unlock()
	if after != nil {
		after(p)
	}
	return data, err
}

func (r *recUserFS) WriteFileAtomic(p string, data []byte, perm fs.FileMode) error {
	r.wrote("WriteFileAtomic", p)
	r.mu.Lock()
	err := r.failWrite[p]
	r.mu.Unlock()
	if err != nil {
		return err
	}
	return r.UserFS.WriteFileAtomic(p, data, perm)
}

func (r *recUserFS) MkdirAll(p string, perm fs.FileMode) error {
	r.wrote("MkdirAll", p)
	return r.UserFS.MkdirAll(p, perm)
}

func (r *recUserFS) Rename(from, to string) error {
	r.wrote("Rename", from+" -> "+to)
	r.mu.Lock()
	err := r.failRename[from]
	r.mu.Unlock()
	if err != nil {
		return err
	}
	return r.UserFS.Rename(from, to)
}

func (r *recUserFS) Remove(p string) error {
	r.wrote("Remove", p)
	r.mu.Lock()
	err := r.failRemove[p]
	r.mu.Unlock()
	if err != nil {
		return err
	}
	return r.UserFS.Remove(p)
}

// testEnv is a machine of fakes with alice's downloads holding the bundle
// ok-base.
type testEnv struct {
	t    *testing.T
	priv *fake.PrivFS
	home *fake.UserFS
	ufs  *recUserFS
	svc  *fake.Service
	// legacy has no running tunnel and nobody holding an address until a
	// test says so.
	legacy *fake.LegacyTunnel
	lock   *fake.InstanceLock
	env    *fake.Env
	// daemon answers status on the control channel; procs runs verify.
	daemon *daemonStub
	procs  *fake.ProcRunner
	clock  *fake.Clock
	// signer signs the release that the program is from; see setVersion.
	signer fakerelease.Signer
	deps   Deps
	// userFSFor records whom UserFS was made for.
	userFSFor []port.User
	// mark is the number of PrivFS writes before the run, and svcMark that
	// of the calls of the service manager.
	mark, svcMark int
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("no install on Windows")
	}
	setBuild(t, buildinfo.DevVersion, strings.Join(keyLines(t, "bundle-keyset.pub"), ","))
	e := &testEnv{
		t:      t,
		priv:   fake.NewPrivFS(),
		home:   fake.NewUserFS(),
		svc:    &fake.Service{},
		legacy: &fake.LegacyTunnel{},
		lock:   &fake.InstanceLock{},
		env: &fake.Env{
			IsElevated: true,
			User:       port.Identity{Kind: port.IdentityUID, Value: "501"},
			Users:      []port.User{alice, bob, admin},
		},
	}
	e.ufs = &recUserFS{UserFS: e.home, reads: map[string]int{}, failWrite: map[string]error{},
		failRead: map[string]error{}, failRename: map[string]error{}, failRemove: map[string]error{}, inspects: map[string]int{}}
	e.daemon = &daemonStub{tunnel: func(int) control.TunnelState { return control.TunnelStateUp }}
	e.procs = &fake.ProcRunner{Handler: verifyAnswer(codes.ConnectionVerified)}
	e.clock = fake.NewClock(time.Date(2026, 12, 7, 9, 0, 0, 0, time.UTC))
	e.daemon.now = e.clock.Now
	e.signer = fakerelease.NewSigner(1, 1)
	must(t, e.priv.MkdirAll("/usr/local/bin", 0o755))
	must(t, e.home.MkdirAll(downloads, 0o700))
	must(t, e.home.Chown(home, 501, 20))
	must(t, e.home.Chown(downloads, 501, 20))
	e.putBundle(downloads, "device-bundle", "ok-base")
	// What UserFS creates from here on belongs to alice, as the real one
	// acting as her makes it.
	e.home.CreateAs(501, 20)
	e.deps = Deps{
		OS:         "darwin",
		Arch:       "arm64",
		UpdateKeys: keysOf(t, e.signer),
		Roots:      roots,
		Env:        e.env,
		PrivFS:     e.priv,
		UserFS: func(u port.User) (port.UserFS, error) {
			e.userFSFor = append(e.userFSFor, u)
			return e.ufs, nil
		},
		Service:    e.svc,
		Legacy:     e.legacy,
		Lock:       e.lock,
		Executable: exePath,
		Control:    &fake.ControlDialer{Handler: e.daemon.handle},
		Procs:      e.procs,
		Clock:      e.clock,
	}
	e.setVersion("1.2.3")
	return e
}

func keysOf(t *testing.T, s fakerelease.Signer) trust.ReleaseKeys {
	t.Helper()
	key, err := trust.ParsePublicKey(s.Public())
	must(t, err)
	keys, err := trust.NewReleaseKeys(key)
	must(t, err)
	return keys
}

// release is the release of a version for the platform of the fixture.
func (e *testEnv) release(version string) fakerelease.Release {
	now := e.clock.Now()
	return fakerelease.Release{Version: version, Issued: now.Add(-time.Hour), Expires: now.Add(180 * 24 * time.Hour),
		OS: "darwin", Arch: "arm64", Program: []byte(program)}
}

// setVersion makes the running program the one of a release: it is of that
// version, and its signed manifest is beside it.
func (e *testEnv) setVersion(version string) {
	e.t.Helper()
	e.deps.Version, e.deps.Executable = version, exePath
	e.place(e.release(version), e.signer)
}

// place puts the program of r, its manifest and the signature by s where the
// running program is.
func (e *testEnv) place(r fakerelease.Release, s fakerelease.Signer) {
	e.t.Helper()
	manifest, signature := paths.ReleaseFiles(e.deps.Executable)
	must(e.t, e.priv.WriteFileAtomic(e.deps.Executable, r.Program, 0o755))
	must(e.t, e.priv.WriteFileAtomic(manifest.Path, r.Manifest(), 0o644))
	must(e.t, e.priv.WriteFileAtomic(signature.Path, s.Sign(r.Manifest()), 0o644))
}

// daemonStub is a daemon on the control channel that answers status with
// the tunnel state that tunnel gives for the n-th query, from 1.
type daemonStub struct {
	mu      sync.Mutex
	queries int
	tunnel  func(n int) control.TunnelState
	device  string // the device_id it reports, deviceID when empty
	// dir is the employee state directory it reports, stateDir when
	// empty.
	dir string
	// problem is what it names as the reason that there is no tunnel.
	problem codes.Code
	// handshake gives the last handshake it reports for the n-th query:
	// nil means none. Unset, it is the clock's now (a fresh handshake).
	handshake func(n int) *time.Time
	now       func() time.Time
	// onQuery, when set, runs on each status query.
	onQuery func()
}

func (d *daemonStub) handle(conn net.Conn) {
	defer conn.Close()
	r := bufio.NewReader(conn)
	if _, err := r.ReadBytes('\n'); err != nil {
		return
	}
	if _, err := conn.Write([]byte(`{"v":"` + control.Version + `"}` + "\n")); err != nil {
		return
	}
	line, err := r.ReadBytes('\n')
	if err != nil {
		return
	}
	var req control.Request
	if json.Unmarshal(line, &req) != nil || req.Cmd != control.CmdStatus {
		return
	}
	if d.onQuery != nil {
		d.onQuery()
	}
	d.mu.Lock()
	d.queries++
	st := d.tunnel(d.queries)
	var last *string
	at := d.now()
	hs := &at
	if d.handshake != nil {
		hs = d.handshake(d.queries)
	}
	if hs != nil {
		s := hs.UTC().Format(time.RFC3339)
		last = &s
	}
	d.mu.Unlock()
	dev := d.device
	if dev == "" {
		dev = deviceID
	}
	dir := d.dir
	if dir == "" {
		dir = stateDir
	}
	status := control.StatusData{Version: "1.2.3", Tunnel: st, DeviceID: &dev, EmployeeStateDir: dir, LastHandshake: last}
	if st != control.TunnelStateUp && d.problem != "" {
		status.Problem = &d.problem
	}
	data, _ := json.Marshal(status)
	resp, _ := json.Marshal(control.Response{ID: &req.ID, Code: codes.OK, Data: data})
	_, _ = conn.Write(append(resp, '\n'))
}

func (d *daemonStub) count() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.queries
}

// verifyAnswer is remotecc verify that prints the result line of code.
func verifyAnswer(code codes.Code) func(context.Context, port.Cmd) (port.Result, error) {
	return func(context.Context, port.Cmd) (port.Result, error) {
		line := `{"schema_version":1,"code":"` + string(code) + `","checks":[]}` + "\n"
		return port.Result{ExitCode: code.ExitCode(), Stdout: []byte(line), Stderr: []byte("verify: details\n")}, nil
	}
}

// advanceWhileWaiting fires every timer install waits on until stop is
// called, and returns stop.
func (e *testEnv) advanceWhileWaiting() (stop func()) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			if e.clock.BlockUntil(ctx, 1) != nil {
				return
			}
			e.clock.Advance(statusInterval)
		}
	}()
	return func() {
		cancel()
		<-done
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// putBundle writes the vector as <dir>/<stem>.zip and <stem>.sha256.
func (e *testEnv) putBundle(dir, stem, vector string) {
	e.t.Helper()
	zipData, digest := readVector(e.t, vector)
	must(e.t, e.home.MkdirAll(dir, 0o700))
	must(e.t, e.home.WriteFileAtomic(dir+"/"+stem+".zip", zipData, 0o600))
	must(e.t, e.home.WriteFileAtomic(dir+"/"+stem+".sha256", digest, 0o600))
}

// startMark remembers the writes and service calls so far; noChange
// compares with it.
func (e *testEnv) startMark() {
	e.mark = len(e.priv.Writes())
	e.svcMark = len(e.svc.Calls())
}

// noChange checks that nothing was written, the service manager was asked
// at most once for the state of the service and not called otherwise, no
// legacy tunnel was stopped or restored, the install lock was not taken and
// the files of the employee were not touched.
func (e *testEnv) noChange(what string) {
	e.t.Helper()
	if w := e.priv.Writes()[e.mark:]; len(w) != 0 {
		e.t.Errorf("%s: install directory writes %+v", what, w)
	}
	if c := e.svc.Calls()[e.svcMark:]; len(c) > 1 || len(c) == 1 && c[0] != "Status" {
		e.t.Errorf("%s: service calls %q", what, c)
	}
	if stops, restores := e.legacy.Calls(); stops != 0 || restores != 0 {
		e.t.Errorf("%s: legacy tunnel stopped %d, restored %d times", what, stops, restores)
	}
	if e.lock.Held() {
		e.t.Errorf("%s: install lock held", what)
	}
	if len(e.ufs.writes) != 0 {
		e.t.Errorf("%s: employee writes %q", what, e.ufs.writes)
	}
}

// run runs validate alone and then Run, which must give the same failure,
// and checks that neither changed anything.
func (e *testEnv) runFailing(req Request) Result {
	e.t.Helper()
	e.startMark()
	_, vres := validate(e.deps, req)
	if vres == nil {
		e.t.Fatalf("validate passed")
	}
	e.noChange("validate")
	e.startMark()
	res := Run(e.deps, req)
	if res.Code != vres.Code {
		e.t.Errorf("Run %s, validate %s", res.Code, vres.Code)
	}
	e.noChange("Run")
	return res
}

func (e *testEnv) store() *state.Store {
	e.t.Helper()
	s, err := state.New(e.priv, roots)
	must(e.t, err)
	return s
}

// raise records an issue time for the device in antirollback.json.
func (e *testEnv) raise(at string) {
	e.t.Helper()
	must(e.t, e.priv.MkdirAll(root, 0o755))
	tm, err := time.Parse(time.RFC3339, at)
	must(e.t, err)
	must(e.t, e.store().RaiseIssuedAt(deviceID, tm))
}

// highest writes antirollback.json with a highest verified release.
func (e *testEnv) highest(v string) {
	e.t.Helper()
	must(e.t, e.priv.MkdirAll(root, 0o755))
	data := `{"schema_version":1,"highest_release":"` + v + `","rejected_releases":[],"issued_at":{}}` + "\n"
	must(e.t, e.priv.WriteFileAtomic(root+"/antirollback.json", []byte(data), 0o600))
}

func (e *testEnv) read(p string) string {
	e.t.Helper()
	data, err := e.priv.ReadFile(p)
	if err != nil {
		e.t.Fatalf("%s: %v", p, err)
	}
	return string(data)
}

func (e *testEnv) versions() []string {
	e.t.Helper()
	entries, err := e.priv.ReadDir(root + "/versions")
	must(e.t, err)
	var out []string
	for _, x := range entries {
		out = append(out, x.Name())
	}
	return out
}

func wantCode(t *testing.T, res Result, want codes.Code) {
	t.Helper()
	if res.Code != want {
		t.Fatalf("code %s (%s), want %s", res.Code, res.Detail, want)
	}
}

func wantCalls(t *testing.T, s *fake.Service, want ...string) {
	t.Helper()
	if got := s.Calls(); !slices.Equal(got, want) && !(len(got) == 0 && len(want) == 0) {
		t.Errorf("service calls %q, want %q", got, want)
	}
}

func wantFields(t *testing.T, res Result, want map[string]any) {
	t.Helper()
	for k, v := range want {
		if !reflect.DeepEqual(res.Fields[k], v) {
			t.Errorf("field %s = %#v, want %#v", k, res.Fields[k], v)
		}
	}
}
