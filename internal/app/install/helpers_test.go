package install

import (
	"io/fs"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/blue126/remotecc-client/internal/buildinfo"
	"github.com/blue126/remotecc-client/internal/core/codes"
	"github.com/blue126/remotecc-client/internal/core/paths"
	"github.com/blue126/remotecc-client/internal/core/state"
	"github.com/blue126/remotecc-client/internal/port"
	"github.com/blue126/remotecc-client/internal/port/fake"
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
}

func (r *recUserFS) wrote(op, p string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.writes = append(r.writes, op+" "+p)
}

func (r *recUserFS) ReadFile(p string) ([]byte, error) {
	data, err := r.UserFS.ReadFile(p)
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
	return r.UserFS.WriteFileAtomic(p, data, perm)
}

func (r *recUserFS) MkdirAll(p string, perm fs.FileMode) error {
	r.wrote("MkdirAll", p)
	return r.UserFS.MkdirAll(p, perm)
}

func (r *recUserFS) Remove(p string) error {
	r.wrote("Remove", p)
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
	lock *fake.InstanceLock
	env  *fake.Env
	deps Deps
	// userFSFor records whom UserFS was made for.
	userFSFor []port.User
	// mark is the number of PrivFS writes before the run.
	mark int
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	setBuild(t, buildinfo.DevVersion, strings.Join(keyLines(t, "bundle-keyset.pub"), ","))
	e := &testEnv{
		t:    t,
		priv: fake.NewPrivFS(),
		home: fake.NewUserFS(),
		svc:  &fake.Service{},
		lock: &fake.InstanceLock{},
		env: &fake.Env{
			IsElevated: true,
			User:       port.Identity{Kind: port.IdentityUID, Value: "501"},
			Users:      []port.User{alice, bob, admin},
		},
	}
	e.ufs = &recUserFS{UserFS: e.home, reads: map[string]int{}}
	must(t, e.priv.MkdirAll("/usr/local/bin", 0o755))
	must(t, e.priv.WriteFileAtomic(exePath, []byte(program), 0o755))
	must(t, e.home.MkdirAll(downloads, 0o700))
	must(t, e.home.Chown(home, 501, 20))
	must(t, e.home.Chown(downloads, 501, 20))
	e.putBundle(downloads, "device-bundle", "ok-base")
	e.deps = Deps{
		Version: "1.2.3",
		Roots:   roots,
		Env:     e.env,
		PrivFS:  e.priv,
		UserFS: func(u port.User) (port.UserFS, error) {
			e.userFSFor = append(e.userFSFor, u)
			return e.ufs, nil
		},
		Service:    e.svc,
		Lock:       e.lock,
		Executable: exePath,
	}
	return e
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

// startMark remembers the writes so far; noChange compares with it.
func (e *testEnv) startMark() { e.mark = len(e.priv.Writes()) }

// noChange checks that nothing was written, the service manager was not
// called, the install lock was not taken and the files of the employee were
// not touched.
func (e *testEnv) noChange(what string) {
	e.t.Helper()
	if w := e.priv.Writes()[e.mark:]; len(w) != 0 {
		e.t.Errorf("%s: install directory writes %+v", what, w)
	}
	if c := e.svc.Calls(); len(c) != 0 {
		e.t.Errorf("%s: service calls %q", what, c)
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
