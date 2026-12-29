package install

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/blue126/remotecc-client/internal/core/codes"
	"github.com/blue126/remotecc-client/internal/core/paths"
	"github.com/blue126/remotecc-client/internal/core/trust"
	"github.com/blue126/remotecc-client/internal/platform/darwin"
	"github.com/blue126/remotecc-client/internal/port"
	"github.com/blue126/remotecc-client/internal/port/fake"
	"github.com/blue126/remotecc-client/test/e2e/fakerelease"
)

func TestSystemDeps(t *testing.T) {
	t.Setenv("PATH", "/Users/alice/bin:/usr/bin")
	deps, res := systemDeps("1.2.3")
	if res != nil {
		t.Fatal(res.Detail)
	}
	// kardianos/service finds launchctl through PATH: only system
	// directories.
	if got := os.Getenv("PATH"); got != servicePATH {
		t.Errorf("PATH %q", got)
	}
	want, _ := paths.DefaultRoots()
	if deps.Roots != want || deps.Version != "1.2.3" || !filepath.IsAbs(deps.Executable) {
		t.Errorf("%+v", deps)
	}
	if _, ok := deps.Service.(*darwin.Service); !ok {
		t.Errorf("service %T", deps.Service)
	}
	if _, ok := deps.Lock.(*darwin.InstanceLock); !ok {
		t.Errorf("lock %T", deps.Lock)
	}
	if _, ok := deps.Env.(*darwin.Env); !ok {
		t.Errorf("env %T", deps.Env)
	}
	if _, ok := deps.PrivFS.(*darwin.PrivFS); !ok {
		t.Errorf("privfs %T", deps.PrivFS)
	}
	if _, ok := deps.Control.(*darwin.ControlDialer); !ok {
		t.Errorf("control %T", deps.Control)
	}
	if _, ok := deps.Legacy.(*darwin.LegacyTunnel); !ok {
		t.Errorf("legacy %T", deps.Legacy)
	}
	if _, ok := deps.Procs.(*darwin.ProcRunner); !ok {
		t.Errorf("procs %T", deps.Procs)
	}
	if deps.OS != runtime.GOOS || deps.Arch != runtime.GOARCH {
		t.Errorf("platform %s/%s", deps.OS, deps.Arch)
	}
	if !reflect.DeepEqual(deps.UpdateKeys, trust.EmbeddedReleaseKeys()) || reflect.DeepEqual(deps.UpdateKeys, trust.ReleaseKeys{}) {
		t.Error("not the embedded key")
	}
	if deps.Clock == nil || deps.Clock.Now().IsZero() {
		t.Error("no clock")
	}
	ufs, err := deps.UserFS(port.User{Name: "alice", UID: 501, GID: 20, Home: "/Users/alice"})
	if _, ok := ufs.(*darwin.UserFS); err != nil || !ok {
		t.Errorf("userfs %T, %v", ufs, err)
	}
	if _, err := deps.UserFS(port.User{Name: "root", Home: "/var/root"}); !errors.Is(err, darwin.ErrUserFSAccount) {
		t.Errorf("userfs for root: %v", err)
	}
}

// R1.5: a release signed by a test key does not pass with the dependencies of
// the system, whose files are read from the disk. It passes with that key, from
// a directory of this account.
func TestSystemRefusesTestKey(t *testing.T) {
	deps, res := systemDeps("1.2.3")
	if res != nil {
		t.Fatal(res.Detail)
	}
	reached := errors.New("the program passed")
	deps.Env = &fake.Env{IsElevated: true, User: port.Identity{Kind: port.IdentityUID, Value: "501"}, Users: []port.User{alice}}
	deps.UserFS = func(port.User) (port.UserFS, error) { return nil, reached }
	deps.Executable = filepath.Join(t.TempDir(), "remotecc")
	signer := fakerelease.NewSigner(1, 1)
	now := time.Now()
	r := fakerelease.Release{Version: "1.2.3", Issued: now.Add(-time.Hour), Expires: now.Add(time.Hour), Program: []byte(program)}
	manifest, signature := paths.ReleaseFiles(deps.Executable)
	for p, data := range map[string][]byte{deps.Executable: r.Program, manifest.Path: r.Manifest(), signature.Path: signer.Sign(r.Manifest())} {
		must(t, os.WriteFile(p, data, 0o600))
	}
	// validate alone: it never writes.
	if _, res = validate(deps, Request{AllowDevBuild: true}); res == nil || res.Code != codes.BinarySignatureInvalid {
		t.Errorf("%+v", res)
	}
	deps.UpdateKeys = keysOf(t, signer)
	if _, res = validate(deps, Request{}); res == nil || !strings.Contains(res.Detail, reached.Error()) {
		t.Errorf("%+v", res)
	}
}

// The service the plist registers runs current/remotecc in the install
// directory, never the program that ran install.
func TestServiceExecutableIsCurrent(t *testing.T) {
	roots, _ := paths.DefaultRoots()
	exe, err := paths.ServiceExecutable(roots)
	if err != nil || exe != roots.Program+"/current/remotecc" {
		t.Errorf("%q, %v", exe, err)
	}
}
