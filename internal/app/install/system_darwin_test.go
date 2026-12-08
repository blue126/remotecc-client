package install

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/blue126/remotecc-client/internal/core/paths"
	"github.com/blue126/remotecc-client/internal/platform/darwin"
	"github.com/blue126/remotecc-client/internal/port"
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

// The service the plist registers runs current/remotecc in the install
// directory, never the program that ran install.
func TestServiceExecutableIsCurrent(t *testing.T) {
	roots, _ := paths.DefaultRoots()
	exe, err := paths.ServiceExecutable(roots)
	if err != nil || exe != roots.Program+"/current/remotecc" {
		t.Errorf("%q, %v", exe, err)
	}
}
