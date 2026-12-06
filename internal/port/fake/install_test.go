package fake

import (
	"errors"
	"io/fs"
	"reflect"
	"testing"

	"github.com/blue126/remotecc-client/internal/port"
)

func TestPrivFSSymlinkAtomic(t *testing.T) {
	f := NewPrivFS()
	if err := f.MkdirAll("/p/versions/1", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := f.SymlinkAtomic("versions/1", "/p/current"); err != nil {
		t.Fatal(err)
	}
	if err := f.SymlinkAtomic("versions/2", "/p/current"); err != nil {
		t.Fatal(err)
	}
	if got, err := f.Readlink("/p/current"); err != nil || got != "versions/2" {
		t.Errorf("%q, %v", got, err)
	}
	if err := f.SymlinkAtomic("x", "/p/versions"); err == nil {
		t.Error("replaced a directory")
	}
	if err := f.SymlinkAtomic("x", "/missing/current"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("no parent: %v", err)
	}
	boom := errors.New("boom")
	f.FailWrite("/p/current", boom, false)
	if err := f.SymlinkAtomic("versions/3", "/p/current"); !errors.Is(err, boom) {
		t.Errorf("%v", err)
	}
	if got, _ := f.Readlink("/p/current"); got != "versions/2" {
		t.Errorf("failed link changed it: %q", got)
	}
	w := f.Writes()
	if last := w[len(w)-1]; last.Op != "SymlinkAtomic" || string(last.Data) != "versions/3" {
		t.Errorf("%+v", last)
	}
}

func TestPrivFSCreateExclusive(t *testing.T) {
	f := NewPrivFS()
	if err := f.CreateExclusive("/k", []byte("a"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := f.CreateExclusive("/k", []byte("b"), 0o600); !errors.Is(err, fs.ErrExist) {
		t.Errorf("second create: %v", err)
	}
	if got, _ := f.ReadFile("/k"); string(got) != "a" {
		t.Errorf("%q", got)
	}
	if info, _ := f.Lstat("/k"); info.Mode() != 0o600 {
		t.Errorf("mode %v", info.Mode())
	}
	_ = f.Symlink("/elsewhere", "/l")
	if err := f.CreateExclusive("/l", []byte("x"), 0o600); !errors.Is(err, fs.ErrExist) {
		t.Errorf("over a link: %v", err)
	}
	if _, err := f.ReadFile("/elsewhere"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("followed the link: %v", err)
	}
	if n := len(f.Writes()); n != 3 {
		t.Errorf("%d writes", n)
	}
}

func TestUserFSOwner(t *testing.T) {
	f := NewUserFS()
	_ = f.MkdirAll("/Users/a/x", 0o755)
	if err := f.Chown("/Users/a", 501, 20); err != nil {
		t.Fatal(err)
	}
	if uid, gid, err := f.Owner("/Users/a"); err != nil || uid != 501 || gid != 20 {
		t.Errorf("%d %d %v", uid, gid, err)
	}
	if uid, _, err := f.Owner("/Users/a/x"); err != nil || uid != 0 {
		t.Errorf("default owner %d, %v", uid, err)
	}
	_ = f.Symlink("/Users/a/x", "/Users/a/l")
	if _, _, err := f.Owner("/Users/a/l"); !errors.Is(err, port.ErrSymlink) {
		t.Errorf("link: %v", err)
	}
	if _, _, err := f.Owner("/Users/a/l/y"); !errors.Is(err, port.ErrSymlink) {
		t.Errorf("through a link: %v", err)
	}
	if _, _, err := f.Owner("/Users/b"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("missing: %v", err)
	}
}

func TestEnvLookupUser(t *testing.T) {
	e := &Env{Users: []port.User{{Name: "alice", UID: 501, GID: 20, Home: "/Users/alice"}}}
	for _, key := range []string{"alice", "501"} {
		if u, err := e.LookupUser(key); err != nil || u.Name != "alice" {
			t.Errorf("%s: %+v, %v", key, u, err)
		}
	}
	if _, err := e.LookupUser("bob"); !errors.Is(err, port.ErrUnknownUser) {
		t.Errorf("%v", err)
	}
}

func TestServiceCallsAndRefusals(t *testing.T) {
	s := &Service{}
	if err := s.Stop(); !errors.Is(err, ErrNotInstalled) {
		t.Errorf("stop: %v", err)
	}
	_ = s.Install()
	if err := s.Install(); !errors.Is(err, ErrInstalled) {
		t.Errorf("install twice: %v", err)
	}
	if err := s.Stop(); !errors.Is(err, ErrNotRunning) {
		t.Errorf("stop stopped: %v", err)
	}
	_ = s.Start()
	if err := s.Start(); !errors.Is(err, ErrRunning) {
		t.Errorf("start running: %v", err)
	}
	if st, _ := s.Status(); st != port.ServiceRunning {
		t.Errorf("%s", st)
	}
	want := []string{"Stop", "Install", "Install", "Stop", "Start", "Start", "Status"}
	if got := s.Calls(); !reflect.DeepEqual(got, want) {
		t.Errorf("calls %q", got)
	}
	if st, _ := NewInstalledService(true).Status(); st != port.ServiceRunning {
		t.Errorf("installed running: %s", st)
	}
	if st, _ := NewInstalledService(false).Status(); st != port.ServiceStopped {
		t.Errorf("installed stopped: %s", st)
	}
}
