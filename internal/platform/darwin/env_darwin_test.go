package darwin

import (
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/blue126/remotecc-client/internal/port"
)

// withEnvLookups replaces the lookups of Env for the rest of the test.
func withEnvLookups(t *testing.T, env map[string]string, euid int, users map[string]*user.User) {
	t.Helper()
	g, e, l, li := getenv, geteuid, lookupUser, lookupUserID
	t.Cleanup(func() { getenv, geteuid, lookupUser, lookupUserID = g, e, l, li })
	getenv = func(k string) string { return env[k] }
	geteuid = func() int { return euid }
	lookupUser = func(name string) (*user.User, error) {
		if u, ok := users[name]; ok {
			return u, nil
		}
		return nil, user.UnknownUserError(name)
	}
	lookupUserID = func(uid string) (*user.User, error) {
		for _, u := range users {
			if u.Uid == uid {
				return u, nil
			}
		}
		return nil, user.UnknownUserIdError(0)
	}
}

func TestEnv(t *testing.T) {
	alice := &user.User{Uid: "501", Gid: "20", Username: "alice", HomeDir: "/Users/alice"}
	broken := &user.User{Uid: "x", Gid: "20", Username: "broken", HomeDir: "/Users/broken"}
	homeless := &user.User{Uid: "502", Gid: "20", Username: "homeless", HomeDir: ""}
	users := map[string]*user.User{"alice": alice, "broken": broken, "homeless": homeless}
	e := NewEnv()
	if e.InWSL() {
		t.Error("WSL on macOS")
	}

	withEnvLookups(t, map[string]string{sudoUIDVar: "501"}, 0, users)
	if !e.Elevated() {
		t.Error("root is not elevated")
	}
	if id, err := e.RegisteredUserSource(); err != nil || id != (port.Identity{Kind: port.IdentityUID, Value: "501"}) {
		t.Errorf("%+v, %v", id, err)
	}
	for _, key := range []string{"alice", "501"} {
		u, err := e.LookupUser(key)
		if err != nil || u != (port.User{Name: "alice", UID: 501, GID: 20, Home: "/Users/alice"}) {
			t.Errorf("%s: %+v, %v", key, u, err)
		}
	}
	for _, key := range []string{"bob", "999"} {
		if _, err := e.LookupUser(key); !errors.Is(err, port.ErrUnknownUser) {
			t.Errorf("%s: %v", key, err)
		}
	}
	for _, key := range []string{"broken", "homeless"} {
		if _, err := e.LookupUser(key); !errors.Is(err, ErrUserRecord) {
			t.Errorf("%s: %v", key, err)
		}
	}

	for _, v := range []string{"", "0", "-1", "0501", "abc", "4294967295"} {
		withEnvLookups(t, map[string]string{sudoUIDVar: v}, 501, users)
		if e.Elevated() {
			t.Error("uid 501 is elevated")
		}
		if _, err := e.RegisteredUserSource(); !errors.Is(err, ErrNoInvoker) {
			t.Errorf("SUDO_UID %q: %v", v, err)
		}
	}
}

// TestEnvSystemLookup asks the system for the account running the test.
func TestEnvSystemLookup(t *testing.T) {
	uid := strconv.Itoa(os.Getuid())
	u, err := NewEnv().LookupUser(uid)
	if err != nil {
		t.Fatal(err)
	}
	if strconv.FormatUint(uint64(u.UID), 10) != uid || u.Name == "" || u.Home == "" {
		t.Errorf("%+v", u)
	}
	byName, err := NewEnv().LookupUser(u.Name)
	if err != nil || byName != u {
		t.Errorf("by name: %+v, %v", byName, err)
	}
	if _, err := NewEnv().LookupUser("no-such-account-remotecc-test"); !errors.Is(err, port.ErrUnknownUser) {
		t.Errorf("unknown: %v", err)
	}
}

func TestEnvInteractive(t *testing.T) {
	orig := isTerminal
	t.Cleanup(func() { isTerminal = orig })
	for _, tc := range []struct {
		in, out, want bool
	}{{true, true, true}, {true, false, false}, {false, true, false}, {false, false, false}} {
		isTerminal = func(fd int) bool {
			switch fd {
			case 0:
				return tc.in
			case 1:
				return tc.out
			}
			t.Errorf("asked about fd %d", fd)
			return false
		}
		if got := NewEnv().Interactive(); got != tc.want {
			t.Errorf("stdin %v, stdout %v: Interactive = %v", tc.in, tc.out, got)
		}
	}
}

func TestIsTerminalOnAPipe(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	if isTerminal(int(r.Fd())) || isTerminal(int(w.Fd())) {
		t.Error("a pipe is a terminal")
	}
}

func TestEnvFindTool(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "exe")
	plain := filepath.Join(dir, "plain")
	link := filepath.Join(dir, "link")
	sub := filepath.Join(dir, "sub")
	if err := os.WriteFile(exe, nil, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(plain, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(exe, link); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	e := NewEnv()
	missing := filepath.Join(dir, "missing")
	for _, tc := range []struct {
		cands []string
		want  string
	}{
		{[]string{missing, plain, sub, "exe", exe}, exe},
		{[]string{link, exe}, link},
		{[]string{missing, plain, sub}, ""},
		{nil, ""},
	} {
		got, ok := e.FindTool(tc.cands)
		if got != tc.want || ok != (tc.want != "") {
			t.Errorf("FindTool(%q) = %q, %v; want %q", tc.cands, got, ok, tc.want)
		}
	}
}
