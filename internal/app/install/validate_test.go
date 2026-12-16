package install

import (
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/blue126/remotecc-client/internal/buildinfo"
	"github.com/blue126/remotecc-client/internal/core/codes"
	"github.com/blue126/remotecc-client/internal/port"
)

// R2: not elevated.
func TestNeedsAdmin(t *testing.T) {
	e := newTestEnv(t)
	e.env.IsElevated = false
	args := []string{"/Users/alice/My Files/device-bundle.zip", "--user", "alice", "--allow-dev-build"}
	res := e.runFailing(Request{Args: args, BundlePath: args[0], User: "alice", AllowDevBuild: true})
	wantCode(t, res, codes.NeedsAdmin)
	const want = "sudo remotecc install '/Users/alice/My Files/device-bundle.zip' --user alice --allow-dev-build"
	if res.Fields["command"] != want || !strings.Contains(res.Detail, want) {
		t.Errorf("command %q, detail %q", res.Fields["command"], res.Detail)
	}
	if len(e.userFSFor) != 0 {
		t.Error("UserFS was made before the check of root")
	}
	if got := Run(e.deps, Request{}).Fields["command"]; got != "sudo remotecc install" {
		t.Errorf("without arguments: %q", got)
	}
}

func TestShellQuote(t *testing.T) {
	for in, want := range map[string]string{
		"plain":            "plain",
		"/a/b-c_d.zip":     "/a/b-c_d.zip",
		"--user=alice":     "--user=alice",
		"":                 "''",
		"a b":              "'a b'",
		"it's":             `'it'\''s'`,
		"$(rm -rf /)":      "'$(rm -rf /)'",
		"device (1).zip":   "'device (1).zip'",
		"x\ny":             "'x\ny'",
		"name;touch /tmp/": "'name;touch /tmp/'",
	} {
		if got := shellQuote(in); got != want {
			t.Errorf("%q: %s, want %s", in, got, want)
		}
	}
}

// R2: no SUDO_UID and no --user.
func TestRegisteredUserUnknown(t *testing.T) {
	for name, tc := range map[string]struct {
		user    string
		srcErr  error
		srcUser port.Identity
	}{
		"logged in as root":        {srcErr: errors.New("no SUDO_UID")},
		"sid instead of uid":       {srcUser: port.Identity{Kind: port.IdentitySID, Value: "S-1-5-21-1"}},
		"--user of no account":     {user: "mallory"},
		"--user root":              {user: "root"},
		"sudo uid of no account":   {srcUser: port.Identity{Kind: port.IdentityUID, Value: "777"}},
		"--user root with sudo ok": {user: "0"},
	} {
		t.Run(name, func(t *testing.T) {
			e := newTestEnv(t)
			e.env.UserErr, e.env.User = tc.srcErr, tc.srcUser
			res := e.runFailing(Request{User: tc.user})
			wantCode(t, res, codes.RegisteredUserUnknown)
			if res.Detail == "" {
				t.Error("no reason")
			}
		})
	}
	e := newTestEnv(t)
	e.env.LookupErr = errors.New("directory service down")
	wantCode(t, e.runFailing(Request{}), codes.RegisteredUserUnknown)
}

// R2: --user names the employee when root runs install directly; it also
// wins over SUDO_UID.
func TestUserFlag(t *testing.T) {
	e := newTestEnv(t)
	e.env.UserErr = errors.New("no SUDO_UID")
	res := Run(e.deps, Request{User: "alice"})
	wantCode(t, res, codes.Installed)
	wantFields(t, res, map[string]any{"user": "alice"})
	if len(e.userFSFor) != 1 || e.userFSFor[0] != alice {
		t.Errorf("UserFS made for %+v", e.userFSFor)
	}

	e = newTestEnv(t)
	e.env.User = port.Identity{Kind: port.IdentityUID, Value: "502"}
	must(t, e.home.Chown(home, 501, 20))
	res = Run(e.deps, Request{User: "501"})
	wantCode(t, res, codes.Installed)
	wantFields(t, res, map[string]any{"user": "alice"})
}

// R3: a development build without --allow-dev-build.
func TestDevBuildRefused(t *testing.T) {
	e := newTestEnv(t)
	e.deps.Version = buildinfo.DevVersion
	res := e.runFailing(Request{})
	wantCode(t, res, codes.DevBuildRefused)
	wantFields(t, res, map[string]any{"user": "alice"})
	if _, ok := res.Fields["dev_build"]; ok {
		t.Error("dev_build on a refusal")
	}
	if len(e.ufs.reads) != 0 {
		t.Error("the bundle was read before the build was checked")
	}
}

// R4: a release build run from a place another account can change refuses,
// since its bytes could be swapped before the copy; a development build
// only warns.
func TestProgramLocation(t *testing.T) {
	for name, edit := range map[string]func(*testEnv){
		"program owned by the employee": func(e *testEnv) { must(t, e.priv.Chown(exePath, 501, 20)) },
		"directory writable by others":  func(e *testEnv) { must(t, e.priv.Chmod("/usr/local/bin", 0o777)) },
		"directory owned by the employee": func(e *testEnv) {
			must(t, e.priv.Chown("/usr/local", 501, 20))
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := newTestEnv(t)
			edit(e)
			res := e.runFailing(Request{})
			wantCode(t, res, codes.BinarySignatureInvalid)
			if len(e.ufs.reads) != 0 {
				t.Error("the bundle was read before the program was checked")
			}

			e = newTestEnv(t)
			edit(e)
			e.deps.Version = buildinfo.DevVersion
			res = Run(e.deps, Request{AllowDevBuild: true})
			wantCode(t, res, codes.Installed)
			if !strings.Contains(strings.Join(res.Notes, "\n"), "cannot be checked before it is copied") {
				t.Errorf("no warning: %q", res.Notes)
			}
		})
	}
}

// R1: no bundle, or more than one.
func TestBundleNotFoundAndAmbiguous(t *testing.T) {
	e := newTestEnv(t)
	must(t, e.home.Remove(downloads+"/device-bundle.zip"))
	res := e.runFailing(Request{})
	wantCode(t, res, codes.BundleNotFound)
	wantFields(t, res, map[string]any{"candidates": []string{}, "user": "alice"})

	// No downloads directory at all.
	must(t, e.home.Remove(downloads+"/device-bundle.sha256"))
	must(t, e.home.Remove(downloads))
	wantCode(t, e.runFailing(Request{}), codes.BundleNotFound)

	// Names that are not a bundle do not count; a directory does not count.
	e = newTestEnv(t)
	must(t, e.home.Remove(downloads+"/device-bundle.zip"))
	for _, n := range []string{"device-bundle.zip.part", "device-bundle (x).zip", "device-bundle(1).zip", "Device-Bundle.zip", "my device-bundle.zip"} {
		must(t, e.home.WriteFileAtomic(downloads+"/"+n, []byte("x"), 0o600))
	}
	must(t, e.home.MkdirAll(downloads+"/device-bundle (2).zip", 0o700))
	wantCode(t, e.runFailing(Request{}), codes.BundleNotFound)

	e = newTestEnv(t)
	e.putBundle(downloads, "device-bundle (1)", "ok-no-mtu")
	res = e.runFailing(Request{})
	wantCode(t, res, codes.BundleAmbiguous)
	wantFields(t, res, map[string]any{"candidates": []string{"device-bundle (1).zip", "device-bundle.zip"}})
	for _, n := range []string{"device-bundle (1).zip", "device-bundle.zip"} {
		if !strings.Contains(res.Detail, n) {
			t.Errorf("stderr does not list %s: %s", n, res.Detail)
		}
	}
	if len(e.ufs.reads) != 0 {
		t.Errorf("read %v of an ambiguous choice", e.ufs.reads)
	}
}

// R1: an explicit path is the only one used.
func TestExplicitPath(t *testing.T) {
	e := newTestEnv(t)
	e.putBundle(downloads, "device-bundle (1)", "ok-no-mtu") // ambiguous if listed
	other := home + "/Desktop/device-bundle (3).zip"
	e.putBundle(home+"/Desktop", "device-bundle (3)", "ok-base")
	listed := false
	e.ufs.afterRead = func(string) {}
	res := Run(e.deps, Request{BundlePath: other})
	wantCode(t, res, codes.Installed)
	wantFields(t, res, map[string]any{"bundle": "device-bundle (3).zip"})
	for p := range e.ufs.reads {
		if strings.HasPrefix(p, downloads) {
			listed = true
		}
	}
	if listed || e.ufs.reads[other] != 1 || e.ufs.reads[home+"/Desktop/device-bundle (3).sha256"] != 1 {
		t.Errorf("reads %v", e.ufs.reads)
	}

	e = newTestEnv(t)
	res = e.runFailing(Request{BundlePath: home + "/nowhere/device-bundle.zip"})
	wantCode(t, res, codes.BundleNotFound)
	if _, ok := res.Fields["candidates"]; ok {
		t.Error("candidates for an explicit path")
	}
}

// R3: the bundle is rejected with the codes of 1.4, and what is wrong with
// the files around it is BUNDLE_INVALID.
func TestBundleRejected(t *testing.T) {
	for vector, want := range map[string]codes.Code{
		"outer-digest-mismatch":          codes.BundleInvalid,
		"zip-symlink":                    codes.BundleInvalid,
		"signature-manifest-changed":     codes.BundleSignatureInvalid,
		"manifest-duplicate-version-key": codes.ManifestInvalid,
		"manifest-v2":                    codes.ManifestUnsupported,
		"content-wg-key-mismatch":        codes.ManifestInvalid,
	} {
		t.Run(vector, func(t *testing.T) {
			e := newTestEnv(t)
			e.putBundle(downloads, "device-bundle", vector)
			wantCode(t, e.runFailing(Request{}), want)
		})
	}
	t.Run("no digest", func(t *testing.T) {
		e := newTestEnv(t)
		must(t, e.home.Remove(downloads+"/device-bundle.sha256"))
		wantCode(t, e.runFailing(Request{}), codes.BundleInvalid)
	})
	t.Run("too large", func(t *testing.T) {
		e := newTestEnv(t)
		must(t, e.home.WriteFileAtomic(downloads+"/device-bundle.zip", make([]byte, 163841), 0o600))
		wantCode(t, e.runFailing(Request{}), codes.BundleInvalid)
		if e.ufs.reads[downloads+"/device-bundle.zip"] != 0 {
			t.Error("an oversized bundle was read")
		}
	})
	t.Run("symbolic link", func(t *testing.T) {
		e := newTestEnv(t)
		must(t, e.home.Remove(downloads+"/device-bundle.zip"))
		must(t, e.home.Symlink("/etc/master.passwd", downloads+"/device-bundle.zip"))
		wantCode(t, e.runFailing(Request{}), codes.BundleInvalid)
	})
	t.Run("malformed injected keys", func(t *testing.T) {
		e := newTestEnv(t)
		setBuild(t, buildinfo.DevVersion, "x")
		wantCode(t, e.runFailing(Request{}), codes.InternalError)
	})
}

// R3: superseded; the same issue time is not.
func TestBundleSuperseded(t *testing.T) {
	e := newTestEnv(t)
	e.raise("2026-11-21T00:00:00Z")
	res := e.runFailing(Request{})
	wantCode(t, res, codes.BundleSuperseded)
	wantFields(t, res, map[string]any{"device_id": deviceID})

	e = newTestEnv(t)
	e.raise(issuedAt)
	wantCode(t, Run(e.deps, Request{}), codes.Installed)

	// The record of another device does not count.
	e = newTestEnv(t)
	must(t, e.priv.MkdirAll(root, 0o755))
	must(t, e.priv.WriteFileAtomic(root+"/antirollback.json",
		[]byte(`{"schema_version":1,"highest_release":"","rejected_releases":[],"issued_at":{"other":"2030-01-01T00:00:00Z"}}`), 0o600))
	wantCode(t, Run(e.deps, Request{}), codes.Installed)
}

// R3: lower than the highest verified release, development builds too.
func TestDowngradeRejected(t *testing.T) {
	e := newTestEnv(t)
	e.highest("1.2.4")
	wantCode(t, e.runFailing(Request{}), codes.InstallDowngradeRejected)

	e = newTestEnv(t)
	e.highest("1.2.3-rc.1")
	wantCode(t, Run(e.deps, Request{}), codes.Installed)

	e = newTestEnv(t)
	e.deps.Version = buildinfo.DevVersion
	e.highest("0.1.0")
	wantCode(t, e.runFailing(Request{AllowDevBuild: true}), codes.InstallDowngradeRejected)

	// A record that cannot be read is reported, not repaired.
	e = newTestEnv(t)
	must(t, e.priv.MkdirAll(root, 0o755))
	must(t, e.priv.WriteFileAtomic(root+"/antirollback.json", []byte("{"), 0o600))
	res := e.runFailing(Request{})
	wantCode(t, res, codes.InternalError)
	if !strings.Contains(res.Detail, "antirollback.json") {
		t.Errorf("detail %q", res.Detail)
	}
	// Installed files without the record.
	e = newTestEnv(t)
	must(t, e.priv.MkdirAll(root, 0o755))
	must(t, e.priv.WriteFileAtomic(root+"/state.json", []byte("{}"), 0o600))
	wantCode(t, e.runFailing(Request{}), codes.InternalError)
}

// R3: the install directory is unsafe.
func TestInstallPathUnsafe(t *testing.T) {
	for name, shape := range map[string]func(e *testEnv){
		"writable ancestor": func(e *testEnv) {
			must(t, e.priv.MkdirAll(root, 0o755))
			must(t, e.priv.Chmod("/Library", 0o777))
		},
		"data root of the employee": func(e *testEnv) {
			must(t, e.priv.MkdirAll(root, 0o755))
			must(t, e.priv.Chown(root, 501, 20))
		},
		"current points outside": func(e *testEnv) {
			must(t, e.priv.MkdirAll(root, 0o755))
			must(t, e.priv.Symlink("/Users/alice", root+"/current"))
		},
		"wg.key too open": func(e *testEnv) {
			must(t, e.priv.MkdirAll(root, 0o755))
			must(t, e.priv.WriteFileAtomic(root+"/wg.key", []byte("k"), 0o644))
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := newTestEnv(t)
			shape(e)
			res := e.runFailing(Request{})
			wantCode(t, res, codes.InstallPathUnsafe)
			if !strings.Contains(res.Detail, "/") {
				t.Errorf("detail names no path: %q", res.Detail)
			}
		})
	}
}

// R3: the employee state directory or a parent is a link, not a directory,
// or another account's.
func TestStatePathUnsafe(t *testing.T) {
	ws := home + "/EmployeeWorkspace"
	for name, shape := range map[string]func(e *testEnv){
		"workspace is a link": func(e *testEnv) {
			must(t, e.home.MkdirAll("/Users/shared", 0o777))
			must(t, e.home.Symlink("/Users/shared", ws))
		},
		"state directory is a link": func(e *testEnv) {
			must(t, e.home.MkdirAll(ws+"/remotecc", 0o700))
			must(t, e.home.Chown(ws, 501, 20))
			must(t, e.home.Chown(ws+"/remotecc", 501, 20))
			must(t, e.home.Symlink("/Library", ws+"/remotecc/"+deviceID))
		},
		"parent of another account": func(e *testEnv) {
			must(t, e.home.MkdirAll(ws+"/remotecc", 0o700))
			must(t, e.home.Chown(ws, 501, 20))
			must(t, e.home.Chown(ws+"/remotecc", 502, 20))
		},
		"state directory of root": func(e *testEnv) {
			must(t, e.home.MkdirAll(ws+"/remotecc/"+deviceID, 0o700))
			must(t, e.home.Chown(ws, 501, 20))
			must(t, e.home.Chown(ws+"/remotecc", 501, 20))
			must(t, e.home.Chown(ws+"/remotecc/"+deviceID, 0, 0))
		},
		"state directory is a file": func(e *testEnv) {
			must(t, e.home.MkdirAll(ws+"/remotecc", 0o700))
			must(t, e.home.Chown(ws, 501, 20))
			must(t, e.home.Chown(ws+"/remotecc", 501, 20))
			must(t, e.home.WriteFileAtomic(ws+"/remotecc/"+deviceID, []byte("x"), 0o600))
		},
		"home of another account": func(e *testEnv) {
			must(t, e.home.Chown(home, 502, 20))
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := newTestEnv(t)
			shape(e)
			res := e.runFailing(Request{})
			wantCode(t, res, codes.StatePathUnsafe)
			if !strings.Contains(res.Detail, home) && !strings.Contains(res.Detail, ws) {
				t.Errorf("detail %q", res.Detail)
			}
			// The meaning of the code no longer says that nothing was
			// written (story 3.7), so step 9 says it in a note, which
			// scripts read on stderr too (story 3.8).
			if !slices.Equal(res.Notes, []string{nothingChangedNote}) || res.NextStep != "" {
				t.Errorf("notes %q, next step %q", res.Notes, res.NextStep)
			}
		})
	}
	// A state directory that exists and is the employee's passes.
	e := newTestEnv(t)
	must(t, e.home.MkdirAll(ws+"/remotecc/"+deviceID, 0o700))
	for _, d := range []string{ws, ws + "/remotecc", ws + "/remotecc/" + deviceID} {
		must(t, e.home.Chown(d, 501, 20))
	}
	wantCode(t, Run(e.deps, Request{}), codes.Installed)
}

// The checks run in their order: the first failure decides.
func TestValidationOrder(t *testing.T) {
	e := newTestEnv(t)
	e.deps.Version = buildinfo.DevVersion
	must(t, e.home.Remove(downloads+"/device-bundle.zip"))
	wantCode(t, e.runFailing(Request{}), codes.DevBuildRefused)

	e = newTestEnv(t)
	e.raise("2027-01-01T00:00:00Z")
	e.highest("9.0.0") // replaces the record: superseded no more
	must(t, e.priv.Chmod("/Library", 0o777))
	wantCode(t, e.runFailing(Request{}), codes.InstallDowngradeRejected)

	e = newTestEnv(t)
	e.raise("2027-01-01T00:00:00Z")
	must(t, e.priv.Chmod("/Library", 0o777))
	wantCode(t, e.runFailing(Request{}), codes.BundleSuperseded)

	e = newTestEnv(t)
	must(t, e.priv.MkdirAll(root, 0o755))
	must(t, e.priv.Chmod("/Library", 0o777))
	must(t, e.home.Chown(home, 502, 20))
	wantCode(t, e.runFailing(Request{}), codes.InstallPathUnsafe)

	// Steps 10 and 11: a failure of step 9 wins over both conflicts, which
	// are not looked at then; TUNNEL_CONFLICT wins over ROUTE_CONFLICT.
	e = newTestEnv(t)
	b := okBase(t)
	info := e.withLegacy()
	info.PublicKey = "ZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmY="
	e.legacy.Tunnels[b.Root.TunnelName] = info
	e.hold(b.Root.Gateway, "utun9")
	must(t, e.home.Chown(home, 502, 20))
	wantCode(t, e.runFailing(Request{}), codes.StatePathUnsafe)
	if len(e.legacy.Found) != 0 || e.legacy.Queries() != 0 {
		t.Errorf("Find %q, Occupants %d after a failure of step 9", e.legacy.Found, e.legacy.Queries())
	}
	must(t, e.home.Chown(home, 501, 20))
	wantCode(t, e.runFailing(Request{}), codes.TunnelConflict)
	if e.legacy.Queries() != 0 {
		t.Error("the addresses were checked after a tunnel conflict")
	}

	// A development build refused comes before the addresses too.
	e = newTestEnv(t)
	e.deps.Version = buildinfo.DevVersion
	e.hold(b.Root.Gateway, "utun9")
	wantCode(t, e.runFailing(Request{}), codes.DevBuildRefused)
	if e.legacy.Queries() != 0 || len(e.svc.Calls()) != 0 {
		t.Error("steps 10 and 11 ran after an earlier failure")
	}
}

// install has no port that changes the network: validation cannot touch
// interfaces or routes, and preparation does not either. It reaches the
// daemon only to read its status (Story 1.13), never to change the tunnel.
func TestInstallHasNoNetworkPort(t *testing.T) {
	typ := reflect.TypeFor[Deps]()
	for i := range typ.NumField() {
		f := typ.Field(i)
		for _, forbidden := range []reflect.Type{
			reflect.TypeFor[port.NetConfig](), reflect.TypeFor[port.NetEvents](),
		} {
			if f.Type == forbidden {
				t.Errorf("Deps.%s is a %s", f.Name, forbidden)
			}
		}
	}
}
