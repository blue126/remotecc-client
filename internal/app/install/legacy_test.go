package install

import (
	"bytes"
	"crypto/ecdh"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io/fs"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/blue126/remotecc-client/internal/core/bundle"
	"github.com/blue126/remotecc-client/internal/core/codes"
	"github.com/blue126/remotecc-client/internal/port"
	"github.com/blue126/remotecc-client/internal/port/fake"
)

const (
	legacyRoot     = home + "/EmployeeWorkspace/devices/oci-hub"
	legacyDir      = legacyRoot + "/" + deviceID
	legacyManifest = legacyDir + "/manifest.json"
	legacyIface    = "utun5"
	// oldHubKey is the Hub's key of the bootstrap bundle.
	oldHubKey = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
	// oldEndpoint is the endpoint of its wg-quick configuration.
	oldEndpoint = "hub.example.net:51824"
)

var (
	// oldPrivate is the private key of the bootstrap bundle, and
	// oldClientKey its public key, the device's.
	oldPrivate   = bytes.Repeat([]byte{0x33}, 32)
	oldClientKey = publicOf(oldPrivate)
	// legacyTools are the programs the fake finds to restore the tunnel.
	legacyTools = port.LegacyTools{
		WG: "/opt/homebrew/bin/wg", WGQuick: "/opt/homebrew/bin/wg-quick",
		WireGuardGo: "/opt/homebrew/bin/wireguard-go", Bash: "/opt/homebrew/bin/bash",
	}
)

func publicOf(priv []byte) string {
	k, err := ecdh.X25519().NewPrivateKey(priv)
	if err != nil {
		panic(err)
	}
	return base64.StdEncoding.EncodeToString(k.PublicKey().Bytes())
}

// legacyConfPath is the wg-quick configuration of the bootstrap tunnel.
func legacyConfPath(t *testing.T) string {
	return legacyDir + "/" + okBase(t).Root.TunnelName + ".conf"
}

// legacyConfText is the wg-quick configuration the bootstrap script wrote
// for the device, with each old string replaced by the new one after it.
func legacyConfText(t *testing.T, replace ...string) []byte {
	t.Helper()
	b := okBase(t)
	text := "[Interface]\nPrivateKey = " + base64.StdEncoding.EncodeToString(oldPrivate) + "\nAddress = " + b.Root.DeviceAddress.String() + "\n\n" +
		"[Peer]\nPublicKey = " + oldHubKey + "\nEndpoint = " + oldEndpoint + "\nAllowedIPs = " + b.Root.Gateway.String() + "/32\nPersistentKeepalive = 15\n"
	for i := 0; i+1 < len(replace); i += 2 {
		if !strings.Contains(text, replace[i]) {
			t.Fatalf("no %q in the configuration", replace[i])
		}
		text = strings.Replace(text, replace[i], replace[i+1], 1)
	}
	return []byte(text)
}

// okBase is the accepted bundle ok-base.
func okBase(t *testing.T) *bundle.Bundle {
	t.Helper()
	b, err := VerifyBundle(readVector(t, "ok-base"))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// legacyManifestJSON is the v2 manifest.json the bootstrap script kept for
// the device, with edits: a nil value removes the field.
func legacyManifestJSON(t *testing.T, b *bundle.Bundle, edits map[string]any) []byte {
	t.Helper()
	m := map[string]any{
		"schema_version":              2,
		"profile":                     "oci-hub",
		"device_id":                   deviceID,
		"ssh_gateway":                 b.Root.Gateway.String(),
		"wireguard_address":           b.Root.DeviceAddress.String(),
		"wireguard_public_key":        oldHubKey,
		"client_wireguard_public_key": oldClientKey,
		"tunnel_name":                 b.Root.TunnelName,
	}
	for k, v := range edits {
		if v == nil {
			delete(m, k)
		} else {
			m[k] = v
		}
	}
	raw, err := json.Marshal(m)
	must(t, err)
	return raw
}

// withLegacy gives the machine the bootstrap tunnel of the device, running
// on utun5 and holding the workspace and device addresses, and its legacy
// state directory. It returns the running tunnel.
func (e *testEnv) withLegacy() port.LegacyInfo {
	e.t.Helper()
	b := okBase(e.t)
	info := port.LegacyInfo{
		Interface:     legacyIface,
		PublicKey:     oldClientKey,
		PeerPublicKey: oldHubKey,
		AllowedIPs:    []netip.Prefix{netip.PrefixFrom(b.Root.Gateway, 32)},
		Addresses:     []netip.Prefix{b.Root.DeviceAddress},
	}
	info.Name = b.Root.TunnelName
	e.legacy.Tunnels = map[string]port.LegacyInfo{b.Root.TunnelName: info}
	e.legacy.Tools = legacyTools
	e.hold(b.Root.Gateway, legacyIface)
	e.hold(b.Root.DeviceAddress.Addr(), legacyIface)
	must(e.t, e.home.MkdirAll(legacyDir, 0o700))
	for _, d := range []string{home + "/EmployeeWorkspace", home + "/EmployeeWorkspace/devices", legacyRoot, legacyDir} {
		must(e.t, e.home.Chown(d, 501, 20))
	}
	e.writeLegacy(legacyRoot+"/.workspace-onboarding", []byte("1\n"))
	e.writeLegacy(legacyManifest, legacyManifestJSON(e.t, b, nil))
	e.writeLegacy(legacyConfPath(e.t), legacyConfText(e.t))
	return info
}

// writeLegacy writes a file of the legacy state directory, owned by alice.
func (e *testEnv) writeLegacy(p string, data []byte) {
	e.t.Helper()
	must(e.t, e.home.WriteFileAtomic(p, data, 0o600))
	must(e.t, e.home.Chown(p, 501, 20))
}

// hold makes iface hold addr.
func (e *testEnv) hold(addr netip.Addr, iface string) {
	if e.legacy.Holders == nil {
		e.legacy.Holders = map[netip.Addr][]string{}
	}
	e.legacy.Holders[addr] = append(e.legacy.Holders[addr], iface)
}

// R1: the bootstrap tunnel of this device is recognised, does not count as
// a conflict and is recorded in install.log; the migration takes it down
// (see rollback_test.go for the switch-over itself).
func TestLegacyTunnelConfirmed(t *testing.T) {
	e := newTestEnv(t)
	e.withLegacy()
	b := okBase(t)
	res := Run(e.deps, Request{})
	wantCode(t, res, codes.Installed)
	// Validation looks for it, and the archive again before it removes
	// the configuration.
	if !slices.Equal(e.legacy.Found, []string{b.Root.TunnelName, b.Root.TunnelName}) {
		t.Errorf("Find %q", e.legacy.Found)
	}
	if len(e.legacy.Asked) != 1 || len(e.legacy.Asked[0].Exclude) != 1 || e.legacy.Asked[0].Exclude[0] != legacyIface {
		t.Errorf("Occupants %+v", e.legacy.Asked)
	}
	if c := e.legacy.Asked[0]; c.Gateway != b.Root.Gateway || c.Device != b.Root.DeviceAddress.Addr() {
		t.Errorf("Occupants of %v, %v", c.Gateway, c.Device)
	}
	if stops, restores := e.legacy.Calls(); stops != 1 || restores != 0 {
		t.Errorf("legacy stopped %d, restored %d", stops, restores)
	}
	log := e.read(installLogPath)
	if !strings.Contains(log, "legacy tunnel "+b.Root.TunnelName+" on "+legacyIface+" is this device's and can be restored") {
		t.Errorf("install.log %q", log)
	}
	if strings.Contains(log, oldClientKey) || strings.Contains(res.Detail, oldClientKey) {
		t.Error("a key in the log or the result")
	}
	// Validate and prepare each read the state of the service once.
	wantCalls(t, e.svc, "Status", "Status", "Install", "Start")
	// Once verify passed, the legacy state directory was archived (see
	// archive_test.go).
	if _, err := e.home.Lstat(legacyDir); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("legacy state directory not archived: %v", err)
	}
}

// R1: any item that differs is TUNNEL_CONFLICT, naming the interface and
// the item, never a key.
func TestLegacyTunnelMismatch(t *testing.T) {
	other := "ZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmY="
	for name, tc := range map[string]struct {
		tunnel func(*port.LegacyInfo)
		edits  map[string]any
		item   string
	}{
		"interface key":    {tunnel: func(i *port.LegacyInfo) { i.PublicKey = other }, item: "interface public key"},
		"peer key":         {tunnel: func(i *port.LegacyInfo) { i.PeerPublicKey = other }, item: "peer public key"},
		"no single peer":   {tunnel: func(i *port.LegacyInfo) { i.PeerPublicKey = "" }, item: "peer public key"},
		"allowed ips":      {tunnel: func(i *port.LegacyInfo) { i.AllowedIPs = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")} }, item: "allowed IPs"},
		"more allowed ips": {tunnel: func(i *port.LegacyInfo) { i.AllowedIPs = append(i.AllowedIPs, netip.MustParsePrefix("10.0.0.0/8")) }, item: "allowed IPs"},
		"address":          {tunnel: func(i *port.LegacyInfo) { i.Addresses = []netip.Prefix{netip.MustParsePrefix("10.9.9.9/32")} }, item: "interface address"},
		"no address":       {tunnel: func(i *port.LegacyInfo) { i.Addresses = nil }, item: "interface address"},
		"device id":        {edits: map[string]any{"device_id": "olddevice"}, item: "device_id"},
		"manifest key":     {edits: map[string]any{"client_wireguard_public_key": other}, item: "interface public key"},
		"manifest gateway": {edits: map[string]any{"ssh_gateway": "192.0.2.99"}, item: "allowed IPs"},
		"manifest hub key": {edits: map[string]any{"wireguard_public_key": other}, item: "peer public key"},
		"manifest address": {edits: map[string]any{"wireguard_address": "192.0.2.98/32"}, item: "interface address"},
	} {
		t.Run(name, func(t *testing.T) {
			e := newTestEnv(t)
			info := e.withLegacy()
			b := okBase(t)
			if tc.tunnel != nil {
				tc.tunnel(&info)
				e.legacy.Tunnels[b.Root.TunnelName] = info
			}
			if tc.edits != nil {
				e.writeLegacy(legacyManifest, legacyManifestJSON(t, b, tc.edits))
			}
			res := e.runFailing(Request{})
			wantCode(t, res, codes.TunnelConflict)
			if !strings.Contains(res.Detail, legacyIface) || !strings.Contains(res.Detail, tc.item) {
				t.Errorf("detail %q", res.Detail)
			}
			for _, k := range []string{oldClientKey, oldHubKey, other} {
				if strings.Contains(res.Detail, k) {
					t.Errorf("detail holds a key: %q", res.Detail)
				}
			}
			if e.legacy.Queries() != 0 {
				t.Error("the addresses were checked after a tunnel conflict")
			}
		})
	}
}

// R1: a running tunnel of the name that cannot be checked is
// TUNNEL_CONFLICT.
func TestLegacyTunnelUnverifiable(t *testing.T) {
	for name, edit := range map[string]func(e *testEnv){
		"no marker":   func(e *testEnv) { must(t, e.home.Remove(legacyRoot+"/.workspace-onboarding")) },
		"no manifest": func(e *testEnv) { must(t, e.home.Remove(legacyManifest)) },
		"no legacy state directory": func(e *testEnv) {
			must(t, e.home.Remove(legacyConfPath(t)))
			must(t, e.home.Remove(legacyManifest))
			must(t, e.home.Remove(legacyDir))
		},
		"manifest field missing": func(e *testEnv) {
			e.writeLegacy(legacyManifest, legacyManifestJSON(t, okBase(t), map[string]any{"wireguard_address": nil}))
		},
		"manifest field malformed": func(e *testEnv) {
			e.writeLegacy(legacyManifest, legacyManifestJSON(t, okBase(t), map[string]any{"ssh_gateway": "hub"}))
		},
		"manifest not json":  func(e *testEnv) { e.writeLegacy(legacyManifest, []byte("{")) },
		"manifest too large": func(e *testEnv) { e.writeLegacy(legacyManifest, make([]byte, maxLegacyFile+1)) },
		"manifest is a link": func(e *testEnv) {
			must(t, e.home.Remove(legacyManifest))
			must(t, e.home.Symlink("/etc/hosts", legacyManifest))
		},
		"device directory is a link": func(e *testEnv) {
			must(t, e.home.Remove(legacyConfPath(t)))
			must(t, e.home.Remove(legacyManifest))
			must(t, e.home.Remove(legacyDir))
			must(t, e.home.Symlink("/Users/bob/x", legacyDir))
		},
		"manifest of another account": func(e *testEnv) { must(t, e.home.Chown(legacyManifest, 502, 20)) },
		"root of another account":     func(e *testEnv) { must(t, e.home.Chown(legacyRoot, 502, 20)) },
		"marker is a directory": func(e *testEnv) {
			must(t, e.home.Remove(legacyRoot+"/.workspace-onboarding"))
			must(t, e.home.MkdirAll(legacyRoot+"/.workspace-onboarding", 0o700))
			must(t, e.home.Chown(legacyRoot+"/.workspace-onboarding", 501, 20))
		},
		"manifest is a directory": func(e *testEnv) {
			must(t, e.home.Remove(legacyManifest))
			must(t, e.home.MkdirAll(legacyManifest, 0o700))
			must(t, e.home.Chown(legacyManifest, 501, 20))
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := newTestEnv(t)
			e.withLegacy()
			edit(e)
			res := e.runFailing(Request{})
			wantCode(t, res, codes.TunnelConflict)
			if !strings.Contains(res.Detail, legacyIface) {
				t.Errorf("detail %q", res.Detail)
			}
		})
	}
}

// R1: with no running tunnel of the name, validation does not read the
// legacy state directory, whatever it holds, and nothing is a conflict.
// What it holds matters only to the archive once verify passed (R3).
func TestNoLegacyTunnel(t *testing.T) {
	for name, tc := range map[string]struct {
		edit func(e *testEnv)
		want codes.Code
	}{
		"no legacy state":       {func(e *testEnv) {}, codes.Installed},
		"broken legacy state":   {func(e *testEnv) { e.withLegacy(); e.writeLegacy(legacyManifest, []byte("{")) }, codes.Installed},
		"unsafe legacy state":   {func(e *testEnv) { e.withLegacy(); must(t, e.home.Chown(legacyRoot, 502, 20)) }, codes.StatePathUnsafe},
		"unreadable legacy dir": {func(e *testEnv) { e.withLegacy(); e.ufs.failRead[legacyManifest] = errors.New("EIO") }, codes.InternalError},
	} {
		t.Run(name, func(t *testing.T) {
			e := newTestEnv(t)
			tc.edit(e)
			e.legacy.Tunnels = nil
			e.legacy.Holders = nil
			if _, res := validate(e.deps, Request{}); res != nil {
				t.Fatalf("validate: %s %s", res.Code, res.Detail)
			}
			if e.ufs.touched(legacyRoot) {
				t.Errorf("legacy state read: %v %v", e.ufs.reads, e.ufs.inspects)
			}
			if len(e.legacy.Found) != 1 {
				t.Errorf("Find %q", e.legacy.Found)
			}
			wantCode(t, Run(e.deps, Request{}), tc.want)
		})
	}
}

// R1: on a first install, an address held by an unknown interface is
// ROUTE_CONFLICT at validation, changing nothing and leaving the other
// interface alone.
func TestRouteConflictFirstInstall(t *testing.T) {
	newTestEnv(t) // the keys of the bundle
	b := okBase(t)
	for name, tc := range map[string]struct {
		setup func(e *testEnv)
		iface string
	}{
		"gateway":        {func(e *testEnv) { e.hold(b.Root.Gateway, "utun9") }, "utun9"},
		"device address": {func(e *testEnv) { e.hold(b.Root.DeviceAddress.Addr(), "en0") }, "en0"},
		// Excluding the confirmed legacy tunnel excludes nothing else:
		// another holder of the gateway is still a conflict.
		"holder beside the confirmed legacy tunnel": {func(e *testEnv) { e.withLegacy(); e.hold(b.Root.Gateway, "utun7") }, "utun7"},
	} {
		t.Run(name, func(t *testing.T) {
			e := newTestEnv(t)
			tc.setup(e)
			res := e.runFailing(Request{})
			wantCode(t, res, codes.RouteConflict)
			if !strings.Contains(res.Detail, tc.iface) || strings.Contains(res.Detail, legacyIface) {
				t.Errorf("detail %q", res.Detail)
			}
			wantCalls(t, e.svc, "Status", "Status")
		})
	}
	// The daemon registered but stopped is checked at validation too.
	e := newTestEnv(t)
	e.svc = fake.NewInstalledService(false)
	e.deps.Service = e.svc
	e.hold(b.Root.Gateway, "utun9")
	wantCode(t, e.runFailing(Request{}), codes.RouteConflict)
}

// reinstall installs once, starts a reinstall of another version with the
// daemon running, and marks the writes and calls so far.
func (e *testEnv) reinstall() {
	e.t.Helper()
	wantCode(e.t, Run(e.deps, Request{}), codes.Installed)
	e.svc = fake.NewInstalledService(true)
	e.deps.Service = e.svc
	e.deps.Version = "1.3.0"
	e.ufs.writes = nil
	e.legacy.Asked, e.legacy.Found = nil, nil
	e.startMark()
}

// R1: on a reinstall the check waits until the daemon is stopped; a
// conflict then starts it again and returns ROUTE_CONFLICT, with the
// install directory and the files of the employee as they were.
func TestRouteConflictReinstall(t *testing.T) {
	e := newTestEnv(t)
	e.reinstall()
	b := okBase(t)
	before := e.snapshotInstall()
	e.hold(b.Root.Gateway, "utun9")
	_, vres := validate(e.deps, Request{})
	if vres != nil {
		t.Fatalf("validate %s: %s", vres.Code, vres.Detail)
	}
	if e.legacy.Queries() != 0 {
		t.Fatal("validate checked the addresses of a running daemon")
	}
	e.startMark()
	res := Run(e.deps, Request{})
	wantCode(t, res, codes.RouteConflict)
	if !strings.Contains(res.Detail, "utun9") || !strings.Contains(res.Detail, "started again") {
		t.Errorf("detail %q", res.Detail)
	}
	wantCalls(t, e.svc, "Status", "Status", "Status", "Stop", "Start")
	if st, _ := e.svc.Status(); st != port.ServiceRunning {
		t.Errorf("service %s", st)
	}
	if len(e.ufs.writes) != 0 {
		t.Errorf("employee writes %q", e.ufs.writes)
	}
	for _, w := range e.priv.Writes()[e.mark:] {
		if w.Path != root && w.Path != installLogPath {
			t.Errorf("install directory write %+v", w)
		}
	}
	if after := e.snapshotInstall(); after != before {
		t.Errorf("install directory changed:\n%s\n%s", before, after)
	}
	if !strings.Contains(e.read(installLogPath), "utun9") {
		t.Error("install.log does not record the conflict")
	}
	if stops, restores := e.legacy.Calls(); stops != 0 || restores != 0 {
		t.Error("legacy tunnel touched")
	}
}

// snapshotInstall describes the install directory but install.log.
func (e *testEnv) snapshotInstall() string {
	e.t.Helper()
	var b strings.Builder
	for _, p := range []string{"/current", "/wg.key", "/device.json", "/state.json", "/antirollback.json"} {
		if p == "/current" {
			target, _ := e.priv.Readlink(root + p)
			b.WriteString(p + " -> " + target + "\n")
			continue
		}
		b.WriteString(p + " " + e.read(root+p) + "\n")
	}
	b.WriteString(strings.Join(e.versions(), ",") + "\n")
	return b.String()
}

// R1: a daemon that cannot be started again is said in the detail; the code
// stays ROUTE_CONFLICT.
func TestRouteConflictReinstallRestartFails(t *testing.T) {
	e := newTestEnv(t)
	e.reinstall()
	e.deps.Service = startFails{e.svc}
	e.hold(okBase(t).Root.Gateway, "utun9")
	res := Run(e.deps, Request{})
	wantCode(t, res, codes.RouteConflict)
	if !strings.Contains(res.Detail, "could not be started again") || !strings.Contains(res.Detail, "launchctl: load failed") {
		t.Errorf("detail %q", res.Detail)
	}
}

// R1: on a reinstall, the daemon's own interface holds the addresses until
// it is stopped; it is gone then and the install goes on.
func TestReinstallOwnInterface(t *testing.T) {
	e := newTestEnv(t)
	e.reinstall()
	b := okBase(t)
	e.legacy.OnOccupants = func() {
		e.legacy.Holders = nil
		if st, _ := e.svc.Status(); st == port.ServiceRunning {
			e.legacy.Holders = map[netip.Addr][]string{b.Root.Gateway: {"utun3"}, b.Root.DeviceAddress.Addr(): {"utun3"}}
		}
	}
	wantCode(t, Run(e.deps, Request{}), codes.Installed)
	if e.legacy.Queries() != 1 {
		t.Errorf("Occupants called %d times", e.legacy.Queries())
	}
}

// R1: a check validate deferred runs in prepare even when the daemon is no
// longer running there; nothing is started then.
func TestDeferredRouteCheckAlwaysRuns(t *testing.T) {
	e := newTestEnv(t)
	e.reinstall()
	p, res := validate(e.deps, Request{})
	if res != nil {
		t.Fatal(res.Detail)
	}
	if !p.routesDeferred || e.legacy.Queries() != 0 {
		t.Fatalf("deferred %v, Occupants called %d times in validate", p.routesDeferred, e.legacy.Queries())
	}
	must(t, e.svc.Stop())
	e.hold(okBase(t).Root.Gateway, "utun9")
	out := prepare(e.deps, p, func(port.ServiceStatus) Result {
		t.Fatal("prepare went on")
		return Result{}
	})
	wantCode(t, out, codes.RouteConflict)
	if strings.Contains(out.Detail, "started again") {
		t.Errorf("detail %q", out.Detail)
	}
	if e.legacy.Queries() != 1 {
		t.Errorf("Occupants called %d times", e.legacy.Queries())
	}
	wantCalls(t, e.svc, "Status", "Stop", "Status")
	if st, _ := e.svc.Status(); st != port.ServiceStopped {
		t.Errorf("service %s", st)
	}
}

// R1: what cannot be read is INTERNAL_ERROR, naming the step.
func TestLegacyReadFailures(t *testing.T) {
	t.Run("find", func(t *testing.T) {
		e := newTestEnv(t)
		e.legacy.FindErr = errors.New("darwin: the control socket of the tunnel cannot be reached")
		res := e.runFailing(Request{})
		wantCode(t, res, codes.InternalError)
		if !strings.Contains(res.Detail, "cannot look for a running tunnel") {
			t.Errorf("detail %q", res.Detail)
		}
	})
	t.Run("legacy manifest", func(t *testing.T) {
		e := newTestEnv(t)
		e.withLegacy()
		e.ufs.failRead[legacyManifest] = errors.New("input/output error")
		res := e.runFailing(Request{})
		wantCode(t, res, codes.InternalError)
		if !strings.Contains(res.Detail, legacyManifest) {
			t.Errorf("detail %q", res.Detail)
		}
	})
	t.Run("service state", func(t *testing.T) {
		e := newTestEnv(t)
		e.svc.Err = errors.New("launchctl failed")
		res := e.runFailing(Request{})
		wantCode(t, res, codes.InternalError)
		if !strings.Contains(res.Detail, "state of the daemon service") {
			t.Errorf("detail %q", res.Detail)
		}
	})
	t.Run("occupants at validation", func(t *testing.T) {
		e := newTestEnv(t)
		e.legacy.OccupantsErr = errors.New("darwin: cannot read the interface configuration")
		res := e.runFailing(Request{})
		wantCode(t, res, codes.InternalError)
		if !strings.Contains(res.Detail, "cannot read which interfaces") {
			t.Errorf("detail %q", res.Detail)
		}
	})
	t.Run("occupants on a reinstall", func(t *testing.T) {
		e := newTestEnv(t)
		e.reinstall()
		e.legacy.OccupantsErr = errors.New("darwin: cannot read the interface configuration")
		res := Run(e.deps, Request{})
		wantCode(t, res, codes.InternalError)
		if !strings.Contains(res.Detail, "cannot read which interfaces") || !strings.Contains(res.Detail, "started again") {
			t.Errorf("detail %q", res.Detail)
		}
		wantCalls(t, e.svc, "Status", "Status", "Stop", "Start")
	})
}

// R1: a confirmed tunnel whose wg-quick configuration is missing, unsafe,
// or not exactly what the bootstrap script wrote for it cannot be restored:
// TUNNEL_CONFLICT at validation, with nothing changed.
func TestLegacyConfUnrestorable(t *testing.T) {
	other := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x44}, 32))
	newTestEnv(t) // the keys of the bundle
	b := okBase(t)
	conf := legacyConfPath(t)
	for name, tc := range map[string]struct {
		edit func(e *testEnv)
		why  string
	}{
		"missing":       {func(e *testEnv) { must(t, e.home.Remove(conf)) }, "does not exist"},
		"a link":        {func(e *testEnv) { must(t, e.home.Remove(conf)); must(t, e.home.Symlink("/etc/hosts", conf)) }, "symbolic link"},
		"another owner": {func(e *testEnv) { must(t, e.home.Chown(conf, 502, 20)) }, "owned by uid 502"},
		"a directory": {func(e *testEnv) {
			must(t, e.home.Remove(conf))
			must(t, e.home.MkdirAll(conf, 0o700))
			must(t, e.home.Chown(conf, 501, 20))
		}, "not a plain file"},
		"too large":   {func(e *testEnv) { e.writeLegacy(conf, make([]byte, maxLegacyFile+1)) }, "too large"},
		"PostUp":      {func(e *testEnv) { e.writeLegacy(conf, legacyConfText(t, "\n\n[Peer]", "\nPostUp = id\n\n[Peer]")) }, "PostUp"},
		"DNS":         {func(e *testEnv) { e.writeLegacy(conf, legacyConfText(t, "\n\n[Peer]", "\nDNS = 1.1.1.1\n\n[Peer]")) }, "DNS"},
		"SaveConfig":  {func(e *testEnv) { e.writeLegacy(conf, append(legacyConfText(t), "SaveConfig = true\n"...)) }, "SaveConfig"},
		"key twice":   {func(e *testEnv) { e.writeLegacy(conf, append(legacyConfText(t), "Endpoint = "+oldEndpoint+"\n"...)) }, "appears twice"},
		"key missing": {func(e *testEnv) { e.writeLegacy(conf, legacyConfText(t, "PersistentKeepalive = 15\n", "")) }, "missing"},
		"private key": {func(e *testEnv) {
			e.writeLegacy(conf, legacyConfText(t, base64.StdEncoding.EncodeToString(oldPrivate), other))
		}, "private key"},
		"peer": {func(e *testEnv) { e.writeLegacy(conf, legacyConfText(t, oldHubKey, other)) }, "peer public key"},
		"address": {func(e *testEnv) {
			e.writeLegacy(conf, legacyConfText(t, b.Root.DeviceAddress.String(), "192.0.2.98/32"))
		}, "address"},
		"allowed ips": {func(e *testEnv) {
			e.writeLegacy(conf, legacyConfText(t, b.Root.Gateway.String()+"/32", "192.0.2.99/32"))
		}, "allowed IPs"},
	} {
		t.Run(name, func(t *testing.T) {
			e := newTestEnv(t)
			e.withLegacy()
			tc.edit(e)
			res := e.runFailing(Request{})
			wantCode(t, res, codes.TunnelConflict)
			if !strings.Contains(res.Detail, tc.why) || !strings.Contains(res.Detail, legacyIface) {
				t.Errorf("detail %q", res.Detail)
			}
			for _, k := range []string{base64.StdEncoding.EncodeToString(oldPrivate), other} {
				if strings.Contains(res.Detail, k) {
					t.Errorf("detail holds a key: %q", res.Detail)
				}
			}
			if len(e.legacy.Checked) != 0 {
				t.Error("the programs were looked for after a conflict")
			}
		})
	}
	t.Run("unreadable", func(t *testing.T) {
		e := newTestEnv(t)
		e.withLegacy()
		e.ufs.failRead[conf] = errors.New("input/output error")
		res := e.runFailing(Request{})
		wantCode(t, res, codes.InternalError)
		if !strings.Contains(res.Detail, conf) {
			t.Errorf("detail %q", res.Detail)
		}
	})
}

// R1: without the programs that restore it, a confirmed tunnel is not taken
// down: INTERNAL_ERROR at validation, with nothing changed.
func TestLegacyToolsMissing(t *testing.T) {
	e := newTestEnv(t)
	e.withLegacy()
	e.legacy.RestorableErr = errors.New("darwin: a program needed to restore the legacy tunnel is missing or unsafe: wg-quick is in none of /opt/homebrew/bin, /usr/local/bin")
	res := e.runFailing(Request{})
	wantCode(t, res, codes.InternalError)
	if !strings.Contains(res.Detail, "nothing was changed") || !strings.Contains(res.Detail, "wg-quick") {
		t.Errorf("detail %q", res.Detail)
	}
	if len(e.legacy.Checked) != 2 || e.legacy.Checked[0] != alice.UID {
		t.Errorf("Restorable %v", e.legacy.Checked)
	}
	if !e.legacy.Running(okBase(t).Root.TunnelName) {
		t.Error("the legacy tunnel does not run")
	}
}
