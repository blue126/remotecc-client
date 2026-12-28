package install

import (
	"bytes"
	"errors"
	"io/fs"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/blue126/remotecc-client/internal/core/codes"
	"github.com/blue126/remotecc-client/internal/core/control"
	"github.com/blue126/remotecc-client/internal/port"
	"github.com/blue126/remotecc-client/internal/port/fake"
)

// sshBefore is the ~/.ssh/config of the employee before a migration: the
// Include of the bootstrap script.
const sshBefore = "Include \"" + legacyDir + "/ssh_config\"\nHost work\n"

// withMigration gives the machine the bootstrap tunnel of the device and
// the ~/.ssh/config that includes its ssh_config.
func (e *testEnv) withMigration() port.LegacyInfo {
	e.t.Helper()
	info := e.withLegacy()
	must(e.t, e.home.MkdirAll(sshDir, 0o700))
	must(e.t, e.home.WriteFileAtomic(sshConfig, []byte(sshBefore), 0o600))
	return info
}

// legacySnapshot describes the legacy state directory.
func (e *testEnv) legacySnapshot() []string {
	e.t.Helper()
	return append(e.snapshot(legacyRoot), e.snapshot(legacyDir)...)
}

// wantKey checks that a call of Stop or Restore got the configuration of
// the bootstrap script, with its private key, and the programs found.
func wantKey(t *testing.T, c fake.LegacyCall) {
	t.Helper()
	b := okBase(t)
	if !bytes.Equal(c.Key, oldPrivate) || c.Conf.Address != b.Root.DeviceAddress || c.Conf.PeerPublicKey != oldHubKey ||
		c.Conf.Endpoint != oldEndpoint || c.Conf.AllowedIPs != netip.PrefixFrom(b.Root.Gateway, 32) || c.Conf.PersistentKeepalive != 15 {
		t.Errorf("configuration %+v", c.Conf)
	}
	if c.Tools != legacyTools || c.Info.Name != b.Root.TunnelName || c.Info.Interface != legacyIface {
		t.Errorf("tools %+v, info %+v", c.Tools, c.Info)
	}
}

// wantRolledBack checks a rollback after the legacy tunnel was taken down:
// the code, the legacy tunnel restored exactly once with its
// configuration, the service gone, ~/.ssh/config and the legacy state
// directory as before, and the detail in its order: the failure, the
// service, the legacy tunnel and, unless all was undone, how to connect
// again.
func (e *testEnv) wantRolledBack(res Result, code codes.Code, why string, legacyBefore []string) {
	e.t.Helper()
	t := e.t
	wantCode(t, res, code)
	if stops, restores := e.legacy.Calls(); stops != 1 || restores != 1 {
		t.Errorf("legacy stopped %d, restored %d", stops, restores)
	} else {
		wantKey(t, e.legacy.RestoreCalls[0])
	}
	if code == codes.InstallRolledBack {
		if st, _ := e.svc.Status(); st != port.ServiceNotInstalled {
			t.Errorf("service %s", st)
		}
		if !e.legacy.Running(okBase(t).Root.TunnelName) {
			t.Error("the legacy tunnel does not run")
		}
	}
	if got := e.readHome(sshConfig); got != sshBefore {
		t.Errorf("~/.ssh/config %q", got)
	}
	if slices.Contains(e.ufs.writes, "WriteFileAtomic "+sshConfig) {
		t.Errorf("~/.ssh/config written: %q", e.ufs.writes)
	}
	if after := e.legacySnapshot(); !slices.Equal(after, legacyBefore) {
		t.Errorf("legacy state changed:\n%q\n%q", legacyBefore, after)
	}
	steps := []string{why, "the daemon service ", "the legacy tunnel "}
	if code != codes.InstallRolledBack {
		steps = append(steps, "run install again, or run the connect command of the bootstrap script")
	}
	at := 0
	for _, s := range steps {
		i := strings.Index(res.Detail[at:], s)
		if i < 0 {
			t.Errorf("detail %q: no %q after offset %d", res.Detail, s, at)
			return
		}
		at += i + len(s)
	}
	if !strings.Contains(e.read(installLogPath), "rolling back") {
		t.Error("install.log does not record the rollback")
	}
	wantNoSecrets(t, e, res)
	if strings.Contains(res.Detail, oldClientKey) {
		t.Error("detail holds a key")
	}
}

// R1: the migration takes the legacy tunnel down after the install
// directory is prepared and before the service is registered, logs that
// first, writes the Include only once the new tunnel is up, leaves the
// legacy state directory as it was and clears the key at the end.
func TestMigrationInstalled(t *testing.T) {
	e := newTestEnv(t)
	e.withMigration()
	b := okBase(t)
	e.legacy.OnStop = func() {
		if c := e.svc.Calls(); !slices.Equal(c, []string{"Status", "Status"}) {
			t.Errorf("service calls before the stop %q", c)
		}
		if _, err := e.priv.ReadFile(root + "/device.json"); err != nil {
			t.Errorf("state files not written before the stop: %v", err)
		}
		if log, _ := e.priv.ReadFile(installLogPath); !strings.Contains(string(log), "stopping legacy tunnel "+b.Root.TunnelName+" on "+legacyIface) {
			t.Errorf("install.log before the stop %q", log)
		}
		if got := e.readHome(sshConfig); got != sshBefore {
			t.Errorf("~/.ssh/config before the stop %q", got)
		}
	}
	res := Run(e.deps, Request{})
	wantCode(t, res, codes.Installed)
	if stops, restores := e.legacy.Calls(); stops != 1 || restores != 0 {
		t.Fatalf("legacy stopped %d, restored %d", stops, restores)
	}
	wantKey(t, e.legacy.StopCalls[0])
	if e.legacy.Running(b.Root.TunnelName) {
		t.Error("the legacy tunnel still runs")
	}
	wantCalls(t, e.svc, "Status", "Status", "Install", "Start")
	// Once verify passed, the legacy Include went and the legacy state
	// directory was archived without its keys (see archive_test.go).
	if got := e.readHome(sshConfig); got != block+"Host work\n" {
		t.Errorf("~/.ssh/config %q", got)
	}
	if _, err := e.home.Lstat(legacyDir); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("legacy state directory not archived: %v", err)
	}
	// The key was cleared at the end of the run (AD-12).
	if k := e.legacy.StopCalls[0].Conf.PrivateKey.Reveal(); k != nil {
		t.Error("the private key of the legacy tunnel was not cleared")
	}
	log := e.read(installLogPath)
	if strings.Count(log, "stopping legacy tunnel") != 1 || !strings.Contains(log, "result INSTALLED") {
		t.Errorf("install.log %q", log)
	}
	wantNoSecrets(t, e, res)
}

// R2: a failure after the legacy tunnel was taken down, at each point,
// stops and removes the service and restores the legacy tunnel.
func TestMigrationRolledBack(t *testing.T) {
	for name, tc := range map[string]struct {
		// reinstall runs a first install without the legacy tunnel before.
		reinstall bool
		setup     func(e *testEnv)
		why       string
		wantCalls []string
	}{
		"stopping the legacy tunnel fails": {
			setup: func(e *testEnv) {
				e.legacy.StopErr = errors.New("darwin: wg-quick failed: wg-quick down exited with 1")
			},
			why:       "cannot stop the legacy tunnel: darwin: wg-quick failed",
			wantCalls: []string{"Status", "Status", "Status"},
		},
		"stopping the legacy tunnel fails on a reinstall": {
			reinstall: true,
			setup: func(e *testEnv) {
				e.legacy.StopErr = errors.New("darwin: the addresses of the legacy tunnel are still held")
			},
			why: "cannot stop the legacy tunnel",
			// The daemon stopped by prepare is not started again.
			wantCalls: []string{"Status", "Status", "Stop", "Status", "Uninstall"},
		},
		"registering the service fails": {
			setup:     func(e *testEnv) { e.svc.Errs = map[string]error{"Install": errors.New("launchctl: bootstrap failed")} },
			why:       "cannot register the daemon service: launchctl: bootstrap failed",
			wantCalls: []string{"Status", "Status", "Install", "Status"},
		},
		"starting the daemon again fails on a reinstall": {
			reinstall: true,
			setup:     func(e *testEnv) { e.svc.Errs = map[string]error{"Start": errors.New("launchctl: load failed")} },
			why:       "the daemon could not be started again: launchctl: load failed",
			wantCalls: []string{"Status", "Status", "Stop", "Start", "Status", "Uninstall"},
		},
		"writing the files of the employee fails": {
			setup:     func(e *testEnv) { e.ufs.failWrite[stateDir+"/client-key"] = errors.New("no space left on device") },
			why:       "INTERNAL_ERROR: cannot write " + stateDir + "/client-key: no space left on device",
			wantCalls: []string{"Status", "Status", "Install", "Status", "Uninstall"},
		},
		"starting the daemon fails": {
			setup:     func(e *testEnv) { e.svc.Errs = map[string]error{"Start": errors.New("launchctl: load failed")} },
			why:       "the daemon could not be started: launchctl: load failed",
			wantCalls: []string{"Status", "Status", "Install", "Start", "Status", "Uninstall"},
		},
		"the tunnel does not come up": {
			setup: func(e *testEnv) {
				e.daemon.tunnel = func(int) control.TunnelState { return control.TunnelStateConnecting }
			},
			why:       "TUNNEL_DOWN: the tunnel did not come up within 2m0s",
			wantCalls: []string{"Status", "Status", "Install", "Start", "Status", "Stop", "Uninstall"},
		},
		"another interface takes the address meanwhile": {
			setup: func(e *testEnv) {
				e.daemon.tunnel = func(int) control.TunnelState { return control.TunnelStateConnecting }
				e.daemon.problem = codes.RouteConflict
			},
			why:       "ROUTE_CONFLICT: the tunnel did not come up within 2m0s: the daemon cannot connect the tunnel: ROUTE_CONFLICT",
			wantCalls: []string{"Status", "Status", "Install", "Start", "Status", "Stop", "Uninstall"},
		},
		"the tunnel does not come up on a reinstall": {
			reinstall: true,
			setup: func(e *testEnv) {
				e.daemon.tunnel = func(int) control.TunnelState { return control.TunnelStateConnecting }
			},
			why:       "TUNNEL_DOWN: the tunnel did not come up within 2m0s",
			wantCalls: []string{"Status", "Status", "Stop", "Start", "Status", "Stop", "Uninstall"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := newTestEnv(t)
			if tc.reinstall {
				e.reinstall()
				must(t, e.home.Remove(sshConfig))
			}
			e.withMigration()
			legacyBefore := e.legacySnapshot()
			tc.setup(e)
			verifies := len(e.procs.Calls)
			stop := e.advanceWhileWaiting()
			res := Run(e.deps, Request{})
			stop()
			wantCalls(t, e.svc, tc.wantCalls...)
			e.wantRolledBack(res, codes.InstallRolledBack, tc.why, legacyBefore)
			if len(e.procs.Calls) != verifies {
				t.Error("verify ran")
			}
		})
	}
}

// R2: a restore that fails is INTERNAL_ERROR; the service is removed all
// the same, and the detail says how to connect again.
func TestMigrationRestoreFails(t *testing.T) {
	e := newTestEnv(t)
	e.withMigration()
	legacyBefore := e.legacySnapshot()
	e.svc.Errs = map[string]error{"Start": errors.New("launchctl: load failed")}
	e.legacy.RestoreErr = errors.New("darwin: the legacy tunnel does not run as before: it does not run after wg-quick up")
	res := Run(e.deps, Request{})
	e.wantRolledBack(res, codes.InternalError, "the daemon could not be started", legacyBefore)
	if !strings.Contains(res.Detail, "the daemon service was stopped and removed; the legacy tunnel was not restored: darwin: the legacy tunnel does not run as before") {
		t.Errorf("detail %q", res.Detail)
	}
	if st, _ := e.svc.Status(); st != port.ServiceNotInstalled {
		t.Errorf("service %s", st)
	}
}

// R2: a service that cannot be removed does not keep the legacy tunnel
// from being restored; both are in the detail.
func TestMigrationUninstallFails(t *testing.T) {
	e := newTestEnv(t)
	e.withMigration()
	legacyBefore := e.legacySnapshot()
	e.svc.Errs = map[string]error{"Start": errors.New("launchctl: load failed"), "Uninstall": errors.New("launchctl: bootout failed")}
	res := Run(e.deps, Request{})
	e.wantRolledBack(res, codes.InternalError, "the daemon could not be started", legacyBefore)
	if !strings.Contains(res.Detail, "the daemon service could not be removed: cannot remove it: launchctl: bootout failed; the legacy tunnel "+okBase(t).Root.TunnelName+" was restored") {
		t.Errorf("detail %q", res.Detail)
	}
	if !e.legacy.Running(okBase(t).Root.TunnelName) {
		t.Error("the legacy tunnel does not run")
	}
}

// R2: while an interface still holds the addresses, the legacy tunnel is
// not restored; after about 10 s the rollback gives up on it.
func TestMigrationAddressesStayHeld(t *testing.T) {
	e := newTestEnv(t)
	e.withMigration()
	b := okBase(t)
	// The utun of the new daemon never goes away.
	e.legacy.OnStop = func() { e.hold(b.Root.Gateway, "utun3") }
	e.svc.Errs = map[string]error{"Start": errors.New("launchctl: load failed")}
	start := e.clock.Now()
	stop := e.advanceWhileWaiting()
	res := Run(e.deps, Request{})
	stop()
	wantCode(t, res, codes.InternalError)
	if _, restores := e.legacy.Calls(); restores != 0 {
		t.Error("restored while the addresses were held")
	}
	if waited := e.clock.Now().Sub(start); waited < addrFreeWait || waited > addrFreeWait+2*addrFreePoll {
		t.Errorf("waited %s", waited)
	}
	for _, s := range []string{"the daemon service was stopped and removed", "still held by utun3", "so it was not tried", "run install again"} {
		if !strings.Contains(res.Detail, s) {
			t.Errorf("detail %q: no %q", res.Detail, s)
		}
	}
	if got := e.readHome(sshConfig); got != sshBefore {
		t.Errorf("~/.ssh/config %q", got)
	}
}

// R2: the interface of the stopped daemon that goes away a little later is
// waited for; then the legacy tunnel is restored.
func TestMigrationWaitsForTheAddresses(t *testing.T) {
	e := newTestEnv(t)
	e.withMigration()
	b := okBase(t)
	stopped, looks := false, 0
	e.legacy.OnStop = func() { stopped = true; e.hold(b.Root.Gateway, "utun3") }
	// The third look after the stop finds it gone.
	e.legacy.OnOccupants = func() {
		if !stopped {
			return
		}
		if looks++; looks >= 3 {
			e.legacy.Holders[b.Root.Gateway] = slices.DeleteFunc(e.legacy.Holders[b.Root.Gateway], func(n string) bool { return n == "utun3" })
		}
	}
	e.svc.Errs = map[string]error{"Start": errors.New("launchctl: load failed")}
	stop := e.advanceWhileWaiting()
	res := Run(e.deps, Request{})
	stop()
	wantCode(t, res, codes.InstallRolledBack)
	if _, restores := e.legacy.Calls(); restores != 1 || looks != 3 {
		t.Errorf("restored %d times after %d looks", restores, looks)
	}
}

// R2: a failed verify keeps the new tunnel: the legacy tunnel stays down,
// its state directory as it was, and a second install goes on as one
// without a legacy tunnel.
func TestMigrationVerifyFailed(t *testing.T) {
	e := newTestEnv(t)
	e.withMigration()
	legacyBefore := e.legacySnapshot()
	e.procs.Handler = verifyAnswer(codes.TLSPinFailed)
	res := Run(e.deps, Request{})
	wantCode(t, res, codes.InstalledVerifyFailed)
	wantFields(t, res, map[string]any{"verify": codes.TLSPinFailed})
	if stops, restores := e.legacy.Calls(); stops != 1 || restores != 0 {
		t.Errorf("legacy stopped %d, restored %d", stops, restores)
	}
	if st, _ := e.svc.Status(); st != port.ServiceRunning {
		t.Errorf("service %s", st)
	}
	if after := e.legacySnapshot(); !slices.Equal(after, legacyBefore) {
		t.Errorf("legacy state changed:\n%q\n%q", legacyBefore, after)
	}
	if got := e.readHome(sshConfig); got != block+sshBefore {
		t.Errorf("~/.ssh/config %q", got)
	}

	// Again: the legacy tunnel no longer runs, so validation does not read
	// its directory; once verify passes, the directory is archived (R3).
	e.ufs.reads, e.ufs.inspects = map[string]int{}, map[string]int{}
	e.procs.Handler = verifyAnswer(codes.ConnectionVerified)
	if _, res := validate(e.deps, Request{}); res != nil {
		t.Fatalf("validate: %s", res.Code)
	}
	if e.ufs.touched(legacyRoot) {
		t.Errorf("legacy state read: %v %v", e.ufs.reads, e.ufs.inspects)
	}
	wantCode(t, Run(e.deps, Request{}), codes.Installed)
	if _, err := e.home.Lstat(legacyDir); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("legacy state directory not archived: %v", err)
	}
	if got := e.readHome(sshConfig); got != block+"Host work\n" {
		t.Errorf("~/.ssh/config %q", got)
	}
	if stops, _ := e.legacy.Calls(); stops != 1 {
		t.Errorf("legacy stopped %d times", stops)
	}
}

// R2: a service whose state cannot be read in the rollback is stopped and
// removed all the same, so that the addresses come free and the legacy
// tunnel is restored; the failed read is in the detail.
func TestMigrationRollbackStatusFails(t *testing.T) {
	e := newTestEnv(t)
	e.withMigration()
	legacyBefore := e.legacySnapshot()
	b := okBase(t)
	e.daemon.tunnel = func(int) control.TunnelState { return control.TunnelStateConnecting }
	// The utun of the new daemon holds the gateway while it runs.
	e.legacy.OnOccupants = func() {
		e.legacy.Holders[b.Root.Gateway] = slices.DeleteFunc(e.legacy.Holders[b.Root.Gateway], func(n string) bool { return n == "utun3" })
		if running(e.svc) {
			e.legacy.Holders[b.Root.Gateway] = append(e.legacy.Holders[b.Root.Gateway], "utun3")
		}
	}
	// Status fails from the rollback on.
	e.daemon.onQuery = func() { e.svc.Errs = map[string]error{"Status": errors.New("launchctl: print failed")} }
	stop := e.advanceWhileWaiting()
	res := Run(e.deps, Request{})
	stop()
	e.svc.Errs = nil
	wantCalls(t, e.svc, "Status", "Status", "Install", "Start", "Status", "Stop", "Uninstall")
	e.wantRolledBack(res, codes.InternalError, "TUNNEL_DOWN", legacyBefore)
	if !strings.Contains(res.Detail, "the daemon service was removed, but: cannot read its state: launchctl: print failed; the legacy tunnel "+b.Root.TunnelName+" was restored") {
		t.Errorf("detail %q", res.Detail)
	}
	if !e.legacy.Running(b.Root.TunnelName) {
		t.Error("the legacy tunnel does not run")
	}
}

// R2: a failed stop is in the detail even when the removal succeeds.
func TestMigrationRollbackStopFails(t *testing.T) {
	e := newTestEnv(t)
	e.withMigration()
	legacyBefore := e.legacySnapshot()
	e.daemon.tunnel = func(int) control.TunnelState { return control.TunnelStateConnecting }
	e.svc.Errs = map[string]error{"Stop": errors.New("launchctl: kill failed")}
	stop := e.advanceWhileWaiting()
	res := Run(e.deps, Request{})
	stop()
	e.wantRolledBack(res, codes.InternalError, "TUNNEL_DOWN", legacyBefore)
	if !strings.Contains(res.Detail, "the daemon service was removed, but: cannot stop it: launchctl: kill failed; the legacy tunnel") {
		t.Errorf("detail %q", res.Detail)
	}
	if strings.Contains(res.Detail, "stopped and removed") {
		t.Errorf("detail claims a stop: %q", res.Detail)
	}
}

// running tells from the calls of s whether its daemon runs, without asking
// it: the last of Start, Stop and Uninstall was Start.
func running(s *fake.Service) bool {
	calls := s.Calls()
	for i := len(calls) - 1; i >= 0; i-- {
		switch calls[i] {
		case "Start":
			return true
		case "Stop", "Uninstall":
			return false
		}
	}
	return false
}
