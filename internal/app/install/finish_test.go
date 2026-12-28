package install

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/blue126/remotecc-client/internal/core/codes"
	"github.com/blue126/remotecc-client/internal/core/control"
	"github.com/blue126/remotecc-client/internal/port"
	"github.com/blue126/remotecc-client/internal/port/fake"
)

const (
	stateDir       = home + "/EmployeeWorkspace/remotecc/" + deviceID
	sshDir         = home + "/.ssh"
	sshConfig      = sshDir + "/config"
	installLogPath = root + "/logs/install.log"
	block          = "# BEGIN remotecc (managed, do not edit)\nInclude \"" + stateDir + "/ssh_config\"\n# END remotecc\n"
)

// bundleSecrets are the secret files of ok-base, as bytes that must never
// leave install: client-key and wg.key.
func bundleSecrets(t *testing.T) map[string][]byte {
	t.Helper()
	b, err := VerifyBundle(readVector(t, "ok-base"))
	must(t, err)
	return map[string][]byte{"client-key": b.Employee.SSHKeyFile.Reveal(), "wg.key": b.Root.WGKeyFile.Reveal()}
}

// wantNoSecrets checks that neither the result nor install.log holds a line
// of a secret file, nor the device bundle itself.
func wantNoSecrets(t *testing.T, e *testEnv, res Result) {
	t.Helper()
	fields, err := json.Marshal(res.Fields)
	must(t, err)
	log, _ := e.priv.ReadFile(installLogPath)
	zipData, _ := readVector(t, "ok-base")
	for where, text := range map[string]string{"fields": string(fields), "notes": strings.Join(res.Notes, "\n"), "detail": res.Detail, "install.log": string(log)} {
		for name, secret := range bundleSecrets(t) {
			for _, line := range strings.Split(string(secret), "\n") {
				if len(line) >= 16 && strings.Contains(text, line) {
					t.Errorf("%s holds a line of %s", where, name)
				}
			}
		}
		if strings.Contains(text, string(zipData[:64])) {
			t.Errorf("%s holds the device bundle", where)
		}
	}
}

func (e *testEnv) readHome(p string) string {
	e.t.Helper()
	data, err := e.home.ReadFile(p)
	if err != nil {
		e.t.Fatalf("%s: %v", p, err)
	}
	return string(data)
}

// wantInstalledFields checks the fields of a result past the switch-over.
func wantInstalledFields(t *testing.T, res Result, verify codes.Code) {
	t.Helper()
	wantFields(t, res, map[string]any{
		"registered_user": "alice", "device_id": deviceID, "vm_hostname": "oci-hub-demo",
		"desktop_url": "https://192.0.2.10:8443/", "version": "1.2.3", "verify": verify,
	})
}

// R5, R13, R2: a first install writes the files of the employee through
// UserFS, starts the daemon, verifies as the employee and reports INSTALLED.
func TestInstalled(t *testing.T) {
	e := newTestEnv(t)
	res := Run(e.deps, Request{})
	wantCode(t, res, codes.Installed)
	wantInstalledFields(t, res, codes.ConnectionVerified)
	if !slices.Equal(res.Notes, []string{LoginItemsReminder}) || res.Detail != "" {
		t.Errorf("notes %q, detail %q", res.Notes, res.Detail)
	}
	if res.LogPath != installLogPath {
		t.Errorf("log path %q", res.LogPath)
	}
	wantCalls(t, e.svc, "Status", "Status", "Install", "Start")

	// The employee state directory and its files: modes and owner.
	for p, mode := range map[string]fs.FileMode{
		stateDir: fs.ModeDir | 0o700, stateDir + "/client-key": 0o600, stateDir + "/known_hosts": 0o600, stateDir + "/ssh_config": 0o600,
	} {
		st, err := e.home.Inspect(p)
		if err != nil || st.Mode != mode || st.UID != alice.UID || st.Links != 1 {
			t.Errorf("%s: %+v, %v", p, st, err)
		}
	}
	secrets := bundleSecrets(t)
	if e.readHome(stateDir+"/client-key") != string(secrets["client-key"]) {
		t.Error("client-key is not that of the bundle")
	}
	if !strings.HasPrefix(e.readHome(stateDir+"/known_hosts"), "192.0.2.10 ssh-ed25519 ") {
		t.Error("known_hosts is not that of the bundle")
	}
	// Every write to the employee went through UserFS, none through PrivFS.
	for _, p := range []string{stateDir + "/client-key", stateDir + "/known_hosts", stateDir + "/ssh_config", sshConfig} {
		if !slices.Contains(e.ufs.writes, "WriteFileAtomic "+p) {
			t.Errorf("%s not written through UserFS: %q", p, e.ufs.writes)
		}
	}
	for _, w := range e.priv.Writes() {
		if strings.HasPrefix(w.Path, home) {
			t.Errorf("PrivFS %s %s", w.Op, w.Path)
		}
	}

	// ~/.ssh did not exist: made 0700, config 0600 with only the block.
	if st, err := e.home.Inspect(sshDir); err != nil || st.Mode != fs.ModeDir|0o700 || st.UID != alice.UID {
		t.Errorf("~/.ssh %+v, %v", st, err)
	}
	if st, err := e.home.Inspect(sshConfig); err != nil || st.Mode != 0o600 {
		t.Errorf("~/.ssh/config %+v, %v", st, err)
	}
	if got := e.readHome(sshConfig); got != block {
		t.Errorf("~/.ssh/config %q", got)
	}

	// verify ran once, as alice, without the environment of install.
	if len(e.procs.Calls) != 1 {
		t.Fatalf("calls %+v", e.procs.Calls)
	}
	c := e.procs.Calls[0]
	if c.Path != root+"/current/remotecc" || !slices.Equal(c.Args, []string{"verify"}) || c.InheritEnv ||
		c.Cred == nil || *c.Cred != (port.Cred{UID: 501, GID: 20}) {
		t.Errorf("verify %+v cred %+v", c, c.Cred)
	}
	if !slices.Contains(c.Env, "HOME="+home) {
		t.Errorf("verify env %q", c.Env)
	}
	if e.daemon.count() != 1 {
		t.Errorf("%d status queries", e.daemon.count())
	}

	// install.log, through PrivFS, 0600.
	if info, err := e.priv.Lstat(installLogPath); err != nil || info.Mode() != 0o600 {
		t.Errorf("install.log %v, %v", info, err)
	}
	if log := e.read(installLogPath); !strings.Contains(log, "result INSTALLED") || !strings.Contains(log, "2026-12-07T09:00:00Z") {
		t.Errorf("install.log %q", log)
	}
	wantNoSecrets(t, e, res)
}

// R5: the ssh_config of the device equals the golden file of core/sshconfig
// with the host of ok-base.
func TestDeviceSSHConfigGolden(t *testing.T) {
	golden, err := os.ReadFile("../../core/sshconfig/testdata/ssh_config.golden")
	must(t, err)
	want := strings.Replace(string(golden), "Host oci-hub-alice alice-vm\n", "Host oci-hub-demo demo-vm\n", 1)
	e := newTestEnv(t)
	wantCode(t, Run(e.deps, Request{}), codes.Installed)
	if got := e.readHome(stateDir + "/ssh_config"); got != want {
		t.Errorf("ssh_config:\n%s\nwant:\n%s", got, want)
	}
}

// R6: an existing ~/.ssh/config keeps its content after the block, and its
// mode; a second install does not add the block again.
func TestSSHConfigPrepended(t *testing.T) {
	e := newTestEnv(t)
	old := "Host work\n  User me\n# trailing, no newline"
	must(t, e.home.MkdirAll(sshDir, 0o700))
	must(t, e.home.WriteFileAtomic(sshConfig, []byte(old), 0o644))
	res := Run(e.deps, Request{})
	wantCode(t, res, codes.Installed)
	if got := e.readHome(sshConfig); got != block+old {
		t.Errorf("~/.ssh/config %q", got)
	}
	if st, _ := e.home.Inspect(sshConfig); st.Mode != 0o644 {
		t.Errorf("mode %v", st.Mode)
	}

	// Again, with the daemon running: no second block, no write.
	e.ufs.writes = nil
	e.svc = fake.NewInstalledService(true)
	e.deps.Service = e.svc
	wantCode(t, Run(e.deps, Request{}), codes.Installed)
	if got := e.readHome(sshConfig); got != block+old {
		t.Errorf("second install: %q", got)
	}
	if slices.Contains(e.ufs.writes, "WriteFileAtomic "+sshConfig) {
		t.Errorf("rewritten: %q", e.ufs.writes)
	}
	wantCalls(t, e.svc, "Status", "Status", "Stop", "Start")
}

// R6: a failed write leaves ~/.ssh/config as it was; the rest completes.
func TestSSHConfigWriteFailed(t *testing.T) {
	e := newTestEnv(t)
	must(t, e.home.MkdirAll(sshDir, 0o700))
	must(t, e.home.WriteFileAtomic(sshConfig, []byte("Host a\n"), 0o600))
	e.ufs.failWrite[sshConfig] = errors.New("rename: no space left on device")
	res := Run(e.deps, Request{})
	wantCode(t, res, codes.SSHConfigWriteFailed)
	wantInstalledFields(t, res, codes.ConnectionVerified)
	wantFields(t, res, map[string]any{"ssh_config": codes.SSHConfigWriteFailed})
	if got := e.readHome(sshConfig); got != "Host a\n" {
		t.Errorf("~/.ssh/config %q", got)
	}
	wantCalls(t, e.svc, "Status", "Status", "Install", "Start")
	if len(e.procs.Calls) != 1 {
		t.Error("verify did not run")
	}
	wantNoSecrets(t, e, res)
}

// R6: a link, a file with two links, or a FIFO is not touched; nothing in
// ~/.ssh changes, and the rest completes.
func TestSSHConfigUnsafe(t *testing.T) {
	for name, shape := range map[string]func(e *testEnv){
		"symbolic link": func(e *testEnv) {
			must(t, e.home.WriteFileAtomic(sshDir+"/real", []byte("Host r\n"), 0o600))
			must(t, e.home.Symlink(sshDir+"/real", sshConfig))
		},
		"two links": func(e *testEnv) {
			must(t, e.home.WriteFileAtomic(sshConfig, []byte("Host h\n"), 0o600))
			must(t, e.home.Hardlink(sshConfig, sshDir+"/other"))
		},
		"fifo": func(e *testEnv) {
			must(t, e.home.Mknod(sshConfig, fs.ModeNamedPipe|0o600))
			must(t, e.home.Chown(sshConfig, 501, 20))
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := newTestEnv(t)
			must(t, e.home.MkdirAll(sshDir, 0o700))
			shape(e)
			before := e.snapshot(sshDir)
			res := Run(e.deps, Request{})
			wantCode(t, res, codes.SSHConfigUnsafe)
			wantInstalledFields(t, res, codes.ConnectionVerified)
			if after := e.snapshot(sshDir); !slices.Equal(before, after) {
				t.Errorf("~/.ssh changed:\n%q\n%q", before, after)
			}
			for _, w := range e.ufs.writes {
				if strings.HasPrefix(strings.SplitN(w, " ", 2)[1], sshDir) {
					t.Errorf("wrote %s", w)
				}
			}
			wantCalls(t, e.svc, "Status", "Status", "Install", "Start")
			if !strings.Contains(res.Detail, "Include") {
				t.Errorf("detail %q", res.Detail)
			}
		})
	}
}

// snapshot lists dir with the mode, links and content of each entry.
func (e *testEnv) snapshot(dir string) []string {
	e.t.Helper()
	entries, err := e.home.ReadDir(dir)
	must(e.t, err)
	var out []string
	for _, x := range entries {
		p := dir + "/" + x.Name()
		line := p + " " + x.Type().String()
		if st, err := e.home.Inspect(p); err == nil {
			line += " " + st.Mode.String() + " " + string(rune('0'+st.Links))
		}
		if x.Type().IsRegular() {
			data, _ := e.home.ReadFile(p)
			line += " " + string(data)
		}
		out = append(out, line)
	}
	return out
}

// startFails is a service whose Start fails.
type startFails struct{ *fake.Service }

func (s startFails) Start() error {
	_ = s.Service.Start()
	_ = s.Service.Stop()
	return errors.New("launchctl: load failed")
}

// R7: on a first install a daemon that does not start, or a tunnel that is
// not up within 120 s, removes the new service again.
func TestFirstInstallRolledBack(t *testing.T) {
	t.Run("start fails", func(t *testing.T) {
		e := newTestEnv(t)
		e.deps.Service = startFails{e.svc}
		res := Run(e.deps, Request{})
		wantCode(t, res, codes.InstallRolledBack)
		wantCalls(t, e.svc, "Status", "Status", "Install", "Start", "Stop", "Status", "Uninstall")
		if st, _ := e.svc.Status(); st != port.ServiceNotInstalled {
			t.Errorf("service %s", st)
		}
		if slices.Contains(e.ufs.writes, "WriteFileAtomic "+sshConfig) {
			t.Errorf("~/.ssh/config written: %q", e.ufs.writes)
		}
		if len(e.procs.Calls) != 0 {
			t.Error("verify ran")
		}
		wantNoSecrets(t, e, res)
	})
	t.Run("daemon of another device", func(t *testing.T) {
		e := newTestEnv(t)
		e.daemon.device = "other" // an old instance, tunnel up
		stop := e.advanceWhileWaiting()
		res := Run(e.deps, Request{})
		stop()
		wantCode(t, res, codes.InstallRolledBack)
		if !strings.Contains(res.Detail, "does not serve the device just installed") {
			t.Errorf("detail %q", res.Detail)
		}
	})
	t.Run("tunnel not up in time", func(t *testing.T) {
		e := newTestEnv(t)
		e.daemon.tunnel = func(int) control.TunnelState { return control.TunnelStateConnecting }
		start := e.clock.Now()
		stop := e.advanceWhileWaiting()
		res := Run(e.deps, Request{})
		stop()
		wantCode(t, res, codes.InstallRolledBack)
		if waited := e.clock.Now().Sub(start); waited < TunnelWait || waited > TunnelWait+2*statusInterval {
			t.Errorf("waited %s", waited)
		}
		wantCalls(t, e.svc, "Status", "Status", "Install", "Start", "Status", "Stop", "Uninstall")
		if st, _ := e.svc.Status(); st != port.ServiceNotInstalled {
			t.Errorf("service %s", st)
		}
		if !strings.Contains(res.Detail, "connecting") {
			t.Errorf("detail %q", res.Detail)
		}
		if log := e.read(installLogPath); !strings.Contains(log, "INSTALL_ROLLED_BACK") {
			t.Errorf("install.log %q", log)
		}
		// The Include is written only once the tunnel is up.
		if _, err := e.home.Lstat(sshConfig); !errors.Is(err, fs.ErrNotExist) || slices.Contains(e.ufs.writes, "WriteFileAtomic "+sshConfig) {
			t.Errorf("~/.ssh/config written: %v, %q", err, e.ufs.writes)
		}
	})
	t.Run("tunnel comes up late", func(t *testing.T) {
		e := newTestEnv(t)
		e.daemon.tunnel = func(n int) control.TunnelState {
			if n < 5 {
				return control.TunnelStateConnecting
			}
			return control.TunnelStateUp
		}
		stop := e.advanceWhileWaiting()
		res := Run(e.deps, Request{})
		stop()
		wantCode(t, res, codes.Installed)
		if e.daemon.count() != 5 {
			t.Errorf("%d queries", e.daemon.count())
		}
	})
	// Found on a real Mac: "up" comes before the first handshake, and a Hub
	// that cannot be reached still gives "up".
	t.Run("up without a handshake is not up", func(t *testing.T) {
		e := newTestEnv(t)
		e.daemon.handshake = func(int) *time.Time { return nil }
		start := e.clock.Now()
		stop := e.advanceWhileWaiting()
		res := Run(e.deps, Request{})
		stop()
		wantCode(t, res, codes.InstallRolledBack)
		if waited := e.clock.Now().Sub(start); waited < TunnelWait || waited > TunnelWait+2*statusInterval {
			t.Errorf("waited %s", waited)
		}
		if !strings.Contains(res.Detail, "no recent handshake") {
			t.Errorf("detail %q", res.Detail)
		}
		if len(e.procs.Calls) != 0 {
			t.Error("verify ran")
		}
		if st, _ := e.svc.Status(); st != port.ServiceNotInstalled {
			t.Errorf("service %s", st)
		}
	})
	t.Run("verify waits for the first handshake", func(t *testing.T) {
		e := newTestEnv(t)
		e.daemon.handshake = func(n int) *time.Time {
			if n < 3 {
				return nil
			}
			at := e.clock.Now()
			return &at
		}
		stop := e.advanceWhileWaiting()
		res := Run(e.deps, Request{})
		stop()
		wantCode(t, res, codes.Installed)
		if e.daemon.count() != 3 {
			t.Errorf("%d queries", e.daemon.count())
		}
	})
	t.Run("an old handshake is not enough", func(t *testing.T) {
		e := newTestEnv(t)
		e.daemon.handshake = func(int) *time.Time {
			at := e.clock.Now().Add(-handshakeFresh - time.Second)
			return &at
		}
		stop := e.advanceWhileWaiting()
		res := Run(e.deps, Request{})
		stop()
		wantCode(t, res, codes.InstallRolledBack)
	})
	t.Run("daemon not answering on a reinstall", func(t *testing.T) {
		e := newTestEnv(t)
		wantCode(t, Run(e.deps, Request{}), codes.Installed)
		e.svc = fake.NewInstalledService(true)
		e.deps.Service = e.svc
		e.deps.Control = &fake.ControlDialer{}
		// The Include of the first install was taken out meanwhile: this
		// run, whose tunnel does not come up, does not write it again.
		must(t, e.home.Remove(sshConfig))
		e.ufs.writes = nil
		stop := e.advanceWhileWaiting()
		res := Run(e.deps, Request{})
		stop()
		// The service stays: launchd keeps trying, and install can be run
		// again.
		wantCode(t, res, codes.InstalledVerifyFailed)
		wantInstalledFields(t, res, codes.DaemonNotRunning)
		wantCalls(t, e.svc, "Status", "Status", "Stop", "Start")
		if st, _ := e.svc.Status(); st != port.ServiceRunning {
			t.Errorf("service %s", st)
		}
		if _, err := e.home.Lstat(sshConfig); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("~/.ssh/config written again: %v", err)
		}
	})
}

// R13: the tunnel is up but verify fails: the new tunnel stays.
func TestInstalledVerifyFailed(t *testing.T) {
	e := newTestEnv(t)
	e.procs.Handler = verifyAnswer(codes.TLSPinFailed)
	res := Run(e.deps, Request{})
	wantCode(t, res, codes.InstalledVerifyFailed)
	wantInstalledFields(t, res, codes.TLSPinFailed)
	if st, _ := e.svc.Status(); st != port.ServiceRunning {
		t.Errorf("service %s", st)
	}
	if !strings.Contains(res.Detail, "TLS_PIN_FAILED") {
		t.Errorf("detail %q", res.Detail)
	}
	wantNoSecrets(t, e, res)

	// No result line at all.
	e = newTestEnv(t)
	e.procs.Handler = func(context.Context, port.Cmd) (port.Result, error) { return port.Result{ExitCode: 2}, nil }
	res = Run(e.deps, Request{})
	wantCode(t, res, codes.InstalledVerifyFailed)
	wantFields(t, res, map[string]any{"verify": codes.InternalError})
}

// Another interface takes the address after the check of install: the result
// names the conflict that the daemon reports. One that goes away in time does
// not count.
func TestConflictWhileWaiting(t *testing.T) {
	for name, tc := range map[string]struct {
		first bool // the first install, not another
		until int  // the query that finds the tunnel up, 0 for none
		want  codes.Code
	}{
		"stays":                    {false, 0, codes.InstalledVerifyFailed},
		"goes away":                {false, 5, codes.Installed},
		"stays, first install":     {true, 0, codes.InstallRolledBack},
		"goes away, first install": {true, 5, codes.Installed},
	} {
		t.Run(name, func(t *testing.T) {
			e := newTestEnv(t)
			if !tc.first {
				e.reinstall()
			}
			begin := e.daemon.count()
			e.daemon.problem = codes.RouteConflict
			e.daemon.tunnel = func(n int) control.TunnelState {
				if tc.until > 0 && n >= begin+tc.until {
					return control.TunnelStateUp
				}
				return control.TunnelStateConnecting
			}
			stop := e.advanceWhileWaiting()
			res := Run(e.deps, Request{})
			stop()
			wantCode(t, res, tc.want)
			if tc.until > 0 {
				return
			}
			if got := res.Fields["verify"]; !tc.first && got != codes.RouteConflict {
				t.Errorf("verify %v", got)
			}
			if !strings.Contains(res.Detail, "ROUTE_CONFLICT") {
				t.Errorf("detail %q", res.Detail)
			}
		})
	}
}

// R13: the install directory is checked again at the end.
func TestInstallPathCheckedAtEnd(t *testing.T) {
	e := newTestEnv(t)
	verified := verifyAnswer(codes.ConnectionVerified)
	e.procs.Handler = func(ctx context.Context, c port.Cmd) (port.Result, error) {
		must(t, e.priv.Chmod("/Library", 0o777)) // made unsafe meanwhile
		return verified(ctx, c)
	}
	res := Run(e.deps, Request{})
	wantCode(t, res, codes.InstallPathUnsafe)
}

// A state directory that exists with another mode is not used.
func TestStateDirMode(t *testing.T) {
	e := newTestEnv(t)
	must(t, e.home.MkdirAll(stateDir, 0o755))
	const stale = "/private/tmp/remotecc-legacy-x"
	e.legacy.Stale = []string{stale}
	res := Run(e.deps, Request{})
	wantCode(t, res, codes.StatePathUnsafe)
	// What became of the new service follows the reason, not the technical
	// lines (story 3.9).
	if lines := strings.Split(res.Detail, "\n"); len(lines) < 2 || !strings.HasSuffix(lines[0], "; the new service was removed") ||
		!slices.Contains(lines, "temporary configurations of the legacy tunnel: removed "+stale) {
		t.Errorf("detail %q", res.Detail)
	}
	if _, err := e.home.Lstat(stateDir + "/client-key"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("client-key: %v", err)
	}
	// The daemon was not started, and the new service was removed again so
	// that it does not come up at the next boot.
	wantCalls(t, e.svc, "Status", "Status", "Install", "Uninstall")
	if st, _ := e.svc.Status(); st != port.ServiceNotInstalled {
		t.Errorf("service status %v after a failed first install", st)
	}
}

// install.log keeps what was there, a text line of an earlier version too,
// and is rotated when it would get too long.
func TestInstallLogAppends(t *testing.T) {
	e := newTestEnv(t)
	wantCode(t, Run(e.deps, Request{}), codes.Installed)
	e.clock.Advance(time.Hour)
	e.svc = fake.NewInstalledService(true)
	e.deps.Service = e.svc
	wantCode(t, Run(e.deps, Request{}), codes.Installed)
	log := e.read(installLogPath)
	if strings.Count(log, "result INSTALLED") != 2 || !strings.Contains(log, "2026-12-07T10:00:00Z") {
		t.Errorf("install.log %q", log)
	}
	wantJSONLines(t, log)

	const text = "2026-12-07T08:00:00Z result INSTALLED\n"
	must(t, e.priv.WriteFileAtomic(installLogPath, []byte(text), 0o600))
	wantCode(t, Run(e.deps, Request{}), codes.Installed)
	log, ok := strings.CutPrefix(e.read(installLogPath), text)
	if !ok {
		t.Errorf("install.log %q", log)
	}
	wantJSONLines(t, log)

	// Each full log is moved on; the third is dropped.
	full := func(c string) string { return strings.Repeat(c+"\n", maxInstallLog/2) }
	for _, c := range []string{"a", "b", "c"} {
		must(t, e.priv.WriteFileAtomic(installLogPath, []byte(full(c)), 0o600))
		wantCode(t, Run(e.deps, Request{}), codes.Installed)
		if log := e.read(installLogPath); !strings.Contains(log, "result INSTALLED") || strings.Contains(log, c+"\n"+c+"\n") {
			t.Errorf("install.log of %d bytes", len(log))
		}
		if e.read(installLogPath+".1") != full(c) {
			t.Errorf("install.log.1 is not the log before")
		}
	}
	if e.read(installLogPath+".2") != full("b") {
		t.Error("install.log.2 is not the log before that")
	}
	for _, n := range []string{".1", ".2"} {
		if info, err := e.priv.Lstat(installLogPath + n); err != nil || info.Mode() != 0o600 {
			t.Errorf("%s: %v, %v", n, info, err)
		}
	}
	if _, err := e.priv.Lstat(installLogPath + ".3"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a fourth file: %v", err)
	}
	// daemon.log belongs to the daemon.
	for _, c := range append(e.priv.Reads(), e.priv.Writes()...) {
		if strings.HasPrefix(c.Path, root+"/logs/daemon.log") {
			t.Errorf("%s of %s", c.Op, c.Path)
		}
	}
}

// wantJSONLines checks the form of the lines of install.log.
func wantJSONLines(t *testing.T, log string) {
	t.Helper()
	for line := range strings.Lines(log) {
		var m map[string]string
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Errorf("%v: %q", err, line)
			continue
		}
		if at, err := time.Parse(time.RFC3339, m["time"]); err != nil || at.Location() != time.UTC || m["level"] != "INFO" || m["msg"] == "" || m["component"] != "install" || len(m) != 4 {
			t.Errorf("line %q", line)
		}
	}
}

// TestInstallLogRotationFails cuts a rotation short at each of its writes: the
// lines are written all the same, with a warning, and the next run rotates.
func TestInstallLogRotationFails(t *testing.T) {
	for _, failing := range []string{".1", ".2"} {
		for _, replaced := range []bool{false, true} {
			e := newTestEnv(t)
			must(t, e.priv.MkdirAll(root+"/logs", 0o700))
			old := strings.Repeat("x\n", maxInstallLog/2)
			for n, data := range map[string]string{"": old, ".1": "one\n", ".2": "two\n"} {
				must(t, e.priv.WriteFileAtomic(installLogPath+n, []byte(data), 0o600))
			}
			e.priv.FailWrite(installLogPath+failing, errors.New("injected"), replaced)
			l := newInstallLog(e.clock)
			l.add("first")
			written, warning := l.write(e.priv, roots)
			if written != installLogPath || !strings.Contains(warning, "cannot rotate install.log") {
				t.Errorf("%s: %q, %q", failing, written, warning)
			}
			if log := e.read(installLogPath); !strings.HasPrefix(log, old) || !strings.Contains(log, `"msg":"first"`) {
				t.Errorf("%s: install.log of %d bytes", failing, len(log))
			}
			before := e.read(installLogPath)
			e.priv.FailWrite(installLogPath+failing, nil, false)
			l = newInstallLog(e.clock)
			l.add("second")
			if written, warning := l.write(e.priv, roots); written != installLogPath || warning != "" {
				t.Errorf("%s: %q, %q", failing, written, warning)
			}
			if log := e.read(installLogPath); strings.Contains(log, "x") || !strings.Contains(log, `"msg":"second"`) {
				t.Errorf("%s: install.log of %d bytes", failing, len(log))
			}
			if e.read(installLogPath+".1") != before {
				t.Errorf("%s: install.log.1 is not the log before", failing)
			}
			entries, err := e.priv.ReadDir(root + "/logs")
			if err != nil || len(entries) != 3 {
				t.Errorf("%s: %d files, %v", failing, len(entries), err)
			}
		}
	}
}
