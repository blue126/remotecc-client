package e2e

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/blue126/remotecc-client/internal/app/daemon"
	"github.com/blue126/remotecc-client/internal/core/codes"
	"github.com/blue126/remotecc-client/internal/core/paths"
	"github.com/blue126/remotecc-client/internal/core/state"
	"github.com/blue126/remotecc-client/internal/core/trust"
	"github.com/blue126/remotecc-client/internal/core/update"
	"github.com/blue126/remotecc-client/internal/port"
	"github.com/blue126/remotecc-client/internal/port/fake"
	"github.com/blue126/remotecc-client/test/e2e/fakehub"
	"github.com/blue126/remotecc-client/test/e2e/fakerelease"
)

// noCurrentYet skips a test that switches versions where the system has no
// pointer to the running version yet.
func noCurrentYet(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("no current on Windows")
	}
}

// updateMachine is a machine that runs 1.2.3, with the release 1.3.0 on the
// fake Releases server.
type updateMachine struct {
	*machine
	release fakerelease.Release
	signer  fakerelease.Signer
	keys    trust.ReleaseKeys
	web     *fake.Fetcher
	// link is current, and target what it points at.
	link, target string
}

func newUpdateMachine(t *testing.T) *updateMachine {
	t.Helper()
	signer := fakerelease.NewSigner(1, 1)
	keys := releaseKeys(t, signer)
	now := time.Now()
	r := fakerelease.Release{Version: "1.3.0", Issued: now.Add(-time.Hour), Expires: now.Add(time.Hour), Program: []byte("the new program")}
	web := &fake.Fetcher{}
	web.Serve(r.Bodies(signer))

	client := fakehub.NewKey(t)
	m := newMachine(t, fakehub.Options{Client: client.Public})
	m.install(client)
	u := &updateMachine{machine: m, release: r, signer: signer, keys: keys, web: web}
	u.installVersion("1.2.3")
	m.writes = len(m.fs.Writes())
	return u
}

// installVersion makes version the running one, as install leaves it. On
// Windows there is no current yet.
func (u *updateMachine) installVersion(version string) {
	u.t.Helper()
	link, target, err := paths.CurrentLink(roots(), version)
	if errors.Is(err, paths.ErrNoCurrent) {
		return
	}
	must(u.t, err)
	dir, err := paths.VersionDir(roots(), version)
	must(u.t, err)
	program, err := paths.VersionBinary(roots(), version)
	must(u.t, err)
	must(u.t, u.fs.MkdirAll(dir, 0o755))
	must(u.t, u.fs.WriteFileAtomic(program, []byte("the first program"), 0o755))
	must(u.t, u.fs.SymlinkAtomic(target, link))
	u.link, u.target = link, target
}

// TestDaemonDownloadsUpdate has a new release on the fake Releases server:
// check-update downloads it, status names it, also after a restart, and the
// tunnel stays up. All downloads are from the Releases prefix (AD-18).
func TestDaemonDownloadsUpdate(t *testing.T) {
	noCurrentYet(t)
	u := newUpdateMachine(t)
	m, r, signer, web, link, target := u.machine, u.release, u.signer, u.web, u.link, u.target
	updates := func(d *daemon.Deps) { d.Fetcher, d.UpdateKeys = web, u.keys }
	t.Cleanup(m.stop)
	begin := time.Now()
	m.start(updates)
	pending := func() string {
		t.Helper()
		_, s := m.do("status")
		if s.PendingUpdate == nil {
			return ""
		}
		return *s.PendingUpdate
	}
	m.want("up", "OK")
	if v := pending(); v != "" {
		t.Errorf("pending_update %q before the check", v)
	}
	m.want("check-update", "OK")
	m.writes += 5 // antirollback.json, staged/ and three files
	if v := pending(); v != "1.3.0" {
		t.Errorf("pending_update %q", v)
	}
	m.connected(begin)
	m.want("check-update", "OK") // which writes nothing

	staged, err := paths.Staged(roots())
	if err != nil {
		t.Fatal(err)
	}
	for f, want := range map[paths.File][]byte{
		staged.Program: r.Program, staged.Manifest: r.Manifest(), staged.Signature: signer.Sign(r.Manifest()),
	} {
		if got, err := m.fs.ReadFile(f.Path); err != nil || !slices.Equal(got, want) {
			t.Errorf("%s: %q, %v", f.Path, got, err)
		}
	}
	store, err := state.New(m.fs, roots())
	if err != nil {
		t.Fatal(err)
	}
	if a, err := store.AntiRollback(); err != nil || a.HighestRelease != "1.3.0" {
		t.Errorf("antirollback.json %+v, %v", a, err)
	}

	// After a restart it is there again, without a download.
	m.stop()
	requests := len(web.Fetched())
	m.lis = &fake.ControlListener{}
	m.start(updates)
	eventually(t, m.ctx, "the pending update", func() bool { return pending() == "1.3.0" })
	if got, err := m.fs.Readlink(link); err != nil || got != target {
		t.Errorf("current -> %q, %v", got, err)
	}

	all := web.Fetched()
	if len(all) != requests || requests != 5 {
		t.Errorf("%d requests, %d before the restart", len(all), requests)
	}
	for _, req := range all {
		if !strings.HasPrefix(req.URL, "https://github.com/blue126/remotecc-client/releases/") {
			t.Errorf("fetched %s", req.URL)
		}
	}
	if len(web.LeafRequests) != 0 {
		t.Errorf("connected to %q", web.LeafRequests)
	}
}

// countingLock counts how often it is asked for.
type countingLock struct{ calls atomic.Int64 }

func (l *countingLock) Acquire() (func(), error) {
	l.calls.Add(1)
	return func() {}, nil
}

// trial returns the ProcRunner of the trial runs: a trial run of this program
// in this process, as version, on the same Hub, or a crash while crash is set.
func (u *updateMachine) trial(version string, crash *bool) *fake.ProcRunner {
	t, m := u.t, u.machine
	staged, err := paths.Staged(roots())
	if err != nil {
		t.Fatal(err)
	}
	lock, lis := &countingLock{}, &fake.ControlListener{}
	return &fake.ProcRunner{Handler: func(ctx context.Context, cmd port.Cmd) (port.Result, error) {
		if cmd.Path != staged.Program.Path || !slices.Equal(cmd.Args, []string{daemon.TrialRole}) {
			t.Errorf("ran %+v", cmd)
		}
		if len(m.nc.Interfaces) != 0 {
			t.Errorf("still configured: %v", m.nc.Interfaces)
		}
		if *crash {
			return port.Result{ExitCode: 2, Stderr: []byte("panic")}, nil
		}
		devs, _ := m.interfaces()
		before := len(devs)
		writes := len(m.fs.Writes())
		var out bytes.Buffer
		exit := daemon.Trial(ctx, daemon.Deps{
			Version: version, Roots: roots(), Lock: lock, FS: m.fs, Control: lis, Clock: systemClock{},
			NetConfig: m.nc, Resolver: &fake.Resolver{}, OpenTUN: m.open, Bind: m.hub.ClientBind,
		}, func() int { return 4711 }, &out)
		devs, _ = m.interfaces()
		if after := len(devs); after != before+1 {
			t.Errorf("the trial run opened %d interfaces", after-before)
		}
		if n := len(m.fs.Writes()) - writes; n != 0 || lock.calls.Load() != 0 || len(lis.Calls()) != 0 {
			t.Errorf("the trial run: %d writes, %d locks, listener %v", n, lock.calls.Load(), lis.Calls())
		}
		if len(m.nc.Interfaces) != 0 {
			t.Errorf("the trial run left %v", m.nc.Interfaces)
		}
		return port.Result{ExitCode: exit, Stdout: out.Bytes()}, nil
	}}
}

// installed checks the version that current points at, and what versions/
// holds.
func (u *updateMachine) installed(current string, versions ...string) {
	u.t.Helper()
	if got, err := u.fs.Readlink(u.link); err != nil || got != "versions/"+current {
		u.t.Errorf("current -> %q, %v, want %s", got, err, current)
	}
	dir, err := paths.VersionsDir(roots())
	if err != nil {
		u.t.Fatal(err)
	}
	entries, err := u.fs.ReadDir(dir)
	if err != nil {
		u.t.Fatal(err)
	}
	var got []string
	for _, e := range entries {
		got = append(got, e.Name())
	}
	if !slices.Equal(got, versions) {
		u.t.Errorf("versions/ holds %q, want %q", got, versions)
	}
}

// trialFails has apply-update start a new version that crashes. The old
// version connects again, stays the current one and rejects the new one (R6.1
// to R6.3, R6.5). updatesAndReturns has a trial run that passes.
func trialFails(t *testing.T) {
	noCurrentYet(t)
	u := newUpdateMachine(t)
	m := u.machine
	crash := true
	t.Cleanup(m.stop)
	m.start(func(d *daemon.Deps) { d.Fetcher, d.UpdateKeys, d.Procs = u.web, u.keys, u.trial("1.3.0", &crash) })
	m.want("up", "OK")
	m.want("check-update", "OK")
	m.writes += 5 // antirollback.json, staged/ and three files

	m.settle()
	begin := time.Now()
	m.want("apply-update", "UPDATE_TRIAL_FAILED")
	m.writes += 4 // antirollback.json, and three files are removed
	m.connected(begin)
	if _, s := m.do("status"); s.PendingUpdate != nil || s.UpdateProblem != nil {
		t.Errorf("status %+v", s)
	}
	u.wantRejected("1.3.0")
	u.installed("1.2.3", "1.2.3")
}

func (u *updateMachine) antiRollback() state.AntiRollback {
	u.t.Helper()
	store, err := state.New(u.fs, roots())
	if err != nil {
		u.t.Fatal(err)
	}
	a, err := store.AntiRollback()
	if err != nil {
		u.t.Fatal(err)
	}
	return a
}

func (u *updateMachine) wantRejected(want ...string) {
	u.t.Helper()
	if got := u.antiRollback().RejectedReleases; !slices.Equal(got, want) {
		u.t.Errorf("rejected %q, want %q", got, want)
	}
}

func (u *updateMachine) wantFailed(want ...string) {
	u.t.Helper()
	if got := u.antiRollback().FailedReleases; !slices.Equal(got, want) {
		u.t.Errorf("failed %q, want %q", got, want)
	}
}

// restarts waits for the daemon to end so that another version starts, and
// checks what is left of it.
func (m *machine) restarts() {
	m.t.Helper()
	if err := fakehub.Within(m.t, "the restart", func() error { return <-m.result }); err != daemon.ErrRestart {
		m.t.Fatalf("Run: %v", err)
	}
	m.cancel()
	if m.lock.Held() || !m.lis.Closed() || len(m.nc.Interfaces) != 0 || m.nc.Resets != len(m.nets) {
		m.t.Errorf("lock held: %v, listener closed: %v, %d resets of %d interfaces, left %v",
			m.lock.Held(), m.lis.Closed(), m.nc.Resets, len(m.nets), m.nc.Interfaces)
	}
	m.keptToItself()
	m.lis = &fake.ControlListener{}
}

// sessionPort is the port of the client in the UDP session of a workspace.
const sessionPort = 40123

// session goes on with a UDP session between the client and the workspace,
// which knows it by its addresses and ports alone. first has the workspace
// send first, as it does when the client was away for a moment.
func (m *machine) session(payload string, first bool) {
	m.t.Helper()
	at := netip.AddrPortFrom(fakehub.DeviceAddress, sessionPort)
	c, err := m.current().DialUDPAddrPort(at, netip.AddrPortFrom(fakehub.Gateway, fakehub.ServicePort))
	if err != nil {
		m.t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(30 * time.Second))
	hello := "hello " + payload
	if first {
		// Until the Hub has heard from the client over the new keys it sends
		// with the old ones, and the datagram is lost: mosh sends again, too.
		eventually(m.t, m.ctx, "a datagram of the workspace", func() bool {
			if err := m.hub.SendUDP(fakehub.Gateway, at, hello); err != nil {
				m.t.Fatal(err)
			}
			_ = c.SetReadDeadline(time.Now().Add(time.Second))
			buf := make([]byte, 1500)
			n, err := c.Read(buf)
			return err == nil && string(buf[:n]) == hello
		})
		_ = c.SetReadDeadline(time.Now().Add(30 * time.Second))
	}
	if _, err := c.Write([]byte(payload)); err != nil {
		m.t.Fatal(err)
	}
	buf := make([]byte, 1500)
	n, err := c.Read(buf)
	for err == nil && string(buf[:n]) == hello { // a late one
		n, err = c.Read(buf)
	}
	if err != nil || string(buf[:n]) != fakehub.Reply(payload) {
		m.t.Fatalf("read %q, %v", buf[:n], err)
	}
	requests := m.hub.Requests()
	if r := requests[len(requests)-1]; r.From != at || r.Payload != payload {
		m.t.Errorf("the workspace got %+v", r)
	}
}

// fastClock runs faster than the real time by speed.
type fastClock struct {
	begin time.Time
	speed time.Duration
}

func (c fastClock) Now() time.Time { return c.begin.Add(time.Since(c.begin) * c.speed) }
func (c fastClock) NewTimer(d time.Duration) port.Timer {
	return systemTimer{time.NewTimer(d / c.speed)}
}

// updatesAndReturns updates from 1.2.3 to 1.3.0: the one daemon ends and the
// other starts, and a UDP session through the tunnel goes on with the same
// addresses and ports. Then it updates to 1.4.0, which cannot connect after
// its trial run: 1.3.0 is back by itself and says so. As it was the first
// time, 1.4.0 is not rejected, and waits to be installed again (R5.7 to
// R5.10, R6.9, R6.10, R6.13, R6.14).
func updatesAndReturns(t *testing.T) {
	noCurrentYet(t)
	u := newUpdateMachine(t)
	m := u.machine
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute) // it runs four daemons
	t.Cleanup(cancel)
	m.ctx = ctx
	t.Cleanup(func() {
		m.writes = len(m.fs.Writes()) // the test looks at the files
		m.stop()
	})
	start := func(version string, procs *fake.ProcRunner, clock port.Clock) {
		t.Helper()
		m.start(func(d *daemon.Deps) {
			d.Version, d.Clock = version, clock
			d.Fetcher, d.UpdateKeys, d.Procs = u.web, u.keys, procs
		})
	}
	record := func() *state.Switch { return m.storedState().Switch }

	crash := false
	start("1.2.3", u.trial("1.3.0", &crash), systemClock{})
	m.want("up", "OK")
	m.session("before the update", false)
	m.want("check-update", "OK")
	m.settle()
	m.want("apply-update", "OK")
	m.want("check-update", "UPDATE_BUSY")
	m.want("apply-update", "UPDATE_BUSY")
	m.restarts()
	u.installed("1.3.0", "1.2.3", "1.3.0")
	program, err := paths.VersionBinary(roots(), "1.3.0")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := m.fs.ReadFile(program); err != nil || !slices.Equal(got, u.release.Program) {
		t.Errorf("the program is %q, %v", got, err)
	}
	// install, run from there, accepts what the switch has left (R1.15).
	manifest, signature := paths.ReleaseFiles(program)
	read := func(f paths.File, limit int64) []byte {
		t.Helper()
		data, err := m.fs.ReadRegular(f.Path, limit)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	if _, err := update.VerifyProgram(u.keys, read(manifest, update.MaxManifestSize), read(signature, update.MaxSignatureSize),
		"1.3.0", runtime.GOOS, runtime.GOARCH, func(limit int64) ([]byte, error) { return m.fs.ReadRegular(program, limit) }); err != nil {
		t.Errorf("the installed version is not what was signed: %v", err)
	}
	if sw := record(); sw == nil || *sw != (state.Switch{Phase: state.SwitchTrying, From: "1.2.3", To: "1.3.0"}) {
		t.Errorf("record %+v", sw)
	}

	begin := time.Now()
	passing := &fake.ProcRunner{Handler: func(context.Context, port.Cmd) (port.Result, error) {
		return port.Result{Stdout: []byte(`{"trial":1,"version":"1.4.0","code":"OK"}`)}, nil
	}}
	start("1.3.0", passing, systemClock{})
	m.want("up", "OK")
	m.session("after the update", true)
	m.connected(begin)
	eventually(t, m.ctx, "the end of the self-check", func() bool { return record() == nil })
	u.installed("1.3.0", "1.2.3", "1.3.0")

	next := u.release
	next.Version, next.Program = "1.4.0", []byte("a program that cannot connect")
	u.web.Serve(next.Bodies(u.signer))
	eventually(t, m.ctx, "the next update", func() bool { code, _ := m.do("check-update"); return code == "OK" })
	m.settle()
	m.want("apply-update", "OK")
	m.restarts()
	u.installed("1.4.0", "1.2.3", "1.3.0", "1.4.0")

	m.hub.Block(m.hub.Endpoint, true)
	// No commands: the time limits of the control channel are as fast.
	start("1.4.0", passing, fastClock{time.Now(), 20})
	m.restarts()
	m.hub.Block(m.hub.Endpoint, false)
	u.installed("1.3.0", "1.2.3", "1.3.0", "1.4.0")

	begin = time.Now()
	start("1.3.0", passing, systemClock{})
	m.want("up", "OK")
	m.session("after the return", true)
	m.connected(begin)
	if code, s := m.do("status"); code != "OK" || s.PendingUpdate != nil || s.UpdateProblem == nil || *s.UpdateProblem != codes.UpdateRolledBack {
		t.Errorf("status %s, %+v", code, s)
	}
	// Until it has found out who was to blame, this is UPDATE_BUSY.
	eventually(t, m.ctx, "the verdict", func() bool { code, _ := m.do("check-update"); return code == "OK" })
	u.wantRejected()
	u.wantFailed("1.4.0")
	if code, s := m.do("status"); code != "OK" || s.PendingUpdate == nil || *s.PendingUpdate != "1.4.0" || s.UpdateProblem != nil {
		t.Errorf("status %s, %+v", code, s)
	}
}

// updateRefused has check-update refuse what the server gives, for the reason
// want: nothing is kept, and the tunnel stays up.
func updateRefused(want string, spoil func(u *updateMachine)) func(*testing.T) {
	return func(t *testing.T) {
		u := newUpdateMachine(t)
		spoil(u)
		t.Cleanup(u.stop) // which checks that nothing was written
		begin := time.Now()
		u.start(func(d *daemon.Deps) { d.Fetcher, d.UpdateKeys = u.web, u.keys })
		u.want("up", "OK")
		u.want("check-update", want)
		if want == "UPDATE_HASH_MISMATCH" {
			u.writes++ // antirollback.json: the manifest itself is good
		}
		if _, s := u.do("status"); s.PendingUpdate != nil {
			t.Errorf("pending_update %q", *s.PendingUpdate)
		}
		u.connected(begin)
	}
}

func signedByAnother(u *updateMachine) { u.web.Serve(u.release.Bodies(fakerelease.NewSigner(1, 2))) }

func anotherProgram(u *updateMachine) {
	program := bytes.Clone(u.release.Program)
	program[0]++
	u.web.Serve(map[string][]byte{u.release.ProgramURL(): program})
}

func expired(u *updateMachine) {
	r := u.release
	r.Issued, r.Expires = time.Now().Add(-2*time.Hour), time.Now().Add(-time.Hour)
	u.web.Serve(r.Bodies(u.signer))
}
