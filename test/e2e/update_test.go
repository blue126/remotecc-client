package e2e

import (
	"bytes"
	"context"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/blue126/remotecc-client/internal/app/daemon"
	"github.com/blue126/remotecc-client/internal/core/paths"
	"github.com/blue126/remotecc-client/internal/core/state"
	"github.com/blue126/remotecc-client/internal/core/trust"
	"github.com/blue126/remotecc-client/internal/port"
	"github.com/blue126/remotecc-client/internal/port/fake"
	"github.com/blue126/remotecc-client/test/e2e/fakehub"
	"github.com/blue126/remotecc-client/test/e2e/fakerelease"
)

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
	key, err := trust.ParsePublicKey(signer.Public())
	if err != nil {
		t.Fatal(err)
	}
	keys, err := trust.NewReleaseKeys(key)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	r := fakerelease.Release{Version: "1.3.0", Issued: now.Add(-time.Hour), Expires: now.Add(time.Hour), Program: []byte("the new program")}
	web := &fake.Fetcher{}
	web.Serve(r.Bodies(signer))

	client := fakehub.NewKey(t)
	m := newMachine(t, fakehub.Options{Client: client.Public})
	m.install(client)
	// The running version, as install leaves it.
	link, target, err := paths.CurrentLink(roots(), "1.2.3")
	if err != nil {
		t.Fatal(err)
	}
	dir, err := paths.VersionDir(roots(), "1.2.3")
	if err != nil {
		t.Fatal(err)
	}
	if err := m.fs.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := m.fs.SymlinkAtomic(target, link); err != nil {
		t.Fatal(err)
	}
	m.writes = len(m.fs.Writes())
	return &updateMachine{machine: m, release: r, signer: signer, keys: keys, web: web, link: link, target: target}
}

// TestDaemonDownloadsUpdate has a new release on the fake Releases server:
// check-update downloads it, status names it, also after a restart, and the
// tunnel stays up. All downloads are from the Releases prefix (AD-18).
func TestDaemonDownloadsUpdate(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no current on Windows")
	}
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

// TestDaemonTriesUpdate has apply-update start the new version, which is a
// trial run of this one in the same process, on the same Hub: once it
// connects, and once it crashes. The old version connects again after both,
// and is still the current one (R5.3, R5.6, R6.1 to R6.3, R6.5).
func TestDaemonTriesUpdate(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no current on Windows")
	}
	u := newUpdateMachine(t)
	m := u.machine
	staged, err := paths.Staged(roots())
	if err != nil {
		t.Fatal(err)
	}
	lock, lis := &countingLock{}, &fake.ControlListener{}
	crash := false
	var before, after int // interfaces around the trial run
	procs := &fake.ProcRunner{Handler: func(ctx context.Context, cmd port.Cmd) (port.Result, error) {
		if cmd.Path != staged.Program.Path || !slices.Equal(cmd.Args, []string{daemon.TrialRole}) {
			t.Errorf("ran %+v", cmd)
		}
		if len(m.nc.Interfaces) != 0 {
			t.Errorf("still configured: %v", m.nc.Interfaces)
		}
		if crash {
			return port.Result{ExitCode: 2, Stderr: []byte("panic")}, nil
		}
		devs, _ := m.interfaces()
		before = len(devs)
		writes := len(m.fs.Writes())
		var out bytes.Buffer
		exit := daemon.Trial(ctx, daemon.Deps{
			Version: "1.3.0", Roots: roots(), Lock: lock, FS: m.fs, Control: lis, Clock: systemClock{},
			NetConfig: m.nc, Resolver: &fake.Resolver{}, OpenTUN: m.open, Bind: m.hub.ClientBind,
		}, func() int { return 4711 }, &out)
		devs, _ = m.interfaces()
		after = len(devs)
		if n := len(m.fs.Writes()) - writes; n != 0 || lock.calls.Load() != 0 || len(lis.Calls()) != 0 {
			t.Errorf("the trial run: %d writes, %d locks, listener %v", n, lock.calls.Load(), lis.Calls())
		}
		if len(m.nc.Interfaces) != 0 {
			t.Errorf("the trial run left %v", m.nc.Interfaces)
		}
		return port.Result{ExitCode: exit, Stdout: out.Bytes()}, nil
	}}
	t.Cleanup(m.stop)
	m.start(func(d *daemon.Deps) { d.Fetcher, d.UpdateKeys, d.Procs = u.web, u.keys, procs })
	m.want("up", "OK")
	m.want("check-update", "OK")
	m.writes += 5 // antirollback.json, staged/ and three files

	unchanged := func() {
		t.Helper()
		if got, err := m.fs.Readlink(u.link); err != nil || got != u.target {
			t.Errorf("current -> %q, %v", got, err)
		}
		versions, err := paths.VersionsDir(roots())
		if err != nil {
			t.Fatal(err)
		}
		if list, err := m.fs.ReadDir(versions); err != nil || len(list) != 1 || list[0].Name() != "1.2.3" {
			t.Errorf("versions/ holds %v, %v", list, err)
		}
	}
	m.settle()
	m.want("apply-update", "OK")
	if after != before+1 {
		t.Errorf("the trial run opened %d interfaces", after-before)
	}
	begin := time.Now()
	m.want("up", "OK")
	m.connected(begin.Add(-time.Minute))
	if _, s := m.do("status"); s.PendingUpdate == nil || *s.PendingUpdate != "1.3.0" {
		t.Errorf("status %+v", s)
	}
	unchanged()

	crash = true
	m.settle()
	begin = time.Now()
	m.want("apply-update", "UPDATE_TRIAL_FAILED")
	m.writes += 4 // antirollback.json, and three files are removed
	m.connected(begin)
	if _, s := m.do("status"); s.PendingUpdate != nil {
		t.Errorf("status %+v", s)
	}
	store, err := state.New(m.fs, roots())
	if err != nil {
		t.Fatal(err)
	}
	if a, err := store.AntiRollback(); err != nil || !slices.Equal(a.RejectedReleases, []string{"1.3.0"}) {
		t.Errorf("antirollback.json %+v, %v", a, err)
	}
	unchanged()
}
