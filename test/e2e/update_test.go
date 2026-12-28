package e2e

import (
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/blue126/remotecc-client/internal/app/daemon"
	"github.com/blue126/remotecc-client/internal/core/paths"
	"github.com/blue126/remotecc-client/internal/core/state"
	"github.com/blue126/remotecc-client/internal/core/trust"
	"github.com/blue126/remotecc-client/internal/port/fake"
	"github.com/blue126/remotecc-client/test/e2e/fakehub"
	"github.com/blue126/remotecc-client/test/e2e/fakerelease"
)

// TestDaemonDownloadsUpdate has a new release on the fake Releases server:
// check-update downloads it, status names it, also after a restart, and the
// tunnel stays up. All downloads are from the Releases prefix (AD-18).
func TestDaemonDownloadsUpdate(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no current on Windows")
	}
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
	updates := func(d *daemon.Deps) { d.Fetcher, d.UpdateKeys = web, keys }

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
