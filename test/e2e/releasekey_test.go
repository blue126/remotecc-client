package e2e

import (
	"regexp"
	"testing"

	"github.com/blue126/remotecc-client/internal/app/daemon"
	"github.com/blue126/remotecc-client/internal/core/codes"
	"github.com/blue126/remotecc-client/internal/core/paths"
	"github.com/blue126/remotecc-client/internal/core/state"
	"github.com/blue126/remotecc-client/internal/port/fake"
	"github.com/blue126/remotecc-client/test/e2e/fakehub"
	"github.com/blue126/remotecc-client/test/e2e/fakerelease"
)

// latest makes the daemon that install starts look for updates at the fake
// Releases server that it returns. The daemon is the version that is installed,
// with its key.
func (c *computer) latest() *fake.Fetcher {
	web := &fake.Fetcher{}
	c.svc.daemon = func(d *daemon.Deps) {
		d.Version, d.UpdateKeys, d.Fetcher = c.deps.Version, c.deps.UpdateKeys, web
	}
	return web
}

// runs checks which version runs, which update it has downloaded ("" for none)
// and which is the highest one recorded on this computer.
func (c *computer) runs(version, pending, highest string) {
	c.t.Helper()
	code, s := c.do("status")
	got := ""
	if s.PendingUpdate != nil {
		got = *s.PendingUpdate
	}
	if code != "OK" || s.Version != version || got != pending {
		c.t.Errorf("status %s, version %q with the update %q, want %q with %q", code, s.Version, got, version, pending)
	}
	if a := c.record(); a.HighestRelease != highest {
		c.t.Errorf("the highest version is %q, want %q", a.HighestRelease, highest)
	}
}

// checks has the daemon look for an update, once it has read what is there from
// before its start.
func (c *computer) checks(want string) {
	c.t.Helper()
	var got string
	eventually(c.t, c.ctx, "the check for updates", func() bool { got, _ = c.do("check-update"); return got != "UPDATE_BUSY" })
	if got != want {
		c.t.Fatalf("check-update: %s, want %s", got, want)
	}
}

func (c *computer) record() state.AntiRollback {
	c.t.Helper()
	store, err := state.New(c.fs, roots())
	must(c.t, err)
	a, err := store.AntiRollback()
	must(c.t, err)
	return a
}

// releaseKeyChange replaces the release key after it was stolen. A client with
// the old key refuses the versions of the new one and stays as it is, with the
// forged update that it has downloaded. Running the install command again brings
// the new key, removes that update and does not lower the highest version (R9.17,
// R9.18).
func releaseKeyChange(t *testing.T) {
	before, after := fakerelease.NewSigner(1, 1), fakerelease.NewSigner(2, 2)
	c := newComputer(t, fakehub.Options{})
	web := c.latest()
	c.install(codes.Installed)
	c.runs("1.2.3", "", "1.2.3")

	web.Serve(release("1.3.0").Bodies(before)) // by whoever has the key
	c.checks("OK")
	c.runs("1.2.3", "1.3.0", "1.3.0")

	next := release("1.4.0")
	web.Serve(next.Bodies(after))
	for range 2 {
		c.checks("UPDATE_SIGNATURE_INVALID")
		c.runs("1.2.3", "1.3.0", "1.3.0")
	}

	c.downloaded(next, after)
	c.install(codes.Installed)
	eventually(t, c.ctx, "the end of the forged update", func() bool { _, s := c.do("status"); return s.PendingUpdate == nil })
	c.runs("1.4.0", "", "1.4.0")
	c.checks("OK")
	c.runs("1.4.0", "", "1.4.0")

	// The old key is good for nothing any more, and the new one for updates.
	web.Serve(release("1.5.0").Bodies(before))
	c.checks("UPDATE_SIGNATURE_INVALID")
	c.runs("1.4.0", "", "1.4.0")
	web.Serve(release("1.5.0").Bodies(after))
	c.checks("OK")
	c.runs("1.4.0", "1.5.0", "1.5.0")
}

// recordRepaired repairs antirollback.json by hand, as the administrator has the
// employee do it: with the daemon stopped, a forged high version is replaced by
// the real one, or a file that is damaged or gone is written anew. The downloaded
// update is removed each time. Then the real version can be installed, and an
// older one still cannot.
func recordRepaired(t *testing.T) {
	c := newComputer(t, fakehub.Options{})
	web := c.latest()
	key := fakerelease.NewSigner(1, 1)
	c.install(codes.Installed)
	files, err := paths.StateFiles(roots())
	must(t, err)
	staged, err := paths.Staged(roots())
	must(t, err)
	file := files.AntiRollback
	// repair stops the daemon, writes the file and starts the daemon again.
	repair := func(content string) {
		t.Helper()
		must(t, c.svc.Stop())
		must(t, c.fs.WriteFileAtomic(file.Path, []byte(content), 0o600))
		for _, f := range []paths.File{staged.Signature, staged.Manifest, staged.Program} {
			if _, err := c.fs.Lstat(f.Path); err == nil {
				must(t, c.fs.Remove(f.Path))
			}
		}
		must(t, c.svc.Start())
	}

	web.Serve(release("999.0.0").Bodies(key))
	c.checks("OK")
	c.runs("1.2.3", "999.0.0", "999.0.0")
	c.downloaded(release("1.3.0"), key)
	c.install(codes.InstallDowngradeRejected)

	forged, err := c.fs.ReadFile(file.Path)
	must(t, err)
	// With sed, some versions of which end the line.
	repair(regexp.MustCompile(`"highest_release":"[^"]*"`).ReplaceAllString(string(forged), `"highest_release":"1.2.3"`) + "\n")
	if a := c.record(); a.HighestRelease != "1.2.3" || a.IssuedAt[c.bundle.DeviceID] == "" {
		t.Errorf("the repaired record is %+v", a)
	}
	c.install(codes.Installed)
	c.runs("1.3.0", "", "1.3.0")

	issued := c.bundle.IssuedAt.UTC().Format("2006-01-02T15:04:05Z")
	for name, spoil := range map[string]func(){
		"damaged": func() { must(t, c.fs.WriteFileAtomic(file.Path, []byte("{"), 0o600)) },
		"gone":    func() { must(t, c.fs.Remove(file.Path)) },
	} {
		web.Serve(release("999.0.0").Bodies(key))
		c.checks("OK")
		c.runs("1.3.0", "999.0.0", "999.0.0")
		web.Serve(release("1.3.0").Bodies(key)) // the forged one is withdrawn
		spoil()
		c.checks("INTERNAL_ERROR")
		c.install(codes.InternalError)
		repair(`{"schema_version":1,"highest_release":"1.3.0","rejected_releases":[],"issued_at":{"` + c.bundle.DeviceID + `":"` + issued + "\"}}\n")
		c.checks("OK")
		c.runs("1.3.0", "", "1.3.0")
		c.downloaded(release("1.2.9"), key)
		c.install(codes.InstallDowngradeRejected)
		c.downloaded(release("1.3.0"), key)
		c.install(codes.Installed)
		if a := c.record(); a.HighestRelease != "1.3.0" || a.IssuedAt[c.bundle.DeviceID] != issued {
			t.Errorf("%s: the record is %+v", name, a)
		}
	}
}

// withdrawn takes back a bad release that this computer has downloaded: the
// newest one is the release before it again, or one without a manifest. The bad
// one stays ready to be installed until a higher version is there (R11.6).
func withdrawn(t *testing.T) {
	key := fakerelease.NewSigner(1, 1)
	c := newComputer(t, fakehub.Options{})
	web := c.latest()
	c.install(codes.Installed)

	web.Serve(release("1.3.0").Bodies(key))
	c.checks("OK")
	c.runs("1.2.3", "1.3.0", "1.3.0")

	web.Serve(release("1.2.3").Bodies(key))
	c.checks("UPDATE_DOWNGRADE_REJECTED")
	c.runs("1.2.3", "1.3.0", "1.3.0")
	// The install command gives the running version, which may be installed again.
	c.install(codes.Installed)
	c.checks("UPDATE_DOWNGRADE_REJECTED")
	c.runs("1.2.3", "1.3.0", "1.3.0")

	web = c.latest() // it has no files, as before the first manifest
	must(t, c.svc.Stop())
	must(t, c.svc.Start())
	c.checks("UPDATE_FETCH_FAILED")
	c.runs("1.2.3", "1.3.0", "1.3.0")

	web.Serve(release("1.3.1").Bodies(key))
	c.checks("OK")
	c.runs("1.2.3", "1.3.1", "1.3.1")
	// Where the update does not work, the install command brings the version.
	c.downloaded(release("1.3.1"), key)
	c.install(codes.Installed)
	c.runs("1.3.1", "", "1.3.1")
}
