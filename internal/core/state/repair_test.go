package state

import (
	"regexp"
	"slices"
	"testing"
)

// The administrator repairs antirollback.json by hand, with the commands of the
// handbook, which the public repository does not have. These tests hold its two
// commands to what this package writes and reads.

// highestInFile is what the handbook has sed replace in the file.
var highestInFile = regexp.MustCompile(`"highest_release":"[^"]*"`)

// A forged version is recorded; the real one takes its place, and nothing else
// changes. A line feed at the end, which some versions of sed add, does no harm.
func TestRepairedHighestRelease(t *testing.T) {
	e := installed(t)
	higher := func(string, string) (bool, error) { return true, nil }
	if err := e.s.RaiseHighestRelease("999.0.0", higher); err != nil {
		t.Fatal(err)
	}
	forged := e.raw(e.files.AntiRollback)
	if n := len(highestInFile.FindAllString(forged, -1)); n != 1 {
		t.Fatalf("the pattern is %d times in %s", n, forged)
	}
	e.put(e.files.AntiRollback, highestInFile.ReplaceAllString(forged, `"highest_release":"1.2.3"`)+"\n")
	e.repaired("1.2.3", []string{"1.2.4", "1.3.0-rc.1"}, map[string]string{"demo": "2026-11-20T08:00:00Z", "other": "2026-11-21T08:00:00Z"})
}

// A damaged or missing file is written anew with the four fields, the issue time
// from the device bundle that the administrator keeps.
func TestRebuiltRecord(t *testing.T) {
	const rebuilt = `{"schema_version":1,"highest_release":"1.2.3","rejected_releases":[],"issued_at":{"demo":"2026-11-22T08:00:00Z"}}` + "\n"
	for _, before := range []string{"{", "", absent} {
		t.Run(before, func(t *testing.T) {
			e := installed(t)
			if before == absent {
				e.remove(e.files.AntiRollback)
			} else {
				e.put(e.files.AntiRollback, before)
			}
			e.refused(ErrCorrupt, func() error { return readRecord(e.s) })
			e.refused(ErrCorrupt, func() error { return prepare(e.s) })
			e.put(e.files.AntiRollback, rebuilt)
			e.repaired("1.2.3", []string{}, map[string]string{"demo": "2026-11-22T08:00:00Z"})
		})
	}
	// Without one of the fields it is damaged as before.
	for _, name := range []string{"schema_version", "highest_release", "rejected_releases", "issued_at"} {
		e := installed(t)
		e.put(e.files.AntiRollback, withField(t, rebuilt, name, ""))
		e.refused(ErrCorrupt, func() error { return readRecord(e.s) })
	}
}

// repaired checks what the client reads from the repaired record, and that the
// real next version is installed with the device bundle and raises it.
func (e *env) repaired(highest string, rejected []string, issued map[string]string) {
	e.t.Helper()
	a, err := e.s.AntiRollback()
	if err != nil || a.HighestRelease != highest || !slices.Equal(a.RejectedReleases, rejected) || len(a.IssuedAt) != len(issued) {
		e.t.Fatalf("%+v, %v", a, err)
	}
	for id, at := range issued {
		if a.IssuedAt[id] != at {
			e.t.Errorf("%s was issued at %q, want %q", id, a.IssuedAt[id], at)
		}
	}
	p, err := e.s.PrepareInstall(testBundle(), testState())
	if err != nil {
		e.t.Fatal(err)
	}
	p.RaiseHighestRelease("1.3.0", func(version, recorded string) (bool, error) {
		return version == "1.3.0" && recorded == highest, nil
	})
	if err := p.Commit(); err != nil {
		e.t.Fatal(err)
	}
	e.expectInstalled()
	if a, err := e.s.AntiRollback(); err != nil || a.HighestRelease != "1.3.0" || !slices.Equal(a.RejectedReleases, rejected) {
		e.t.Errorf("after the install: %+v, %v", a, err)
	}
}
