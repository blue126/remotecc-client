package update

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"maps"
	"path"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/blue126/remotecc-client/internal/core/codes"
	"github.com/blue126/remotecc-client/internal/core/paths"
	"github.com/blue126/remotecc-client/internal/core/state"
	"github.com/blue126/remotecc-client/internal/port"
	"github.com/blue126/remotecc-client/internal/port/fake"
	"github.com/blue126/remotecc-client/test/e2e/fakerelease"
)

var (
	errInjected = errors.New("injected")
	begin       = at("2027-01-01T00:00:00Z")
)

// bench is an Updater of version 1.2.3 with everything it depends on.
type bench struct {
	t      *testing.T
	fs     *fake.PrivFS
	web    *fake.Fetcher
	clock  *fake.Clock
	signer signer
	roots  paths.Roots
	files  paths.StagedSet
	record paths.File
	cfg    Config
	u      *Updater
	seen   int // requests that were looked at
}

func newBench(t *testing.T) *bench {
	t.Helper()
	b := &bench{
		t: t, fs: fake.NewPrivFS(), web: &fake.Fetcher{}, clock: fake.NewClock(begin), signer: newSigner(1, 1),
		roots: testRoots(),
	}
	var err error
	if b.files, err = paths.Staged(b.roots); err != nil {
		t.Fatal(err)
	}
	files, err := paths.StateFiles(b.roots)
	if err != nil {
		t.Fatal(err)
	}
	b.record = files.AntiRollback
	for _, dir := range []string{b.roots.Program, b.roots.Data} {
		if err := b.fs.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	b.setRecord("1.2.3")
	store, err := state.New(b.fs, b.roots)
	if err != nil {
		t.Fatal(err)
	}
	b.cfg = Config{
		Current: "1.2.3", OS: "darwin", Arch: "arm64", Roots: b.roots, Keys: b.signer.keys(t),
		Store: store, FS: b.fs, Fetcher: b.web, Clock: b.clock,
	}
	b.restart("")
	return b
}

// restart makes a new Updater, whose Load has to end with want.
func (b *bench) restart(want codes.Code) {
	b.t.Helper()
	u, err := NewUpdater(b.cfg)
	if err != nil {
		b.t.Fatal(err)
	}
	b.u = u
	if got := codeOf(b.t, u.Load()); got != want {
		b.t.Errorf("Load: %q, want %q", got, want)
	}
}

func (b *bench) put(f paths.File, data string) {
	b.t.Helper()
	if err := b.fs.WriteFileAtomic(f.Path, []byte(data), f.Mode); err != nil {
		b.t.Fatal(err)
	}
}

func (b *bench) setRecord(highest string, rejected ...string) {
	b.t.Helper()
	list := "[]"
	if len(rejected) > 0 {
		list = `["` + strings.Join(rejected, `","`) + `"]`
	}
	b.put(b.record, `{ "later":[1.0], "schema_version":1,"highest_release":"`+highest+`","rejected_releases":`+list+`,"issued_at":{}}`)
}

func (b *bench) raw(p string) string {
	b.t.Helper()
	data, err := b.fs.ReadFile(p)
	if err != nil {
		b.t.Fatal(err)
	}
	return string(data)
}

func (b *bench) wantHighest(want string) {
	b.t.Helper()
	if a, err := b.cfg.Store.AntiRollback(); err != nil || a.HighestRelease != want {
		b.t.Errorf("highest %q, %v, want %q", a.HighestRelease, err, want)
	}
}

func release(version string) fakerelease.Release {
	return fakerelease.Release{
		Version: version, Issued: begin.Add(-time.Hour), Expires: begin.Add(180 * 24 * time.Hour),
		OS: "darwin", Arch: "arm64", Program: []byte("program " + version),
	}
}

func (b *bench) publish(r fakerelease.Release) { b.web.Serve(r.Bodies(b.signer.Signer)) }

func (b *bench) check(want codes.Code) {
	b.t.Helper()
	if got := codeOf(b.t, b.u.Check(b.t.Context())); got != want {
		b.t.Errorf("Check: %q, want %q", got, want)
	}
}

// wantFetched checks the URLs of the requests since the last call.
func (b *bench) wantFetched(want ...string) {
	b.t.Helper()
	all := b.web.Fetched()
	var got []string
	for _, r := range all[b.seen:] {
		got = append(got, r.URL)
	}
	b.seen = len(all)
	if !slices.Equal(got, want) {
		b.t.Errorf("fetched %q\nwant %q", got, want)
	}
}

var metaURLs = []string{fakerelease.ManifestURL, fakerelease.SignatureURL}

func all(r fakerelease.Release) []string { return append(slices.Clone(metaURLs), r.ProgramURL()) }

// wantStaged checks that r is pending and is all there is in staged/.
func (b *bench) wantStaged(r fakerelease.Release) {
	b.t.Helper()
	if got := b.u.Pending(); got != r.Version {
		b.t.Errorf("pending %q, want %q", got, r.Version)
	}
	manifest := r.Manifest()
	want := map[string]string{
		b.files.Program.Path: string(r.Program), b.files.Manifest.Path: string(manifest),
		b.files.Signature.Path: string(b.signer.sign(manifest)),
	}
	got := map[string]string{}
	for _, p := range b.staged() {
		got[p] = b.raw(p)
	}
	if !maps.Equal(got, want) {
		b.t.Errorf("staged/ holds %q\nwant %q", got, want)
	}
	for _, f := range []paths.File{b.files.Program, b.files.Manifest, b.files.Signature} {
		if info, err := b.fs.Lstat(f.Path); err != nil || info.Mode() != f.Mode {
			b.t.Errorf("%s: %v, %v", f.Path, info, err)
		}
		if uid, _, err := b.fs.Owner(f.Path); err != nil || uid != 0 {
			b.t.Errorf("%s: owner %d, %v", f.Path, uid, err)
		}
	}
}

// staged returns the paths of what is in staged/.
func (b *bench) staged() []string {
	b.t.Helper()
	entries, err := b.fs.ReadDir(b.files.Dir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		b.t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		out = append(out, b.files.Entry(e.Name()))
	}
	return out
}

func (b *bench) wantNothing() {
	b.t.Helper()
	if v, left := b.u.Pending(), b.staged(); v != "" || len(left) != 0 {
		b.t.Errorf("pending %q, left %q", v, left)
	}
}

// R4.4 and R4.14: the three requests, and what is in staged/ afterwards.
func TestCheckDownloads(t *testing.T) {
	b := newBench(t)
	r := release("1.3.0")
	b.publish(r)
	b.check("")
	b.wantFetched(
		"https://github.com/blue126/remotecc-client/releases/latest/download/remotecc-release.json",
		"https://github.com/blue126/remotecc-client/releases/latest/download/remotecc-release.json.minisig",
		"https://github.com/blue126/remotecc-client/releases/download/v1.3.0/remotecc_darwin_arm64",
	)
	for i, limit := range []int64{64 << 10, 4 << 10, int64(len(r.Program))} {
		req := b.web.Fetched()[i]
		if req.MaxBytes != limit || !slices.Equal(req.RedirectHosts, []string{"github.com", ".githubusercontent.com"}) {
			t.Errorf("%+v, want at most %d bytes", req, limit)
		}
	}
	b.wantStaged(r)
	b.wantHighest("1.3.0")
	if !strings.Contains(b.raw(b.record.Path), `"later":[1.0]`) {
		t.Error("an unknown field of the record is lost")
	}
	// The signature comes last.
	var written []string
	for _, w := range b.fs.Writes() {
		if w.Op == "WriteFileAtomic" && w.Path != b.record.Path {
			written = append(written, w.Path)
		}
	}
	if !slices.Equal(written, []string{b.files.Program.Path, b.files.Manifest.Path, b.files.Signature.Path}) {
		t.Errorf("written: %q", written)
	}
	// No timer is left.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := b.clock.BlockUntil(ctx, 1); err == nil {
		t.Error("a timer is left")
	}
}

func TestAssetNames(t *testing.T) {
	files, err := paths.Staged(paths.Roots{Program: "/p", Data: "/d"})
	if runtime.GOOS == "windows" {
		files, err = paths.Staged(paths.Roots{Program: `C:\p`, Data: `D:\d`})
	}
	base := func(p string) string { return path.Base(strings.ReplaceAll(p, `\`, "/")) }
	if err != nil || base(files.Manifest.Path) != ManifestAsset || base(files.Signature.Path) != SignatureAsset {
		t.Errorf("%+v, %v", files, err)
	}
	u := &Updater{cfg: Config{OS: "windows", Arch: "amd64"}}
	if got := u.asset(); got != "remotecc_windows_amd64.exe" {
		t.Errorf("asset %s", got)
	}
}

// R4.6: the manifest or its signature cannot be had.
func TestCheckFetchFails(t *testing.T) {
	big := func(n int) []byte { return bytes.Repeat([]byte(" "), n) }
	for name, tc := range map[string]struct {
		bodies map[string][]byte
		urls   []string
	}{
		"no manifest":         {map[string][]byte{fakerelease.ManifestURL: nil}, metaURLs[:1]},
		"no signature":        {map[string][]byte{fakerelease.SignatureURL: nil}, metaURLs},
		"manifest too large":  {map[string][]byte{fakerelease.ManifestURL: big(64<<10 + 1)}, metaURLs[:1]},
		"signature too large": {map[string][]byte{fakerelease.SignatureURL: big(4<<10 + 1)}, metaURLs},
		"no program":          {map[string][]byte{release("1.3.0").ProgramURL(): nil}, all(release("1.3.0"))},
	} {
		t.Run(name, func(t *testing.T) {
			b := newBench(t)
			b.publish(release("1.3.0"))
			b.web.Serve(tc.bodies)
			b.check(codes.UpdateFetchFailed)
			b.wantFetched(tc.urls...)
			b.wantNothing()
		})
	}
	// At the limit, it is up to the next check.
	b := newBench(t)
	b.publish(release("1.3.0"))
	b.web.Serve(map[string][]byte{fakerelease.ManifestURL: big(64 << 10), fakerelease.SignatureURL: big(4 << 10)})
	b.check(codes.UpdateSignatureInvalid)
}

// Each download has its own time limit, by the clock of the port.
func TestCheckTimeouts(t *testing.T) {
	r := release("1.3.0")
	for url, limit := range map[string]time.Duration{
		fakerelease.ManifestURL: time.Minute, fakerelease.SignatureURL: time.Minute, r.ProgramURL(): 30 * time.Minute,
	} {
		b := newBench(t)
		b.publish(r)
		held := make(chan struct{})
		b.web.OnFetch = func(ctx context.Context, req port.Request) error {
			if req.URL != url {
				return nil
			}
			close(held)
			<-ctx.Done()
			return ctx.Err()
		}
		result := make(chan error, 1)
		go func() { result <- b.u.Check(t.Context()) }()
		<-held
		b.clock.Advance(limit - 1)
		select {
		case err := <-result:
			t.Fatalf("%s: %v too early", url, err)
		case <-time.After(20 * time.Millisecond):
		}
		b.clock.Advance(1)
		err := <-result
		if codeOf(t, err) != codes.UpdateFetchFailed || !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("%s: %v", url, err)
		}
		b.wantNothing()
	}
}

// A check ends with its context, and leaves nothing.
func TestCheckIsCancelled(t *testing.T) {
	b := newBench(t)
	r := release("1.3.0")
	b.publish(r)
	ctx, cancel := context.WithCancel(t.Context())
	b.web.OnFetch = func(ctx context.Context, req port.Request) error {
		if req.URL == r.ProgramURL() {
			cancel()
			<-ctx.Done()
			return ctx.Err()
		}
		return nil
	}
	if err := b.u.Check(ctx); codeOf(t, err) != codes.UpdateFetchFailed || !errors.Is(err, context.Canceled) {
		t.Error(err)
	}
	b.wantNothing()
	b.web.OnFetch = nil
	b.check("") // not busy any more
	b.wantStaged(r)
}

// R4.7, R4.9 and R4.16.
func TestCheckWrongProgram(t *testing.T) {
	r := release("1.3.0")
	changed := bytes.Clone(r.Program)
	changed[3] ^= 1
	for name, tc := range map[string]struct {
		body []byte
		want codes.Code
	}{
		"one byte more":    {append(bytes.Clone(r.Program), 'x'), codes.UpdateTooLarge},
		"one byte less":    {r.Program[1:], codes.UpdateHashMismatch},
		"empty":            {[]byte{}, codes.UpdateHashMismatch},
		"one byte changed": {changed, codes.UpdateHashMismatch},
	} {
		b := newBench(t)
		b.publish(r)
		b.web.Serve(map[string][]byte{r.ProgramURL(): tc.body})
		b.check(tc.want)
		b.wantFetched(all(r)...)
		if b.wantNothing(); t.Failed() {
			t.Fatal(name)
		}
		b.wantHighest("1.3.0")
	}
}

// R4.8 and R4.13: nothing changes, and the program is not downloaded.
func TestCheckBadManifest(t *testing.T) {
	good := release("1.3.0")
	expired := good
	expired.Expires = begin.Add(-time.Second)
	bad := []byte(strings.Replace(string(good.Manifest()), "1.3.0", "1.3", 1))
	other := newSigner(1, 2)
	for name, tc := range map[string]struct {
		edit   func(b *bench)
		record string // "" for a valid one
		want   codes.Code
	}{
		"signature": {func(b *bench) { b.web.Serve(good.Bodies(other.Signer)) }, "", codes.UpdateSignatureInvalid},
		"content": {func(b *bench) {
			b.web.Serve(map[string][]byte{fakerelease.ManifestURL: bad, fakerelease.SignatureURL: b.signer.sign(bad)})
		}, "", codes.UpdateManifestInvalid},
		"expired": {func(b *bench) { b.publish(expired) }, "", codes.UpdateManifestExpired},
		// The first failure counts, not the one of the record.
		"expired and a corrupt record":   {func(b *bench) { b.publish(expired) }, "{", codes.UpdateManifestExpired},
		"signature and a corrupt record": {func(b *bench) { b.web.Serve(good.Bodies(other.Signer)) }, "{", codes.UpdateSignatureInvalid},
	} {
		t.Run(name, func(t *testing.T) {
			b := newBench(t)
			tc.edit(b)
			if tc.record != "" {
				b.put(b.record, tc.record)
			}
			before, writes := b.raw(b.record.Path), len(b.fs.Writes())
			b.check(tc.want)
			b.wantFetched(metaURLs...)
			if b.raw(b.record.Path) != before || len(b.fs.Writes()) != writes {
				t.Error("something was written")
			}
			b.wantNothing()
		})
	}
}

// R4.12: the record grows only, also with a downgrade.
func TestCheckRecordsHighest(t *testing.T) {
	for name, tc := range map[string]struct {
		highest, version, want string
		code                   codes.Code
	}{
		"none":                    {"", "1.3.0", "1.3.0", ""},
		"lower":                   {"1.2.9", "1.10.0", "1.10.0", ""},
		"the same":                {"1.3.0", "1.3.0", "1.3.0", ""},
		"higher":                  {"1.4.0", "1.3.0", "1.4.0", codes.UpdateDowngradeRejected},
		"below current":           {"1.2.3", "1.2.2", "1.2.3", codes.UpdateDowngradeRejected},
		"below current, and none": {"", "1.2.2", "1.2.2", codes.UpdateDowngradeRejected},
		"unreadable":              {"x", "1.3.0", "x", codes.InternalError},
	} {
		b := newBench(t)
		b.setRecord(tc.highest)
		before := b.raw(b.record.Path)
		b.publish(release(tc.version))
		b.check(tc.code)
		b.wantHighest(tc.want)
		if (b.raw(b.record.Path) != before) != (tc.highest != tc.want) {
			t.Errorf("%s: record %s\nwas %s", name, b.raw(b.record.Path), before)
		}
		if tc.code == "" {
			b.wantStaged(release(tc.version))
		} else {
			b.wantFetched(metaURLs...)
			b.wantNothing()
		}
		if t.Failed() {
			t.Fatal(name)
		}
	}
}

// R4.10 and R4.11.
func TestCheckNotNeeded(t *testing.T) {
	platform := release("1.3.0")
	platform.OS = "plan9"
	arch := release("1.3.0")
	arch.Arch = "amd64"
	for name, tc := range map[string]struct {
		r        fakerelease.Release
		rejected []string
	}{
		"running already":  {release("1.2.3"), nil},
		"another system":   {platform, nil},
		"another computer": {arch, nil},
		"rejected":         {release("1.3.0"), []string{"1.2.9", "1.3.0"}},
	} {
		b := newBench(t)
		b.setRecord("1.2.3", tc.rejected...)
		b.publish(tc.r)
		b.check("")
		b.wantFetched(metaURLs...)
		b.wantNothing()
		b.wantHighest(tc.r.Version)
		if t.Failed() {
			t.Fatal(name)
		}
	}
	b := newBench(t)
	b.setRecord("1.2.3", "1.3.0", "x")
	b.publish(release("1.3.1"))
	b.check("")
	b.wantStaged(release("1.3.1"))
}

func TestCheckRecordFails(t *testing.T) {
	for name, edit := range map[string]func(b *bench){
		"corrupt":    func(b *bench) { b.put(b.record, "{") },
		"newer":      func(b *bench) { b.put(b.record, strings.Replace(b.raw(b.record.Path), `n":1`, `n":2`, 1)) },
		"unreadable": func(b *bench) { b.fs.FailRead(b.record.Path, fs.ErrPermission) },
		"unwritable": func(b *bench) { b.fs.FailWrite(b.record.Path, fs.ErrPermission, false) },
		"uncertain":  func(b *bench) { b.fs.FailWrite(b.record.Path, fs.ErrPermission, true) },
	} {
		b := newBench(t)
		edit(b)
		b.publish(release("1.3.0"))
		b.check(codes.InternalError)
		b.wantFetched(metaURLs...)
		b.wantNothing()
		if t.Failed() {
			t.Fatal(name)
		}
	}
}

// R4.17: a record that was written in spite of the error counts as well.
func TestCheckRecordFailsWithPending(t *testing.T) {
	for _, replaced := range []bool{false, true} {
		b := newBench(t)
		b.publish(release("1.3.0"))
		b.check("")
		b.fs.FailWrite(b.record.Path, fs.ErrPermission, replaced)
		b.publish(release("1.4.0"))
		b.check(codes.InternalError)
		if replaced {
			b.wantNothing()
		} else {
			b.wantStaged(release("1.3.0"))
		}
	}
}

// R4.14 to R4.18: one after the other.
func TestPending(t *testing.T) {
	b := newBench(t)
	first, second := release("1.3.0"), release("1.4.0")
	b.publish(first)
	b.check("")
	b.wantStaged(first)
	b.wantFetched(all(first)...)

	writes := len(b.fs.Writes())
	b.check("")
	b.wantFetched(metaURLs...) // not the program
	b.wantStaged(first)

	b.web.Serve(map[string][]byte{fakerelease.ManifestURL: nil})
	b.check(codes.UpdateFetchFailed)
	b.wantStaged(first)
	b.wantFetched(metaURLs[:1]...)

	// A lower one, and one that is not for this platform, but of the same
	// version.
	b.publish(release("1.2.9"))
	b.check(codes.UpdateDowngradeRejected)
	b.wantStaged(first)
	b.wantFetched(metaURLs...)
	if n := len(b.fs.Writes()); n != writes {
		t.Errorf("%d writes", n-writes)
	}

	// The old one goes before the download of the new one begins.
	b.publish(second)
	b.web.Serve(map[string][]byte{second.ProgramURL(): nil})
	b.web.OnFetch = func(_ context.Context, req port.Request) error {
		if req.URL == second.ProgramURL() {
			b.wantNothing()
		}
		return nil
	}
	b.check(codes.UpdateFetchFailed)
	b.wantNothing()
	b.wantFetched(all(second)...)

	b.publish(second)
	b.check("")
	b.wantStaged(second)
}

// R4.17: a higher version that is not for this computer replaces the pending
// one with nothing.
func TestPendingSuperseded(t *testing.T) {
	b := newBench(t)
	b.publish(release("1.3.0"))
	b.check("")
	r := release("1.4.0")
	r.OS = "plan9"
	b.publish(r)
	b.check("")
	b.wantNothing()
}

func TestRenewal(t *testing.T) {
	old := release("1.3.0")
	renewed := old
	renewed.Issued, renewed.Expires = old.Issued.Add(time.Minute), old.Expires.Add(time.Hour)
	staged := func() *bench {
		b := newBench(t)
		b.publish(old)
		b.check("")
		b.wantFetched(all(old)...)
		b.publish(renewed)
		return b
	}
	b := staged()
	b.check("")
	b.wantFetched(metaURLs...)
	b.wantStaged(renewed)
	b.restart("")
	b.wantStaged(renewed)

	// The old manifest, sent again, does not come back.
	b.publish(old)
	b.check("")
	b.wantStaged(renewed)

	// Another program of the same version is not a renewal.
	other := renewed
	other.Issued, other.Program = renewed.Issued.Add(time.Minute), []byte("another")
	b.publish(other)
	b.seen = len(b.web.Fetched())
	b.check("")
	b.wantFetched(metaURLs...)
	b.wantStaged(renewed)

	for _, f := range []paths.File{b.files.Manifest, b.files.Signature} {
		for _, replaced := range []bool{false, true} {
			b := staged()
			b.fs.FailWrite(f.Path, fs.ErrPermission, replaced)
			b.check(codes.InternalError)
			b.wantNothing()
		}
	}
}

// R4.16: whichever file cannot be written, none is left.
func TestStagingFails(t *testing.T) {
	r := release("1.3.0")
	files := newBench(t).files
	for _, f := range []paths.File{files.Program, files.Manifest, files.Signature} {
		for _, replaced := range []bool{false, true} {
			b := newBench(t)
			b.publish(r)
			b.fs.FailWrite(f.Path, fs.ErrPermission, replaced)
			err := b.u.Check(t.Context())
			if codeOf(t, err) != codes.InternalError || !errors.Is(err, fs.ErrPermission) {
				t.Errorf("%s: %v", f.Path, err)
			}
			b.wantNothing()
			b.fs.FailWrite(f.Path, nil, false)
			b.check("")
			b.wantStaged(r)
		}
	}
}

func TestBusy(t *testing.T) {
	b := newBench(t)
	r := release("1.3.0")
	b.publish(r)
	u, err := NewUpdater(b.cfg)
	if err != nil {
		t.Fatal(err)
	}
	b.u = u
	b.check(codes.UpdateBusy) // before Load
	b.wantFetched()
	if err := u.Load(); err != nil {
		t.Fatal(err)
	}

	held, resume := make(chan struct{}), make(chan struct{})
	b.web.OnFetch = func(_ context.Context, req port.Request) error {
		if req.URL == r.ProgramURL() {
			close(held)
			<-resume
		}
		return nil
	}
	result := make(chan error, 1)
	go func() { result <- u.Check(t.Context()) }()
	<-held
	b.wantFetched(all(r)...)
	b.check(codes.UpdateBusy)
	b.wantFetched()
	if v := u.Pending(); v != "" {
		t.Errorf("pending %q during the download", v)
	}
	close(resume)
	if err := <-result; err != nil {
		t.Error(err)
	}
	b.wantStaged(r)
}

// R4.19.
func TestLoad(t *testing.T) {
	r := release("1.3.0")
	for name, tc := range map[string]struct {
		edit  func(b *bench)
		want  codes.Code
		cause error
	}{
		"complete":      {func(b *bench) {}, "", nil},
		"extra file":    {func(b *bench) { b.put(paths.File{Path: b.files.Entry(".tmp-1"), Mode: 0o600}, "x") }, "", nil},
		"newer record":  {func(b *bench) { b.put(b.record, strings.Replace(b.raw(b.record.Path), `n":1`, `n":2`, 1)) }, "", nil},
		"at its expiry": {func(b *bench) { b.clock.Advance(r.Expires.Sub(begin)) }, "", nil},

		"no program":        {func(b *bench) { _ = b.fs.Remove(b.files.Program.Path) }, codes.UpdateHashMismatch, fs.ErrNotExist},
		"no manifest":       {func(b *bench) { _ = b.fs.Remove(b.files.Manifest.Path) }, codes.UpdateHashMismatch, fs.ErrNotExist},
		"no signature":      {func(b *bench) { _ = b.fs.Remove(b.files.Signature.Path) }, codes.UpdateHashMismatch, fs.ErrNotExist},
		"program changed":   {func(b *bench) { b.put(b.files.Program, "Program 1.3.0") }, codes.UpdateHashMismatch, nil},
		"program longer":    {func(b *bench) { b.put(b.files.Program, "program 1.3.0 ") }, codes.UpdateHashMismatch, nil},
		"program shorter":   {func(b *bench) { b.put(b.files.Program, "program 1.3.") }, codes.UpdateHashMismatch, nil},
		"manifest changed":  {func(b *bench) { b.put(b.files.Manifest, b.raw(b.files.Manifest.Path)+" ") }, codes.UpdateSignatureInvalid, nil},
		"expired":           {func(b *bench) { b.clock.Advance(r.Expires.Sub(begin) + 1) }, codes.UpdateManifestExpired, nil},
		"running already":   {func(b *bench) { b.cfg.Current = "1.3.0" }, codes.UpdateDowngradeRejected, ErrNotNeeded},
		"lower than this":   {func(b *bench) { b.cfg.Current = "1.3.1" }, codes.UpdateDowngradeRejected, nil},
		"lower than seen":   {func(b *bench) { b.setRecord("1.3.1") }, codes.UpdateDowngradeRejected, nil},
		"rejected":          {func(b *bench) { b.setRecord("1.3.0", "1.3.0") }, codes.UpdateDowngradeRejected, ErrNotNeeded},
		"corrupt record":    {func(b *bench) { b.put(b.record, "{") }, codes.InternalError, state.ErrCorrupt},
		"unreadable record": {func(b *bench) { b.fs.FailRead(b.record.Path, errInjected) }, codes.InternalError, errInjected},
		"link": {func(b *bench) {
			_ = b.fs.Remove(b.files.Program.Path)
			if err := b.fs.Symlink("/x", b.files.Program.Path); err != nil {
				b.t.Fatal(err)
			}
		}, codes.UpdateHashMismatch, nil},
		"not an update": {func(b *bench) {
			for _, p := range b.staged() {
				_ = b.fs.Remove(p)
			}
			b.put(paths.File{Path: b.files.Entry("x"), Mode: 0o600}, "x")
		}, codes.UpdateHashMismatch, fs.ErrNotExist},
	} {
		t.Run(name, func(t *testing.T) {
			b := newBench(t)
			b.publish(r)
			b.check("")
			b.wantFetched(all(r)...)
			tc.edit(b)
			u, err := NewUpdater(b.cfg)
			if err != nil {
				t.Fatal(err)
			}
			b.u = u
			err = u.Load()
			if got := codeOf(t, err); got != tc.want || tc.cause != nil && !errors.Is(err, tc.cause) || errors.Is(err, ErrNotNeeded) != (tc.cause == ErrNotNeeded) {
				t.Errorf("Load: %v (%s), want %s", err, got, tc.want)
			}
			if tc.want == "" {
				b.wantStaged(r)
			} else {
				b.wantNothing()
			}
			b.wantFetched()
		})
	}

	// Nothing to look at: nothing is written.
	b := newBench(t)
	writes := len(b.fs.Writes())
	b.restart("")
	if err := b.fs.MkdirAll(b.files.Dir, 0o755); err != nil {
		t.Fatal(err)
	}
	b.restart("")
	if n := len(b.fs.Writes()) - 1; n != writes {
		t.Errorf("%d writes", n-writes)
	}
}

func TestUpdaterRoots(t *testing.T) {
	if _, err := NewUpdater(Config{}); !errors.Is(err, paths.ErrRoots) {
		t.Error(err)
	}
}

// TestUpdaterErrorsCarryNoInput: neither the text of a cause nor a URL.
func TestUpdaterErrorsCarryNoInput(t *testing.T) {
	b := newBench(t)
	b.web.Err = errors.New("SECRET https://x")
	err := b.u.Check(t.Context())
	if err == nil || strings.Contains(err.Error(), "SECRET") || strings.Contains(err.Error(), "//") || !errors.Is(err, b.web.Err) {
		t.Errorf("error = %v", err)
	}
}

// apply has the pending update tried by trial and checks the code.
func (b *bench) apply(want codes.Code, trial func(ctx context.Context, program, version string) error) error {
	b.t.Helper()
	err := b.u.Apply(b.t.Context(), trial)
	if got := codeOf(b.t, err); got != want {
		b.t.Errorf("Apply: %v (%q), want %q", err, got, want)
	}
	return err
}

func (b *bench) wantRejected(want ...string) {
	b.t.Helper()
	if a, err := b.cfg.Store.AntiRollback(); err != nil || !slices.Equal(a.RejectedReleases, want) {
		b.t.Errorf("rejected %q, %v, want %q", a.RejectedReleases, err, want)
	}
}

func (b *bench) wantFailed(want ...string) {
	b.t.Helper()
	if a, err := b.cfg.Store.AntiRollback(); err != nil || !slices.Equal(a.FailedReleases, want) {
		b.t.Errorf("failed %q, %v, want %q", a.FailedReleases, err, want)
	}
}

// failedOnce has version have failed before.
func (b *bench) failedOnce(version string) {
	b.t.Helper()
	if rejected, err := b.cfg.Store.FailRelease(version); rejected || err != nil {
		b.t.Fatalf("%v, %v", rejected, err)
	}
}

// staging returns a bench on which r waits to be installed.
func staging(t *testing.T, r fakerelease.Release) *bench {
	t.Helper()
	b := newBench(t)
	b.publish(r)
	b.check("")
	b.wantFetched(all(r)...)
	return b
}

// current puts version into versions/ and points current at it, as install
// does.
func (b *bench) current(version string) {
	b.t.Helper()
	if runtime.GOOS == "windows" {
		b.t.Skip("no current on Windows")
	}
	b.program(version)
	link, target, err := paths.CurrentLink(b.roots, version)
	if err != nil {
		b.t.Fatal(err)
	}
	if err := b.fs.SymlinkAtomic(target, link); err != nil {
		b.t.Fatal(err)
	}
}

// program puts version into versions/.
func (b *bench) program(version string) {
	b.t.Helper()
	dir, err := paths.VersionDir(b.roots, version)
	if err != nil {
		b.t.Fatal(err)
	}
	if err := b.fs.MkdirAll(dir, 0o755); err != nil {
		b.t.Fatal(err)
	}
	b.put(b.binary(version), "program "+version)
}

func (b *bench) binary(version string) paths.File {
	b.t.Helper()
	bin, err := paths.VersionBinary(b.roots, version)
	if err != nil {
		b.t.Fatal(err)
	}
	return paths.File{Path: bin, Mode: 0o755}
}

// R2.4 and R2.5: while something else runs, or nothing is pending, there is
// no trial.
func TestApplyBusy(t *testing.T) {
	never := func(context.Context, string, string) error {
		t.Error("tried")
		return nil
	}
	b := newBench(t)
	b.apply(codes.UpdateBusy, never)
	b.check(codes.UpdateFetchFailed) // not busy any more; there is no release

	r := release("1.3.0")
	b = staging(t, r)
	b.web.OnFetch = func(context.Context, port.Request) error {
		b.apply(codes.UpdateBusy, never)
		return nil
	}
	b.check("")
	b.web.OnFetch = nil
	b.wantFetched(metaURLs...)

	// The switch fails without current.
	b.apply(codes.InternalError, func(context.Context, string, string) error {
		b.check(codes.UpdateBusy)
		b.apply(codes.UpdateBusy, never)
		b.wantStaged(r)
		return nil
	})
	b.wantFetched()

	u, err := NewUpdater(b.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if got := codeOf(t, u.Apply(t.Context(), never)); got != codes.UpdateBusy {
		t.Errorf("before Load: %s", got)
	}
}

// R2.6 and R2.7: what does not pass the checks any more is removed, without a
// trial.
func TestApplyVerifiesAgain(t *testing.T) {
	r := release("1.3.0")
	for name, tc := range map[string]struct {
		edit func(b *bench)
		want codes.Code
	}{
		"expired":         {func(b *bench) { b.clock.Advance(r.Expires.Sub(begin) + 1) }, codes.UpdateManifestExpired},
		"program changed": {func(b *bench) { b.put(b.files.Program, "program 1.3.1") }, codes.UpdateHashMismatch},
		"signature":       {func(b *bench) { b.put(b.files.Signature, "x") }, codes.UpdateSignatureInvalid},
		"rejected":        {func(b *bench) { b.setRecord("1.3.0", "1.3.0") }, codes.UpdateDowngradeRejected},
		"lower than seen": {func(b *bench) { b.setRecord("1.3.1") }, codes.UpdateDowngradeRejected},
		"corrupt record":  {func(b *bench) { b.put(b.record, "{") }, codes.InternalError},
	} {
		t.Run(name, func(t *testing.T) {
			b := staging(t, r)
			tc.edit(b)
			record := b.raw(b.record.Path)
			b.apply(tc.want, func(context.Context, string, string) error {
				t.Error("tried")
				return nil
			})
			b.wantNothing()
			if b.raw(b.record.Path) != record {
				t.Error("the record has changed")
			}
			b.apply(codes.UpdateBusy, nil)
		})
	}
}

// R5.6, R6.2, R6.3 and R6.4: what the result of the trial leads to.
func TestApplyResults(t *testing.T) {
	r := release("1.3.0")
	result := func(err error) func(context.Context, string, string) error {
		return func(_ context.Context, program, version string) error {
			if want, _ := paths.Staged(testRoots()); program != want.Program.Path || version != "1.3.0" {
				t.Errorf("tried %s, %s", program, version)
			}
			return err
		}
	}
	b := staging(t, r)
	writes := len(b.fs.Writes())
	b.apply(codes.InternalError, result(nil)) // there is no current
	kept := &Error{Code: codes.RouteConflict, Where: "x", Reason: "y"}
	if err := b.apply(codes.RouteConflict, result(kept)); err != kept {
		t.Errorf("%v", err)
	}
	b.wantStaged(r)
	b.wantRejected()
	if n := len(b.fs.Writes()); n != writes {
		t.Errorf("%d writes", n-writes)
	}

	b.apply(codes.UpdateTrialFailed, result(ErrTrialFailed))
	b.wantNothing()
	b.wantRejected("1.3.0")
	b.wantHighest("1.3.0")
	b.check("") // and is not downloaded again
	b.wantFetched(metaURLs...)
	b.wantNothing()
}

// testRoots are the roots of a bench.
func testRoots() paths.Roots {
	if runtime.GOOS == "windows" {
		return paths.Roots{Program: `C:\p`, Data: `D:\d`}
	}
	return paths.Roots{Program: "/p", Data: "/d"}
}

// A version that only could not connect is kept the first time, over a
// restart too, and rejected the second time.
func TestApplyFailsTwice(t *testing.T) {
	offline := func(context.Context, string, string) error { return ErrTrialOffline }
	r := release("1.3.0")
	b := staging(t, r)
	b.apply(codes.UpdateTrialFailed, offline)
	b.wantStaged(r)
	b.wantRejected()
	b.wantFailed("1.3.0")
	b.restart("")
	b.check("")
	b.wantStaged(r)
	b.apply(codes.UpdateTrialFailed, offline)
	b.wantNothing()
	b.wantRejected("1.3.0")

	// Another version has its own first time.
	b = staging(t, r)
	b.failedOnce("1.2.9")
	b.apply(codes.UpdateTrialFailed, offline)
	b.wantStaged(r)
	// What is sure does not wait for a second time.
	b.apply(codes.UpdateTrialFailed, func(context.Context, string, string) error { return ErrTrialFailed })
	b.wantNothing()
	b.wantRejected("1.3.0")
}

// R6.2: staged/ is cleared although the failure could not be recorded.
func TestApplyCannotReject(t *testing.T) {
	for _, failed := range []error{ErrTrialFailed, ErrTrialOffline} {
		b := staging(t, release("1.3.0"))
		b.fs.FailWrite(b.record.Path, errInjected, false)
		if err := b.apply(codes.InternalError, func(context.Context, string, string) error { return failed }); !errors.Is(err, errInjected) {
			t.Errorf("%v", err)
		}
		b.wantNothing()
		b.wantRejected()
	}
}

// R6.6: nothing is written once ctx is done.
func TestApplyIsCancelled(t *testing.T) {
	r := release("1.3.0")
	b := staging(t, r)
	writes := len(b.fs.Writes())
	ctx, cancel := context.WithCancel(t.Context())
	err := b.u.Apply(ctx, func(context.Context, string, string) error {
		cancel()
		return ErrTrialFailed
	})
	if codeOf(t, err) != codes.InternalError || !errors.Is(err, context.Canceled) {
		t.Errorf("%v", err)
	}
	b.clock.Advance(r.Expires.Sub(begin) + 1)
	if err := b.u.Apply(ctx, nil); !errors.Is(err, context.Canceled) {
		t.Errorf("%v", err)
	}
	if n := len(b.fs.Writes()); n != writes {
		t.Errorf("%d writes", n-writes)
	}
	b.wantStaged(r)
}

// stuckFS is a PrivFS that removes nothing.
type stuckFS struct{ port.PrivFS }

func (stuckFS) Remove(string) error { return errInjected }

// What cannot be removed from staged/ changes neither the result nor the
// record, and is not pending any more.
func TestApplyCannotClear(t *testing.T) {
	stuck := func(t *testing.T) *bench {
		b := staging(t, release("1.3.0"))
		b.cfg.FS = stuckFS{b.fs}
		b.restart("")
		return b
	}
	wantNotPending := func(b *bench) {
		b.t.Helper()
		if v := b.u.Pending(); v != "" || len(b.staged()) != 3 {
			b.t.Errorf("pending %q, staged/ holds %q", v, b.staged())
		}
	}
	b := stuck(t)
	if err := b.apply(codes.UpdateTrialFailed, func(context.Context, string, string) error { return ErrTrialFailed }); !errors.Is(err, errInjected) {
		t.Errorf("%v", err)
	}
	b.wantRejected("1.3.0")
	wantNotPending(b)

	b = stuck(t)
	b.put(b.files.Program, "program 1.3.1")
	if err := b.apply(codes.UpdateHashMismatch, nil); !errors.Is(err, errInjected) {
		t.Errorf("%v", err)
	}
	b.wantRejected()
	wantNotPending(b)
}
