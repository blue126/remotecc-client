package update

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"sync"
	"time"

	"github.com/blue126/remotecc-client/internal/core/codes"
	"github.com/blue126/remotecc-client/internal/core/paths"
	"github.com/blue126/remotecc-client/internal/core/state"
	"github.com/blue126/remotecc-client/internal/core/trust"
	"github.com/blue126/remotecc-client/internal/port"
)

// releasesURL is what the URL of every download starts with (AD-18).
const releasesURL = "https://github.com/blue126/remotecc-client/releases/"

// redirectHosts are where GitHub may redirect a download to.
var redirectHosts = []string{"github.com", ".githubusercontent.com"}

// Limits of the two files that are read before anything about them is known,
// here and by install. The size of the program is in the signed manifest.
const (
	MaxManifestSize  = 64 << 10
	MaxSignatureSize = 4 << 10
)

// Time limits of a download: of the manifest and the signature each, and of
// the program.
const (
	metaTimeout    = time.Minute
	programTimeout = 30 * time.Minute
)

// Names of what an Error is about, besides those of the manifest.
const (
	whereProgram = "program"
	whereStaged  = "staged/"
	whereRecord  = "record of versions"
	whereUpdater = "updater"
	whereTrial   = "trial run"
)

// ErrNotNeeded is the cause of an Error of Load for an update that is good
// but not to be installed: it is the running version, or was rejected.
var ErrNotNeeded = errors.New("update: not needed")

// ErrTrialFailed is what the trial of Apply returns for a version that must
// not be tried again: it does not work, although this one does.
var ErrTrialFailed = errors.New("update: the trial run failed")

// ErrTrialOffline is the ErrTrialFailed of a version that only could not
// connect. The Hub, or the way to it, may have been away just then, which
// nobody reports. So such a version may be tried once more.
var ErrTrialOffline = fmt.Errorf("%w: no connection", ErrTrialFailed)

// Config is what an Updater works with. All of it is required.
type Config struct {
	// Current is the version of this program.
	Current string
	// OS and Arch are the platform, as Go names it.
	OS, Arch string
	Roots    paths.Roots
	// Keys verify the release manifest.
	Keys    trust.ReleaseKeys
	Store   *state.Store
	FS      port.PrivFS
	Fetcher port.Fetcher
	Clock   port.Clock
}

// Updater looks for updates, downloads them and keeps the one that waits to
// be installed in staged/, which nothing else changes meanwhile. It has that
// one tried and switches to it, and back if it does not work. Its methods may
// be called concurrently, but for Resume.
type Updater struct {
	cfg   Config
	files paths.StagedSet

	mu sync.Mutex
	// busy: Load has not returned, or a Check or Apply is running. Whoever
	// set it is the only one to change staged/ and pending.
	busy    bool
	pending *pending // nil without an update that waits
	// held: a duty of Resume has not ended, or current points at another
	// version, so that the daemon is about to restart. Check and Apply are
	// refused then.
	held bool
	// checking: the self-check, the duty of a new version, has not ended.
	checking bool
	// undone is the version of the last update if that was undone, until
	// another version waits to be installed, or it was downloaded again.
	undone string

	// sw is the record of the switch, as Resume left it. It does not change
	// afterwards.
	sw state.Switch
}

// pending is the update in staged/, which has passed all checks.
type pending struct {
	release             *Release
	artifact            Artifact
	manifest, signature []byte
}

// NewUpdater returns an Updater, or paths.ErrRoots. It touches nothing. Load
// has to be called once; until it has returned, Check and Apply are refused.
func NewUpdater(cfg Config) (*Updater, error) {
	files, err := paths.Staged(cfg.Roots)
	if err != nil {
		return nil, err
	}
	return &Updater{cfg: cfg, files: files, busy: true}, nil
}

// Pending returns the version that waits to be installed, or "".
func (u *Updater) Pending() string {
	if p := u.staged(); p != nil {
		return p.release.Version
	}
	return ""
}

func (u *Updater) staged() *pending {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.pending
}

// setPending sets the update that waits. Another version than the one that was
// undone makes u forget that; the same one may be left from before the switch.
func (u *Updater) setPending(p *pending) {
	u.mu.Lock()
	u.pending = p
	other := p != nil && p.release.Version != u.undone
	u.mu.Unlock()
	if other {
		u.forget()
	}
}

// forget forgets the update that was undone, and removes its record.
func (u *Updater) forget() {
	u.mu.Lock()
	undone := u.undone
	u.undone = ""
	u.mu.Unlock()
	if undone != "" {
		// The record would only bring undone back. When it stays, the next
		// start finds this update, or tells of the undone one once more.
		_ = u.cfg.Store.SetSwitch(nil)
	}
}

// begin makes u busy, or returns UPDATE_BUSY if it is, or is held.
func (u *Updater) begin() *Error {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.busy || u.held {
		return &Error{Code: codes.UpdateBusy, Where: whereUpdater, Reason: "busy"}
	}
	u.busy = true
	return nil
}

// idle ends what was busy.
func (u *Updater) idle() {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.busy = false
}

// Load checks what an earlier run left in staged/, by the same rules as a
// download. A complete update that is still to be installed becomes the
// pending one, and other files are removed. Otherwise everything is removed,
// and the *Error says why; without any files it is nil.
func (u *Updater) Load() error {
	defer u.idle()
	entries, err := u.cfg.FS.ReadDir(u.files.Dir)
	switch {
	case errors.Is(err, fs.ErrNotExist) || err == nil && len(entries) == 0:
		return nil
	case err != nil:
		return internal(whereStaged, "cannot be read", err)
	}
	p, bad := u.verifyStaged()
	if bad != nil {
		if err := u.clear(); err != nil {
			return err
		}
		return bad
	}
	u.setPending(p)
	return u.remove(func(path string) bool {
		return path != u.files.Program.Path && path != u.files.Manifest.Path && path != u.files.Signature.Path
	})
}

// verifyStaged returns the update in staged/ if it is complete and still to
// be installed.
func (u *Updater) verifyStaged() (*pending, *Error) {
	manifest, err := u.readStaged(u.files.Manifest, MaxManifestSize)
	if err != nil {
		return nil, err
	}
	signature, err := u.readStaged(u.files.Signature, MaxSignatureSize)
	if err != nil {
		return nil, err
	}
	r, bad := OpenRelease(u.cfg.Keys, manifest, signature)
	if bad != nil {
		return nil, asError(bad)
	}
	record, bad := u.cfg.Store.AntiRollback()
	if bad != nil {
		return nil, internal(whereRecord, "cannot be used", bad)
	}
	if bad := r.CheckUpdate(u.cfg.Clock.Now(), u.cfg.Current, record.HighestRelease); bad != nil {
		return nil, asError(bad)
	}
	a, needed := u.needed(r, record)
	if !needed {
		return nil, &Error{Code: codes.UpdateDowngradeRejected, Where: "version", Reason: "not to be installed", Err: ErrNotNeeded}
	}
	program, err := u.readStaged(u.files.Program, int64(a.Size))
	if err != nil {
		return nil, err
	}
	if err := checkProgram(a, program); err != nil {
		return nil, err
	}
	return &pending{release: r, artifact: a, manifest: manifest, signature: signature}, nil
}

// readStaged reads a file of staged/ of at most limit bytes.
func (u *Updater) readStaged(f paths.File, limit int64) ([]byte, *Error) {
	info, err := u.cfg.FS.Lstat(f.Path)
	if err != nil {
		return nil, &Error{Code: codes.UpdateHashMismatch, Where: whereStaged, Reason: "a file is missing", Err: err}
	}
	if !info.Mode().IsRegular() || info.Size() > limit {
		return nil, &Error{Code: codes.UpdateHashMismatch, Where: whereStaged, Reason: "not the file that was put there"}
	}
	data, err := u.cfg.FS.ReadFile(f.Path)
	if err != nil {
		return nil, internal(whereStaged, "a file cannot be read", err)
	}
	return data, nil
}

// Check looks for an update once, and downloads it into staged/ if it is to
// be installed. nil means that nothing is wrong, whether there was one or
// not: see Pending. Otherwise it returns an *Error with the first thing that
// was wrong, of these steps in this order: the signature of the manifest, its
// content, its expiry, the record of the highest version, a downgrade, the
// download, its size and digest, and staged/. While Load, Apply or another
// check is running, it does nothing and returns UPDATE_BUSY.
//
// When ctx is done, a download ends at once, and Check returns soon after.
func (u *Updater) Check(ctx context.Context) error {
	if err := u.begin(); err != nil {
		return err
	}
	defer u.idle()
	if err := u.check(ctx); err != nil {
		return err
	}
	return nil // not a nil *Error
}

// Apply checks the pending update again, by the same rules as a download, and
// then has trial run the program at that path, which is of that version. When
// the trial passes, it installs the update: see commit. nil means that current
// points at the new version. The daemon has to restart then; until it does,
// Check and Apply are refused.
//
// INTERNAL_ERROR after a trial that passed means that this version stays
// current, and the update pending.
//
// While nothing is pending, or Load, Check or another Apply is running, it
// does nothing and returns UPDATE_BUSY. An update that does not pass the
// checks is removed. So is one whose trial returns ErrTrialFailed, which is
// also rejected for good: that is UPDATE_TRIAL_FAILED, or INTERNAL_ERROR when
// it could not be recorded. The first ErrTrialOffline of a version is only
// recorded, unless its self-check has failed before (see Blame): that is
// UPDATE_TRIAL_FAILED too, and the update stays pending. So it does after any
// other error of trial, which Apply returns.
//
// Once ctx is done, Apply begins no write any more.
func (u *Updater) Apply(ctx context.Context, trial func(ctx context.Context, program, version string) error) error {
	if err := u.begin(); err != nil {
		return err
	}
	defer u.idle()
	if err := u.apply(ctx, trial); err != nil {
		return err
	}
	return nil // not a nil *Error
}

func (u *Updater) apply(ctx context.Context, trial func(ctx context.Context, program, version string) error) *Error {
	if u.staged() == nil {
		return &Error{Code: codes.UpdateBusy, Where: whereStaged, Reason: "nothing waits to be installed"}
	}
	p, bad := u.verifyStaged()
	if ctx.Err() != nil {
		return internal(whereUpdater, "stopped", ctx.Err())
	}
	if bad != nil {
		if err := u.clear(); err != nil {
			bad.Err = errors.Join(bad.Err, err.Err)
		}
		return bad
	}
	u.setPending(p)
	version := p.release.Version
	err := trial(ctx, u.files.Program.Path, version)
	switch {
	case err == nil:
		if err := u.commit(ctx, p); err != nil {
			return err
		}
		u.mu.Lock()
		defer u.mu.Unlock()
		u.held = true
		return nil
	case !errors.Is(err, ErrTrialFailed):
		return asError(err)
	case ctx.Err() != nil:
		return internal(whereUpdater, "stopped", ctx.Err())
	}
	failed := &Error{Code: codes.UpdateTrialFailed, Where: whereTrial, Reason: "failed"}
	rejected, unrecorded := u.fail(version, !errors.Is(err, ErrTrialOffline))
	if unrecorded == nil && !rejected {
		return failed
	}
	cleared := u.clear() // also when it may be downloaded again
	if unrecorded != nil {
		return unrecorded
	}
	if cleared != nil {
		failed.Err = cleared.Err
	}
	return failed
}

// fail records that version failed, and reports whether it is rejected: at
// once if that is sure to be its fault, otherwise the second time.
func (u *Updater) fail(version string, sure bool) (rejected bool, _ *Error) {
	var err error
	if rejected = sure; sure {
		err = u.cfg.Store.RejectRelease(version)
	} else {
		rejected, err = u.cfg.Store.FailRelease(version)
	}
	if err != nil {
		return false, internal(whereRecord, "cannot be changed", err)
	}
	return rejected, nil
}

func (u *Updater) check(ctx context.Context) *Error {
	latest := releasesURL + "latest/download/"
	manifest, err := u.fetch(ctx, latest+ManifestAsset, ManifestAsset, MaxManifestSize, metaTimeout)
	if err != nil {
		return err
	}
	signature, err := u.fetch(ctx, latest+SignatureAsset, SignatureAsset, MaxSignatureSize, metaTimeout)
	if err != nil {
		return err
	}
	r, bad := OpenRelease(u.cfg.Keys, manifest, signature)
	if bad != nil {
		return asError(bad)
	}
	record, err := u.record(r)
	if err != nil {
		return err
	}

	a, needed := u.needed(r, record)
	if !needed {
		return nil
	}
	if p := u.staged(); p != nil { // of this version: record has removed any other
		return u.renew(p, r, a, manifest, signature)
	}
	// What an earlier removal has left must not mix with the new files.
	if err := u.clear(); err != nil {
		return err
	}
	program, err := u.fetch(ctx, releasesURL+"download/v"+r.Version+"/"+u.asset(), whereProgram, int64(a.Size), programTimeout)
	if err != nil {
		return err
	}
	if err := checkProgram(a, program); err != nil {
		return err
	}
	if err := u.stage(program, manifest, signature); err != nil {
		return err
	}
	u.setPending(&pending{release: r, artifact: a, manifest: manifest, signature: signature})
	u.forget()
	return nil
}

// record checks the expiry of r, records its version if it is the highest
// one seen, removes a pending update that is lower than that, and then
// checks that r is no downgrade. It returns antirollback.json as it was
// before.
func (u *Updater) record(r *Release) (state.AntiRollback, *Error) {
	record, readErr := u.cfg.Store.AntiRollback()
	// Without a record there is only the expiry to judge, which comes first.
	verdict := asError(r.CheckUpdate(u.cfg.Clock.Now(), u.cfg.Current, record.HighestRelease))
	if verdict != nil && verdict.Code != codes.UpdateDowngradeRejected {
		return record, verdict
	}
	if readErr != nil {
		return record, internal(whereRecord, "cannot be used", readErr)
	}
	if err := u.cfg.Store.RaiseHighestRelease(r.Version, Higher); err != nil {
		// It may have been written all the same.
		if now, readErr := u.cfg.Store.AntiRollback(); readErr == nil {
			if err := u.supersede(now.HighestRelease); err != nil {
				return record, err
			}
		}
		return record, internal(whereRecord, "cannot be changed", err)
	}
	if err := u.supersede(r.Version); err != nil {
		return record, err
	}
	return record, verdict
}

// supersede removes the pending update if it is lower than highest, a
// version that was seen: it could not be installed any more (AD-15).
func (u *Updater) supersede(highest string) *Error {
	p := u.staged()
	if p == nil {
		return nil
	}
	if above, err := Higher(highest, p.release.Version); err != nil || !above {
		return nil
	}
	return u.clear()
}

// needed reports whether r, which is no downgrade, is to be installed: it is
// higher than the running version, has a program for this platform, which is
// returned, and was not rejected.
func (u *Updater) needed(r *Release, record state.AntiRollback) (Artifact, bool) {
	if above, err := Higher(r.Version, u.cfg.Current); err != nil || !above {
		return Artifact{}, false
	}
	if slices.ContainsFunc(record.RejectedReleases, func(v string) bool {
		c, err := CompareVersions(v, r.Version)
		return err == nil && c == 0
	}) {
		return Artifact{}, false
	}
	return r.artifact(u.cfg.OS, u.cfg.Arch)
}

// renew replaces the manifest and the signature of the pending update p by
// those of r, the same version, when they were made again. The program is
// not downloaded again. A manifest that names another program than the
// pending one breaks the contract and changes nothing, nor does one that is
// older than the pending one.
func (u *Updater) renew(p *pending, r *Release, a Artifact, manifest, signature []byte) *Error {
	if bytes.Equal(manifest, p.manifest) || a != p.artifact || r.IssuedAt.Before(p.release.IssuedAt) {
		return nil
	}
	if err := u.stage(nil, manifest, signature); err != nil {
		return err
	}
	u.setPending(&pending{release: r, artifact: a, manifest: manifest, signature: signature})
	return nil
}

// stage writes the files of an update to staged/, the signature last;
// with a nil program, that stays. After a failure nothing is left, and
// nothing is pending.
func (u *Updater) stage(program, manifest, signature []byte) *Error {
	write := func() error {
		if err := u.cfg.FS.MkdirAll(u.files.Dir, paths.StagedDirMode); err != nil {
			return err
		}
		if program != nil {
			if err := u.cfg.FS.WriteFileAtomic(u.files.Program.Path, program, u.files.Program.Mode); err != nil {
				return err
			}
		}
		if err := u.cfg.FS.WriteFileAtomic(u.files.Manifest.Path, manifest, u.files.Manifest.Mode); err != nil {
			return err
		}
		return u.cfg.FS.WriteFileAtomic(u.files.Signature.Path, signature, u.files.Signature.Mode)
	}
	if err := write(); err != nil {
		if bad := u.clear(); bad != nil {
			err = errors.Join(err, bad.Err)
		}
		return internal(whereStaged, "cannot be written", err)
	}
	return nil
}

// clear removes everything in staged/. Nothing is pending from then on, even
// when it fails.
func (u *Updater) clear() *Error {
	u.setPending(nil)
	return asError(u.remove(func(string) bool { return true }))
}

// remove removes the entries of staged/ that match, the signature first:
// what is left without it is not an update. It goes on after a failure and
// returns the first one.
func (u *Updater) remove(match func(path string) bool) error {
	entries, err := u.cfg.FS.ReadDir(u.files.Dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return internal(whereStaged, "cannot be read", err)
	}
	var list []string
	for _, e := range entries {
		switch p := u.files.Entry(e.Name()); {
		case !match(p):
		case p == u.files.Signature.Path:
			list = slices.Insert(list, 0, p)
		default:
			list = append(list, p)
		}
	}
	var failed error
	for _, p := range list {
		if err := u.cfg.FS.Remove(p); err != nil && !errors.Is(err, fs.ErrNotExist) && failed == nil {
			failed = internal(whereStaged, "cannot be cleared", err)
		}
	}
	return failed
}

// fetch downloads url within budget.
func (u *Updater) fetch(ctx context.Context, url, where string, limit int64, budget time.Duration) ([]byte, *Error) {
	ctx, cancel := context.WithCancelCause(ctx)
	timer := u.cfg.Clock.NewTimer(budget)
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		select {
		case <-timer.C():
			cancel(context.DeadlineExceeded)
		case <-ctx.Done():
			timer.Stop()
		}
	}()
	data, err := u.cfg.Fetcher.Fetch(ctx, port.Request{URL: url, MaxBytes: limit, RedirectHosts: redirectHosts})
	if err != nil && ctx.Err() != nil {
		err = context.Cause(ctx)
	}
	cancel(nil)
	<-ended
	switch {
	case err == nil:
		return data, nil
	case where == whereProgram && errors.Is(err, port.ErrTooLarge):
		return nil, &Error{Code: codes.UpdateTooLarge, Where: where, Reason: "larger than the manifest says", Err: err}
	}
	return nil, &Error{Code: codes.UpdateFetchFailed, Where: where, Reason: "cannot be downloaded", Err: err}
}

// asset is the name of the program of this platform in a release.
func (u *Updater) asset() string {
	name := "remotecc_" + u.cfg.OS + "_" + u.cfg.Arch
	if u.cfg.OS == "windows" {
		name += ".exe"
	}
	return name
}

// checkProgram checks the size and the digest of a program.
func checkProgram(a Artifact, program []byte) *Error {
	sum := sha256.Sum256(program)
	if len(program) != a.Size || hex.EncodeToString(sum[:]) != a.SHA256 {
		return &Error{Code: codes.UpdateHashMismatch, Where: whereProgram, Reason: "not the size or digest of the manifest"}
	}
	return nil
}

// Higher reports whether version is higher than base.
func Higher(version, base string) (bool, error) {
	c, err := CompareVersions(version, base)
	return c > 0, err
}

func internal(where, reason string, err error) *Error {
	return &Error{Code: codes.InternalError, Where: where, Reason: reason, Err: err}
}

// asError returns err, an *Error or nil, as what it is.
func asError(err error) *Error {
	if err == nil {
		return nil
	}
	var e *Error
	if !errors.As(err, &e) {
		return internal(whereUpdater, "unexpected error", err)
	}
	return e
}
