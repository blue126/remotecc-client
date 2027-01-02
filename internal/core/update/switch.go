package update

import (
	"context"
	"errors"
	"fmt"
	"io/fs"

	"github.com/blue126/remotecc-client/internal/core/paths"
	"github.com/blue126/remotecc-client/internal/core/state"
	"github.com/blue126/remotecc-client/internal/port"
)

// The switch to a new version, and back (AD-8). The record in state.json is
// written before current changes, each way. So wherever a crash comes in
// between, current points at a complete version, and that version finds in the
// record what it has to do: see Resume. docs/contracts/releases.md describes
// it for the versions that take part.

// maxStarts is the start of a new version, counted without a passed
// self-check in between, at which it gives way to the previous one.
const maxStarts = 4

// Names of what an Error about a switch is about.
const (
	whereVersions = "versions/"
	whereCurrent  = "current"
	whereSwitch   = "record of the switch"
	wherePrevious = "previous version"
)

// Duty is what a version that starts has to do about the record of an update.
type Duty int

const (
	// DutyNone: nothing.
	DutyNone Duty = iota
	// DutyCheck: this is the new version. It has to check itself, and to end
	// that with Pass, Stay or Return.
	DutyCheck
	// DutyReturn: this is the new version, and it has to Return at once.
	DutyReturn
	// DutyJudge: this is the previous version, back again. It has to find out
	// whether the new one was to blame, and to end that with Blame or Acquit.
	DutyJudge
)

// commit installs the pending update p, whose trial passed: it puts the
// program into versions/, with the manifest and the signature that were
// verified beside it, so that install run from there can check it; records the
// switch, points current at the version and clears staged/. After an error
// current is as it was, there is no record as far as it can be removed, and p
// stays pending. Once ctx is done no write begins; a record that was written
// then goes with the next start.
func (u *Updater) commit(ctx context.Context, p *pending) *Error {
	version := p.release.Version
	if v, err := u.current(); err != nil || v != u.cfg.Current {
		return internal(whereCurrent, "is not the running version", err)
	}
	// It is read again: the trial run took a while.
	program, bad := u.readStaged(u.files.Program, int64(p.artifact.Size))
	if bad == nil {
		bad = checkProgram(p.artifact, program)
	}
	if bad != nil {
		return internal(whereProgram, "is not the one that was tried", bad)
	}
	dir, err := paths.VersionDir(u.cfg.Roots, version)
	if err != nil {
		return internal(whereVersions, "has no place for it", err)
	}
	binary, err := paths.VersionBinary(u.cfg.Roots, version)
	if err != nil {
		return internal(whereVersions, "has no place for it", err)
	}
	if ctx.Err() != nil {
		return internal(whereUpdater, "stopped", ctx.Err())
	}
	if err := u.cfg.FS.MkdirAll(dir, paths.ProgramDirMode); err != nil {
		return internal(whereVersions, "cannot be written", err)
	}
	manifest, signature := paths.ReleaseFiles(binary)
	for _, f := range []struct {
		paths.File
		data []byte
	}{{manifest, p.manifest}, {signature, p.signature}, {paths.File{Path: binary, Mode: paths.ProgramMode}, program}} {
		if ctx.Err() != nil {
			return internal(whereUpdater, "stopped", ctx.Err())
		}
		if err := u.cfg.FS.WriteFileAtomic(f.Path, f.data, f.Mode); err != nil {
			return internal(whereVersions, "cannot be written", err)
		}
	}
	if ctx.Err() != nil {
		return internal(whereUpdater, "stopped", ctx.Err())
	}
	err = u.cfg.Store.SetSwitch(&state.Switch{Phase: state.SwitchTrying, From: u.cfg.Current, To: version})
	if err != nil {
		// It may have been written all the same.
		return internal(whereSwitch, "cannot be written", errors.Join(err, u.cfg.Store.SetSwitch(nil)))
	}
	if ctx.Err() != nil {
		return internal(whereUpdater, "stopped", ctx.Err())
	}
	if err := u.point(version); err != nil {
		return internal(whereCurrent, "cannot be changed", errors.Join(err, u.cfg.Store.SetSwitch(nil)))
	}
	u.mu.Lock()
	u.undone = "" // the record is about this switch now
	u.mu.Unlock()
	// What cannot be removed here, the new version removes when it starts.
	_ = u.clear()
	return nil
}

// current returns the version that current points at.
func (u *Updater) current() (string, error) {
	link, _, err := paths.CurrentLink(u.cfg.Roots, u.cfg.Current)
	if err != nil {
		return "", err
	}
	target, err := u.cfg.FS.Readlink(link)
	if err != nil {
		return "", err
	}
	version, _ := paths.LinkVersion(u.cfg.Roots, target)
	return version, nil
}

// point makes current point at version. An error means that it does not: the
// link may have changed although the write failed.
func (u *Updater) point(version string) error {
	link, target, err := paths.CurrentLink(u.cfg.Roots, version)
	if err != nil {
		return err
	}
	if err := u.cfg.FS.SymlinkAtomic(target, link); err != nil {
		if now, readErr := u.current(); readErr != nil || now != version {
			return err
		}
	}
	return nil
}

// Resume decides from sw, the record as this version finds it when it starts,
// what is to be done, and counts the start of a new version. It has to be
// called before anything else, and at most once. Until the duty has ended,
// Check and Apply are refused; Load is not. An error is for the log: the duty
// holds all the same.
func (u *Updater) Resume(sw *state.Switch) (Duty, error) {
	if sw == nil {
		return DutyNone, nil
	}
	now := *sw
	isNew, isOld := now.To == u.cfg.Current, now.From == u.cfg.Current
	duty, write := DutyNone, false
	switch {
	case isNew && now.Phase == state.SwitchReturned:
		duty = DutyReturn
	case isNew && now.Starts >= maxStarts-1:
		now.Starts++ // Return writes it, so that Blame gets to know
		duty = DutyReturn
	case isNew:
		now.Starts++
		duty, write = DutyCheck, true
	case isOld && now.Phase == state.SwitchReturned:
		u.undone = now.To
		if !now.Judged && !now.Upset {
			now.Judged = true
			duty, write = DutyJudge, true
		}
	default: // current did not change, or the record is about other versions
		return DutyNone, u.dropSwitch()
	}
	var failed error
	if write {
		if err := u.cfg.Store.SetSwitch(&now); err != nil {
			failed = internal(whereSwitch, "cannot be written", err)
			if duty == DutyJudge {
				duty = DutyNone // or it would happen more than once
			}
		}
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	u.sw, u.held, u.checking = now, duty != DutyNone, duty == DutyCheck
	return duty, failed
}

// Pass ends the self-check of this version: it works. The record goes, and
// so do all versions but this and the previous one.
func (u *Updater) Pass() error {
	defer u.release()
	failed := u.dropSwitch()
	versions, err := paths.VersionsDir(u.cfg.Roots)
	if err != nil {
		return errors.Join(failed, err)
	}
	if left := TrimVersions(u.cfg.FS, versions, u.cfg.Current, u.sw.From); len(left) > 0 {
		failed = errors.Join(failed, internal(whereVersions, "cannot be trimmed", errors.Join(left...)))
	}
	return failed
}

// Stay ends the self-check of this version without a verdict. This version
// stays, and the record goes.
func (u *Updater) Stay() error {
	defer u.release()
	return u.dropSwitch()
}

// Interrupted takes back the count of this start if the self-check has not
// ended: the daemon ends because it was asked to, which says nothing about
// this version. Nothing else may run any more.
func (u *Updater) Interrupted() error {
	u.mu.Lock()
	checking := u.checking
	u.checking = false
	u.mu.Unlock()
	if !checking {
		return nil
	}
	next := u.sw
	next.Starts--
	if err := u.cfg.Store.SetSwitch(&next); err != nil {
		return internal(whereSwitch, "cannot be written", err)
	}
	return nil
}

// Return points current at the previous version again, and records that
// before. upset says whether the network or the route changed during the
// self-check. When it returns true, the daemon has to restart, and Check and
// Apply stay refused; an error is for the log then. Otherwise there is no way
// back: this version stays, and the record goes.
func (u *Updater) Return(upset bool) (bool, error) {
	u.mu.Lock()
	u.checking = false
	u.mu.Unlock()
	stay := func(err *Error) (bool, error) {
		return false, errors.Join(err, u.Stay())
	}
	binary, err := paths.VersionBinary(u.cfg.Roots, u.sw.From)
	if err != nil {
		return stay(internal(wherePrevious, "cannot be found", err))
	}
	info, err := u.cfg.FS.Lstat(binary)
	switch {
	case err != nil:
		return stay(internal(wherePrevious, "cannot be found", err))
	case !info.Mode().IsRegular():
		return stay(internal(wherePrevious, "is not a program", nil))
	}
	var failed error
	if u.sw.Phase != state.SwitchReturned { // else it goes on with an earlier return
		next := u.sw
		next.Phase, next.Upset = state.SwitchReturned, upset
		// Without the record the previous version takes the switch for one
		// that did not happen, which costs only the verdict.
		if err := u.cfg.Store.SetSwitch(&next); err != nil {
			failed = internal(whereSwitch, "cannot be written", err)
		}
	}
	if err := u.point(u.sw.From); err != nil {
		return stay(internal(whereCurrent, "cannot be changed", err))
	}
	return true, failed
}

// Blame ends the judgement: this version connects, and the new one did not.
// It reports whether the new one is rejected for good, and then removes it if
// it waits to be installed again. That is the case when it had started too
// often, or has failed before, here or in a trial run. Otherwise the failure
// is only recorded, as that of ErrTrialOffline is.
func (u *Updater) Blame() (rejected bool, _ error) {
	defer u.release()
	rejected, err := u.fail(u.sw.To, u.sw.Starts >= maxStarts)
	if err != nil {
		return false, err
	}
	if !rejected {
		return false, nil
	}
	u.mu.Lock()
	again := !u.busy && u.pending != nil && u.pending.release.Version == u.sw.To
	u.mu.Unlock()
	if again { // nobody else changes it before release
		if err := u.clear(); err != nil {
			return true, err
		}
	}
	return true, nil
}

// Acquit ends the judgement without a verdict.
func (u *Updater) Acquit() { u.release() }

// RolledBack reports whether the last update was undone, and no other one has
// waited to be installed since. While any waits it is false.
func (u *Updater) RolledBack() bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.undone != "" && u.pending == nil
}

// release ends the duty of Resume.
func (u *Updater) release() {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.held, u.checking = false, false
}

// dropSwitch removes the record.
func (u *Updater) dropSwitch() error {
	if err := u.cfg.Store.SetSwitch(nil); err != nil {
		return internal(whereSwitch, "cannot be removed", err)
	}
	return nil
}

// TrimVersions removes every version directory in versions, which is
// versions/, but keep and previous. It removes only what a version directory
// holds, the binary and the files beside it; anything else stays and is
// reported.
// It returns an error for each that it could not remove: the installation
// stands without that.
func TrimVersions(privFS port.PrivFS, versions, keep, previous string) []error {
	entries, err := privFS.ReadDir(versions)
	if err != nil {
		return []error{fmt.Errorf("cannot list %s to remove old versions: %w", versions, err)}
	}
	var failed []error
	for _, e := range entries {
		name := e.Name()
		if name == keep || name == previous {
			continue
		}
		dir := paths.EntryOf(versions, name)
		if err := removeVersion(privFS, dir, e); err != nil {
			failed = append(failed, fmt.Errorf("cannot remove the old version %s: %w", dir, err))
		}
	}
	return failed
}

// removeVersion removes the files in dir and then dir. A link or a file in
// versions/ itself is removed as it is.
func removeVersion(privFS port.PrivFS, dir string, e fs.DirEntry) error {
	if e.IsDir() {
		inner, err := privFS.ReadDir(dir)
		if err != nil {
			return err
		}
		for _, f := range inner {
			if f.IsDir() {
				return fmt.Errorf("holds the directory %s", f.Name())
			}
			if err := privFS.Remove(paths.EntryOf(dir, f.Name())); err != nil {
				return err
			}
		}
	}
	return privFS.Remove(dir)
}

// RemoveTemps removes the temporary files that a crash during an atomic write
// left in the program root, the data root and the version directories (see
// paths.IsTemp), and nothing else. It goes on after a failure, and returns all
// of them. Nobody else may write there meanwhile.
func RemoveTemps(privFS port.PrivFS, roots paths.Roots) error {
	versions, err := paths.VersionsDir(roots)
	if err != nil {
		return err
	}
	dirs := []string{roots.Program}
	if roots.Data != roots.Program {
		dirs = append(dirs, roots.Data)
	}
	var failed []error
	list := func(dir string) []fs.DirEntry {
		entries, err := privFS.ReadDir(dir)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			failed = append(failed, err)
		}
		return entries
	}
	for _, e := range list(versions) {
		if e.IsDir() {
			dirs = append(dirs, paths.EntryOf(versions, e.Name()))
		}
	}
	for _, dir := range dirs {
		for _, e := range list(dir) {
			if e.IsDir() || !paths.IsTemp(e.Name()) {
				continue
			}
			if err := privFS.Remove(paths.EntryOf(dir, e.Name())); err != nil && !errors.Is(err, fs.ErrNotExist) {
				failed = append(failed, err)
			}
		}
	}
	return errors.Join(failed...)
}
