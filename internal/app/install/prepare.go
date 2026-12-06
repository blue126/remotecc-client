package install

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"path"

	"github.com/blue126/remotecc-client/internal/core/codes"
	"github.com/blue126/remotecc-client/internal/core/paths"
	"github.com/blue126/remotecc-client/internal/core/state"
	"github.com/blue126/remotecc-client/internal/port"
)

// layout is where prepare writes, from core/paths.
type layout struct {
	versions, versionDir, binary string
	current, currentTarget       string
	logDir                       string
	files                        paths.StateFileSet
}

func layoutOf(roots paths.Roots, version string) (layout, error) {
	var l layout
	var err error
	if l.versions, err = paths.VersionsDir(roots); err != nil {
		return l, err
	}
	if l.versionDir, err = paths.VersionDir(roots, version); err != nil {
		return l, err
	}
	if l.binary, err = paths.VersionBinary(roots, version); err != nil {
		return l, err
	}
	if l.current, l.currentTarget, err = paths.CurrentLink(roots, version); err != nil {
		return l, err
	}
	log, err := paths.DaemonLog(roots)
	if err != nil {
		return l, err
	}
	l.logDir = path.Dir(log.Path)
	l.files, err = paths.StateFiles(roots)
	return l, err
}

// prepare writes the install directory for a validated plan:
//
//  1. It reads the running binary and checks with PrepareInstall that the
//     state files can be written. A failure here changes nothing.
//  2. It takes the install lock, holding it to the end, and checks the
//     version again under it.
//  3. A running daemon is stopped through the service manager.
//  4. The binary goes to versions/<version>/remotecc and current is switched
//     to it; wg.key is created, kept or replaced; Commit writes
//     antirollback.json, device.json and state.json.
//  5. The LaunchDaemon is registered when it is not yet; versions/ is
//     trimmed to the current and the previous version; a daemon that was
//     running is started again. A first install does not start it.
//
// Running it again with the same bundle after an interruption completes
// the preparation: every step is idempotent, and wg.key, device.json and
// state.json then belong together.
func prepare(deps Deps, p *plan) Result {
	fail := func(code codes.Code, d string) Result { return *p.fail(code, d) }
	l, err := layoutOf(deps.Roots, deps.Version)
	if err != nil {
		return fail(codes.InternalError, fmt.Sprintf("no place for version %q in the install directory: %v", deps.Version, err))
	}
	program, err := deps.PrivFS.ReadFile(deps.Executable)
	if err != nil {
		return fail(codes.InternalError, "cannot read the running program: "+err.Error())
	}
	routes := p.bundle.Root.Endpoints
	st := state.State{Route: routes[0].Name, AutoCheck: true, Employee: employee(p.user), EmployeeStateDir: p.stateDir}
	prepared, err := p.store.PrepareInstall(p.bundle, st)
	if err != nil {
		return p.stateFailure(err)
	}

	// From here on the install directory changes.
	if err := deps.PrivFS.MkdirAll(deps.Roots.Data, paths.ProgramDirMode); err != nil {
		return fail(codes.InternalError, "cannot create the data root: "+err.Error())
	}
	release, err := deps.Lock.Acquire()
	switch {
	case errors.Is(err, port.ErrInstanceHeld):
		return fail(codes.InternalError, "another install or uninstall is running on this machine; wait for it to finish and run install again")
	case err != nil:
		return fail(codes.InternalError, "cannot take the install lock: "+err.Error())
	}
	defer release()
	// The record may have grown since validate read it.
	record, err := p.store.AntiRollback()
	if err != nil {
		return *p.recordError(err)
	}
	if res := p.checkVersion(deps.Version, record.HighestRelease); res != nil {
		return *res
	}

	status, err := deps.Service.Status()
	if err != nil {
		return fail(codes.InternalError, "cannot read the state of the daemon service: "+err.Error())
	}
	running := status == port.ServiceRunning
	if running {
		if err := deps.Service.Stop(); err != nil {
			return fail(codes.InternalError, "cannot stop the running daemon: "+err.Error())
		}
	}
	// restore starts a daemon that was running again after a failure, so
	// that a failed reinstall does not leave the machine without one.
	restore := func(d string) Result {
		if running {
			if err := deps.Service.Start(); err != nil {
				d += "; the daemon was stopped and could not be started again: " + err.Error()
			} else {
				d += "; the daemon was started again"
			}
		}
		return fail(codes.InternalError, d)
	}

	for _, d := range []struct {
		dir  string
		mode fs.FileMode
	}{{l.versions, paths.ProgramDirMode}, {l.versionDir, paths.ProgramDirMode}, {l.logDir, paths.LogDirMode}} {
		if err := deps.PrivFS.MkdirAll(d.dir, d.mode); err != nil {
			return restore("cannot create " + d.dir + ": " + err.Error())
		}
	}
	previous := ""
	if target, err := deps.PrivFS.Readlink(l.current); err == nil {
		previous, _ = paths.LinkVersion(deps.Roots, target)
	}
	if err := deps.PrivFS.WriteFileAtomic(l.binary, program, paths.ProgramMode); err != nil {
		return restore("cannot write " + l.binary + ": " + err.Error())
	}
	if err := deps.PrivFS.SymlinkAtomic(l.currentTarget, l.current); err != nil {
		return restore("cannot switch current to " + l.currentTarget + ": " + err.Error())
	}
	if err := writeKey(deps.PrivFS, l.files.WGKey, p.bundle.Root.WGKeyFile.Reveal()); err != nil {
		return restore("cannot write wg.key: " + err.Error())
	}
	if err := prepared.Commit(); err != nil {
		if errors.Is(err, state.ErrSuperseded) || errors.Is(err, state.ErrNewerSchema) {
			res := p.stateFailure(err)
			return restore(res.Detail)
		}
		return restore("cannot write the state files: " + err.Error())
	}
	if status == port.ServiceNotInstalled {
		if err := deps.Service.Install(); err != nil {
			return restore("cannot register the daemon service: " + err.Error())
		}
	}
	if previous != deps.Version {
		p.warnings = append(p.warnings, trimVersions(deps.PrivFS, l.versions, deps.Version, previous)...)
	}
	if running {
		if err := deps.Service.Start(); err != nil {
			return fail(codes.InternalError, "the install directory is prepared, but the daemon could not be started again: "+err.Error())
		}
	}
	fields := p.fields
	fields["stage"] = StagePrepared
	fields["version"] = deps.Version
	return Result{Code: codes.OK, Fields: fields, Detail: p.detail("")}
}

// stateFailure is the result of a failed PrepareInstall or Commit.
func (p *plan) stateFailure(err error) Result {
	switch {
	case errors.Is(err, state.ErrSuperseded):
		return *p.fail(codes.BundleSuperseded, "a newer bundle of "+p.bundle.DeviceID+" was installed meanwhile")
	case errors.Is(err, state.ErrNewerSchema), errors.Is(err, state.ErrCorrupt), errors.Is(err, state.ErrTooLarge):
		return *p.recordError(err)
	}
	return *p.fail(codes.InternalError, "the state files cannot be prepared: "+err.Error())
}

// writeKey creates wg.key exclusively with its mode. When it exists, the
// same content is kept, as after an interrupted install of the same bundle;
// a different one, such as that of a previous device, is replaced
// atomically. key is cleared on return.
func writeKey(privFS port.PrivFS, f paths.File, key []byte) error {
	defer clear(key)
	err := privFS.CreateExclusive(f.Path, key, f.Mode)
	if !errors.Is(err, fs.ErrExist) {
		return err
	}
	old, rerr := privFS.ReadFile(f.Path)
	defer clear(old)
	if rerr == nil && bytes.Equal(old, key) {
		if info, lerr := privFS.Lstat(f.Path); lerr == nil && info.Mode().IsRegular() && info.Mode().Perm() == f.Mode {
			return nil
		}
	}
	return privFS.WriteFileAtomic(f.Path, key, f.Mode)
}

// trimVersions removes every version directory in versions/ but keep and
// previous. It removes only what a version directory holds, the binary and
// files beside it; anything else stays and is reported. It returns warnings
// for what it could not remove: the installation stands without that.
func trimVersions(privFS port.PrivFS, versions, keep, previous string) []string {
	entries, err := privFS.ReadDir(versions)
	if err != nil {
		return []string{"cannot list " + versions + " to remove old versions: " + err.Error()}
	}
	var warnings []string
	for _, e := range entries {
		name := e.Name()
		if name == keep || name == previous {
			continue
		}
		dir := path.Join(versions, name)
		if err := removeVersion(privFS, dir, e); err != nil {
			warnings = append(warnings, "cannot remove the old version "+dir+": "+err.Error())
		}
	}
	return warnings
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
			if err := privFS.Remove(path.Join(dir, f.Name())); err != nil {
				return err
			}
		}
	}
	return privFS.Remove(dir)
}
