package install

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"strings"

	"github.com/blue126/remotecc-client/internal/core/codes"
	"github.com/blue126/remotecc-client/internal/core/paths"
	"github.com/blue126/remotecc-client/internal/core/state"
	"github.com/blue126/remotecc-client/internal/core/update"
	"github.com/blue126/remotecc-client/internal/port"
)

// layout is where prepare writes, from core/paths.
type layout struct {
	versions, versionDir string
	// binary is the program, and manifest and signature are the release
	// manifest and its signature beside it.
	binary, manifest, signature paths.File
	current, currentTarget      string
	logDir                      string
	files                       paths.StateFileSet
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
	binary, err := paths.VersionBinary(roots, version)
	if err != nil {
		return l, err
	}
	l.binary = paths.File{Path: binary, Mode: paths.ProgramMode}
	l.manifest, l.signature = paths.ReleaseFiles(binary)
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
//  1. It checks with PrepareInstall that the state files can be written. A
//     failure here changes nothing.
//  2. It takes the install lock, holding it to the end, and checks the
//     version again under it. Then it removes the temporary configurations
//     of the legacy tunnel that a run killed during wg-quick left behind
//     (see removeStaleConfigs), before anything else changes; whatever
//     becomes of them leaves the result as it is.
//  3. A running daemon is stopped through the service manager. Then,
//     whether it ran or not, the version is checked once more: until it
//     stopped or ended, the daemon may have verified a higher release, or
//     switched to one. When it ran, or validate left the check to here, no
//     interface other than a confirmed legacy tunnel may hold the workspace
//     or the device address (ROUTE_CONFLICT). After either refusal a daemon
//     that ran is started again, and nothing in the install directory has
//     changed but the data root and install.log.
//  4. The bytes that validate read go to versions/<version>/: the release
//     manifest, its signature and the program, or for a development build
//     the program alone. When the earlier employee state directory of the
//     device is there, the files of the employee are written to the new one
//     (see writeEmployeeFiles). The record of an update goes from state.json, and
//     current is switched to the version; wg.key is created, kept or
//     replaced; Commit writes antirollback.json, device.json and state.json.
//     In antirollback.json, a release build raises the highest release to
//     its version, if that is higher; nothing takes that back, a rollback
//     neither. state.json keeps the choices of the employee from the one it
//     replaces, read then, with the daemon stopped: auto_check, and the
//     route when the new bundle has it (else its first route); without a
//     valid state.json, auto_check is on and the route the first of the
//     bundle.
//  5. A confirmed legacy tunnel is taken down (see stopLegacy): the
//     switch-over starts, and from here on every failure rolls back (see
//     rollback). Nothing before this step touches the legacy tunnel.
//  6. The LaunchDaemon is registered when it is not yet; versions/ is
//     trimmed to the current and the previous version; a daemon that was
//     running is started again. A first install does not start it.
//  7. Still under the lock, then continues with the state of the service
//     before this run (see finish).
//
// A failure before current is switched starts a daemon that was running
// again. A failure after it leaves the daemon stopped: current, wg.key and
// the state files may then not belong together, and the result says to run
// install again. Running it again with the same bundle after an
// interruption completes the preparation: every step is idempotent, and
// wg.key, device.json and state.json then belong together.
func prepare(deps Deps, p *plan, then func(prior port.ServiceStatus) Result) Result {
	fail := func(code codes.Code, d string) Result { return *p.fail(code, d) }
	l, err := layoutOf(deps.Roots, deps.Version)
	if err != nil {
		return fail(codes.InternalError, fmt.Sprintf("no place for version %q in the install directory: %v", deps.Version, err))
	}
	routes := p.bundle.Root.Endpoints
	st := state.State{Route: routes[0].Name, AutoCheck: true, Employee: employee(p.user), EmployeeStateDir: p.stateDir}
	prepared, err := p.store.PrepareInstall(p.bundle, st)
	if err != nil {
		return p.stateFailure(err)
	}
	prepared.KeepChoices()
	if !p.devBuild {
		prepared.RaiseHighestRelease(deps.Version, update.Higher)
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
	// The record may have grown, or current changed, since validate read them.
	record, err := p.store.AntiRollback()
	if err != nil {
		return *p.recordError(err)
	}
	if code, d := versionProblem(deps, record.HighestRelease); code != "" {
		return fail(code, d)
	}
	p.removeStaleConfigs(deps)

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
	// restore starts a daemon that was running again after a failure
	// before current is switched, so that a failed reinstall does not leave
	// the machine without one, and returns code.
	restore := func(code codes.Code, d string) Result {
		if running {
			if err := deps.Service.Start(); err != nil {
				d += "; the daemon was stopped and could not be started again: " + err.Error()
			} else {
				d += "; the daemon was started again"
			}
		}
		return fail(code, d)
	}
	// The daemon may have verified a higher release since the check under the
	// lock, or switched to one. A status other than running does not rule that
	// out: after a switch the daemon ends by itself to be restarted.
	if record, err = p.store.AntiRollback(); err != nil {
		return restore(recordCode(err))
	}
	if code, d := versionProblem(deps, record.HighestRelease); code != "" {
		return restore(code, d)
	}
	// The interface of a daemon that ran is gone now: what still holds the
	// workspace or the device address is someone else. A check validate
	// left here runs whatever the state read now.
	if running || p.routesDeferred {
		if code, d := p.checkRoutes(deps); code != "" {
			return restore(code, d)
		}
	}

	for _, d := range []struct {
		dir  string
		mode fs.FileMode
	}{{l.versions, paths.ProgramDirMode}, {l.versionDir, paths.ProgramDirMode}, {l.logDir, paths.LogDirMode}} {
		if err := deps.PrivFS.MkdirAll(d.dir, d.mode); err != nil {
			return restore(codes.InternalError, "cannot create "+d.dir+": "+err.Error())
		}
	}
	previous := currentVersion(deps)
	for _, f := range []struct {
		paths.File
		data []byte
	}{{l.manifest, p.own.manifest}, {l.signature, p.own.signature}, {l.binary, p.own.program}} {
		if f.data == nil {
			continue // a development build has no manifest
		}
		if err := deps.PrivFS.WriteFileAtomic(f.Path, f.data, f.Mode); err != nil {
			return restore(codes.InternalError, "cannot write "+f.Path+": "+err.Error())
		}
	}
	// A device that has its files at the earlier place works until Commit
	// records the new one: the files must be there by then. finish writes
	// them again.
	if _, err := p.ufs.Inspect(p.earlierDir); !errors.Is(err, fs.ErrNotExist) {
		files, err := paths.EmployeeFiles(p.stateDir)
		if err != nil {
			return p.withEarlierDirNote(restore(codes.StatePathUnsafe, err.Error()))
		}
		if res := p.writeEmployeeFiles(files); res != nil {
			return p.withEarlierDirNote(restore(res.Code, p.reason(res)))
		}
	}
	// A record of an update is about what current was until now. If this run
	// is interrupted before Commit, the next start must not act on it. A
	// state.json that is missing or corrupt has none that a daemon would act
	// on, and Commit replaces it.
	if err := p.store.SetSwitch(nil); err != nil && !errors.Is(err, state.ErrNotInstalled) && !errors.Is(err, state.ErrCorrupt) {
		return restore(codes.InternalError, "cannot remove the record of the last update: "+err.Error())
	}
	if err := deps.PrivFS.SymlinkAtomic(l.currentTarget, l.current); err != nil {
		return restore(codes.InternalError, "cannot switch current to "+l.currentTarget+": "+err.Error())
	}
	// incomplete is a failure after current was switched: the daemon is not
	// started again, since current, wg.key and the state files may not
	// belong together until install runs again.
	incomplete := func(d string) Result {
		d += "; the installation is incomplete: run install again with the same device bundle"
		if running {
			d += "; the daemon was stopped and stays stopped until then"
		}
		return fail(codes.InternalError, d)
	}
	if err := writeKey(deps.PrivFS, l.files.WGKey, p.bundle.Root.WGKeyFile.Reveal()); err != nil {
		return incomplete("cannot write wg.key: " + err.Error())
	}
	if err := prepared.Commit(); err != nil {
		if errors.Is(err, state.ErrSuperseded) || errors.Is(err, state.ErrNewerSchema) {
			res := p.stateFailure(err)
			return incomplete(p.reason(&res))
		}
		return incomplete("cannot write the state files: " + err.Error())
	}
	// The switch-over starts: a confirmed legacy tunnel holds the addresses
	// the daemon needs, so it goes now, and every failure from here on
	// rolls back.
	if p.legacy != nil {
		if res := p.stopLegacy(deps); res != nil {
			return *res
		}
	}
	if status == port.ServiceNotInstalled {
		if err := deps.Service.Install(); err != nil {
			if p.legacyStopped {
				return p.rollback(deps, "cannot register the daemon service: "+err.Error())
			}
			return incomplete("cannot register the daemon service: " + err.Error())
		}
	}
	keep := previousToKeep(deps.PrivFS, l.versions, deps.Version, previous)
	for _, err := range update.TrimVersions(deps.PrivFS, l.versions, deps.Version, keep) {
		p.technical = append(p.technical, err.Error())
	}
	if running {
		if err := deps.Service.Start(); err != nil {
			if p.legacyStopped {
				return p.rollback(deps, "the install directory is prepared, but the daemon could not be started again: "+err.Error())
			}
			return fail(codes.InternalError, "the install directory is prepared, but the daemon could not be started again: "+err.Error())
		}
	}
	p.fields["version"] = deps.Version
	return then(status)
}

// removeStaleConfigs removes, through Legacy.RemoveStaleConfigs, the
// temporary configurations of the legacy tunnel that an earlier run killed
// during wg-quick left behind: they hold its private key. It says what it
// removed and what it could not in the detail of every result from here on
// and in install.log, with paths and reasons only; a configuration that
// stays neither changes the result nor stops the install, and the next run
// tries again.
func (p *plan) removeStaleConfigs(deps Deps) {
	removed, err := deps.Legacy.RemoveStaleConfigs()
	var lines []string
	if len(removed) > 0 {
		lines = append(lines, "temporary configurations of the legacy tunnel: removed "+strings.Join(removed, ", "))
	}
	if err != nil {
		lines = append(lines, "temporary configurations of the legacy tunnel: not removed: "+flat(err))
	}
	for _, l := range lines {
		p.technical = append(p.technical, l)
		p.log.add("%s", l)
	}
}

// previousToKeep is the version that versions/ keeps beside current: the
// one current pointed to before this run, or, when that is current itself
// or unknown, the highest other version directory by semver. It is "" when
// there is none.
func previousToKeep(privFS port.PrivFS, versions, current, previous string) string {
	if previous != "" && previous != current {
		return previous
	}
	entries, err := privFS.ReadDir(versions)
	if err != nil {
		return ""
	}
	best := ""
	for _, e := range entries {
		name := e.Name()
		if name == current || !e.IsDir() {
			continue
		}
		if _, err := update.ParseVersion(name); err != nil {
			continue
		}
		if best == "" {
			best = name
		} else if c, err := update.CompareVersions(name, best); err == nil && c > 0 {
			best = name
		}
	}
	return best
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
