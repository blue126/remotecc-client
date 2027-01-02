package install

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/blue126/remotecc-client/internal/core/bundle"
	"github.com/blue126/remotecc-client/internal/core/codes"
	"github.com/blue126/remotecc-client/internal/core/paths"
	"github.com/blue126/remotecc-client/internal/core/state"
	"github.com/blue126/remotecc-client/internal/port"
)

// UninstalledStage is the stage field of every OK result of uninstall: the
// machine holds no installation afterwards.
const UninstalledStage = "uninstalled"

// uninstallFacts is what the read-only checks of uninstall found.
type uninstallFacts struct {
	entries []paths.UninstallEntry
	// installed is set when an entry of entries exists or the service is
	// registered.
	installed bool
	// noEmployee says why there is no employee side to remove: no
	// state.json, or the registered employee no longer exists. It is ""
	// when there is one, described by the fields below.
	noEmployee string
	user       port.User
	// stateDir is the employee state directory state.json records; the
	// managed block of the device includes its ssh_config, or that of one of
	// the device's own employee state directories (see stateDirsOf).
	stateDir string
	deviceID string
	// tunnel is the tunnel name of the device.
	tunnel string
	// stateDirUnsafe says why the employee state directory is not to be
	// touched, or is "".
	stateDirUnsafe string
}

// Uninstall removes the installation:
//
//  1. Without root it answers NEEDS_ADMIN with the command to copy. With no
//     trace of an installation, an entry of paths.UninstallEntries or a
//     registered service, it answers OK and changes nothing.
//  2. It checks without changing anything (see inspectUninstall):
//     antirollback.json, the install directory, state.json and device.json
//     and the registered employee they name. A failure here is the result.
//  3. It takes the install lock, holding it to the end, and runs the checks
//     again: from here on only what it reads now counts.
//  4. It stops and removes the daemon service (see removeService). The
//     daemon takes its interface and routes down as it exits. When the
//     service cannot be removed, nothing else is changed (INTERNAL_ERROR).
//     Then it removes the temporary configurations of the legacy tunnel
//     that a run of wg-quick killed during a migration left behind
//     (Legacy.RemoveStaleConfigs): they hold its private key.
//  5. As the registered employee it looks, without changing anything, at
//     the legacy state of the device (see findLegacy): the result tells
//     what became of the legacy tunnel and how to connect again. Then it
//     archives the employee state directory without its private keys, at
//     both of its places when a reinstall stopped halfway left it there, and
//     those of the other devices that managed blocks in ~/.ssh/config
//     name, and removes the blocks of remotecc from ~/.ssh/config (see
//     removeEmployeeFiles). Every call of UserFS happens here, before
//     anything in versions/ is removed: the child of UserFS runs the
//     program file in versions/.
//  6. It removes the entries of paths.UninstallEntries, in their order;
//     state.json and device.json only once the employee side is done or
//     there is none and the temporary configurations are gone, so that
//     running uninstall again completes what failed. A state directory
//     recorded in state.json that is not the one of the device does not
//     hold them back (see archiveStateDirs). antirollback.json, the lock
//     files and the roots stay.
//
// The legacy tunnel, its state directory, its archives and its Include in
// ~/.ssh/config are never changed. A temporary configuration that stays or
// a failed employee step does not keep step 6 from running; the result is
// the code of the first step that failed, else INTERNAL_ERROR when an entry
// of the install directory stays. A state directory recorded in state.json
// that is not the one of the device is left as it is: a note names it
// whenever the employee side ran, since it may still hold a private key,
// and it makes the result STATE_PATH_UNSAFE only when nothing else failed.
// The detail lists what became of each step, with paths and reasons only,
// never the content of a file.
func Uninstall(deps Deps) Result {
	if deps.Env == nil || !deps.Env.Elevated() {
		cmd := sudoCommand("uninstall", nil)
		return Result{Code: codes.NeedsAdmin, Fields: map[string]any{"command": cmd},
			Detail: "uninstall needs root; run: " + cmd}
	}
	f, res := inspectUninstall(deps)
	if res != nil {
		return *res
	}
	// The lock lives in the data root, which a service registered without
	// it may lack.
	if _, err := deps.PrivFS.Lstat(deps.Roots.Data); errors.Is(err, fs.ErrNotExist) {
		if err := deps.PrivFS.MkdirAll(deps.Roots.Data, paths.ProgramDirMode); err != nil {
			return Result{Code: codes.InternalError, Detail: "cannot create the data root for the install lock: " + err.Error()}
		}
	}
	release, err := deps.Lock.Acquire()
	switch {
	case errors.Is(err, port.ErrInstanceHeld):
		return Result{Code: codes.InternalError, Detail: "another install or uninstall is running on this machine; wait for it to finish and run uninstall again"}
	case err != nil:
		return Result{Code: codes.InternalError, Detail: "cannot take the install lock: " + err.Error()}
	}
	defer release()
	// An install may have changed everything before the lock was free.
	if f, res = inspectUninstall(deps); res != nil {
		return *res
	}
	return removeInstallation(deps, f)
}

// inspectUninstall runs the checks of uninstall without changing anything.
// It returns the facts, or the result when uninstall stops here: OK when
// there is nothing to remove, else the failure.
func inspectUninstall(deps Deps) (*uninstallFacts, *Result) {
	fail := func(code codes.Code, d string) (*uninstallFacts, *Result) {
		return nil, &Result{Code: code, Detail: d}
	}
	entries, err := paths.UninstallEntries(deps.Roots)
	if err != nil {
		return fail(codes.InternalError, "no install directory is known: "+err.Error())
	}
	f := &uninstallFacts{entries: entries}
	for _, e := range entries {
		if _, err := deps.PrivFS.Lstat(e.Path); !errors.Is(err, fs.ErrNotExist) {
			f.installed = true
		}
	}
	status, err := deps.Service.Status()
	if err != nil {
		return fail(codes.InternalError, "cannot read the state of the daemon service: "+err.Error())
	}
	if status != port.ServiceNotInstalled {
		f.installed = true
	}
	if !f.installed {
		d := "remotecc is not installed on this machine; nothing was changed"
		if files, err := paths.StateFiles(deps.Roots); err == nil {
			if _, err := deps.PrivFS.Lstat(files.AntiRollback.Path); !errors.Is(err, fs.ErrNotExist) {
				d = "remotecc is already uninstalled: only antirollback.json and the lock files remain; nothing was changed"
			}
		}
		return nil, &Result{Code: codes.OK, Fields: map[string]any{"stage": UninstalledStage}, Detail: d}
	}

	// antirollback.json keeps old bundles and versions out after the
	// uninstall: it must be readable before anything goes.
	store, err := state.New(deps.PrivFS, deps.Roots)
	if err != nil {
		return fail(codes.InternalError, err.Error())
	}
	record, err := store.AntiRollback()
	if err == nil && record.SchemaVersion > state.SchemaVersion {
		// Read by its known fields alone, as AD-5 allows; but what a newer
		// version keeps beside it is not known.
		err = state.ErrNewerSchema
	}
	if err != nil {
		return fail(recordCode(err))
	}
	if err := paths.CheckInstall(deps.PrivFS, deps.Roots); err != nil {
		return fail(codes.InstallPathUnsafe, err.Error())
	}
	st, err := store.State()
	switch {
	case errors.Is(err, state.ErrNotInstalled):
		f.noEmployee = "there is no state.json, so no employee side to remove"
		return f, nil
	case err != nil:
		return fail(codes.InternalError, "state.json cannot be read, so the employee side is not known; it is not repaired automatically: "+err.Error())
	}
	dev, err := store.Device()
	switch {
	case errors.Is(err, state.ErrNotInstalled):
		return fail(codes.InternalError, "state.json exists but device.json does not, so the device of the employee side is not known")
	case err != nil:
		return fail(codes.InternalError, "device.json cannot be read, so the device of the employee side is not known: "+err.Error())
	}
	f.stateDir, f.deviceID, f.tunnel = st.EmployeeStateDir, dev.DeviceID, bundle.TunnelName(dev.DeviceID)
	if st.Employee.Kind != port.IdentityUID {
		return fail(codes.InternalError, fmt.Sprintf("state.json records the registered employee as %q, not by uid", st.Employee.Kind))
	}
	uid, err := strconv.ParseUint(st.Employee.Value, 10, 32)
	if err != nil {
		return fail(codes.InternalError, fmt.Sprintf("state.json records the uid %q", st.Employee.Value))
	}
	u, err := deps.Env.LookupUser(st.Employee.Value)
	switch {
	case errors.Is(err, port.ErrUnknownUser):
		f.noEmployee = fmt.Sprintf("the registered employee (uid %d) no longer exists, so the employee side is skipped", uid)
		return f, nil
	case err != nil:
		return fail(codes.InternalError, fmt.Sprintf("cannot look up the registered employee (uid %d): %v", uid, err))
	case uint64(u.UID) != uid || u.UID == 0:
		return fail(codes.InternalError, fmt.Sprintf("the uid %d of the registered employee resolves to the account %s (uid %d)", uid, u.Name, u.UID))
	}
	f.user = u
	if !slices.Contains(stateDirsOf(u.Home, dev.DeviceID), f.stateDir) {
		f.stateDirUnsafe = fmt.Sprintf("state.json records the employee state directory %q, not that of device %s below %s", f.stateDir, dev.DeviceID, u.Home)
	}
	return f, nil
}

// removeInstallation runs steps 4 to 6 of Uninstall under the install lock.
func removeInstallation(deps Deps, f *uninstallFacts) Result {
	fields := map[string]any{}
	var lines []string
	removed, err := removeService(deps)
	switch {
	case !removed && err != nil:
		return Result{Code: codes.InternalError, Fields: fields,
			Detail: "the daemon service could not be removed, so nothing else was changed: " + flat(err)}
	case err != nil:
		lines = append(lines, "service: removed, but: "+flat(err))
	case removed:
		lines = append(lines, "service: stopped and removed")
	default:
		lines = append(lines, "service: was not registered")
	}

	var code codes.Code
	var notes []string
	// What a run of wg-quick killed during a migration left: the private
	// key of the legacy tunnel in a temporary directory of root. Should one
	// stay, the state files stay too, so that running uninstall again
	// tries once more.
	staleLeft := false
	var staleKept []string
	stale, err := deps.Legacy.RemoveStaleConfigs()
	if len(stale) > 0 {
		lines = append(lines, "temporary configurations of the legacy tunnel: removed "+strings.Join(stale, ", "))
	}
	if err != nil {
		staleLeft, code = true, codes.InternalError
		lines = append(lines, "temporary configurations of the legacy tunnel: not removed: "+flat(err))
		if se := (*port.StaleConfigsError)(nil); errors.As(err, &se) {
			staleKept = se.Left
		}
	}

	// The employee side, before anything in versions/ goes.
	employeeDone := true
	failed := func(c codes.Code, line string) {
		if code == "" {
			code = c
		}
		employeeDone = false
		if line != "" {
			lines = append(lines, line)
		}
	}
	var advice *LegacyAdvice
	noteRecorded := false
	if f.noEmployee != "" {
		lines = append(lines, "employee side: "+f.noEmployee)
	} else if ufs, err := deps.UserFS(f.user); err != nil {
		failed(codes.InternalError, fmt.Sprintf("employee side: cannot act as %s: %v", f.user.Name, err))
	} else {
		e := &employeeFS{user: f.user, ufs: ufs}
		// Looked at before anything of the employee changes; whatever it
		// finds, or fails to, leaves the result code as it is.
		switch found, why := e.findLegacy(deps.Legacy, f.deviceID, f.tunnel); {
		case why != "":
			lines = append(lines, "legacy tunnel: the legacy state of device "+f.deviceID+" cannot be checked, so nothing is said of it; it was not touched: "+why)
		case found != nil:
			fields["legacy_tunnel"] = found.state
			advice = &found.advice
			lines = append(lines, "legacy tunnel: "+found.found+"; next step: "+found.advice.NextStep)
		}
		c, removed, unchecked, target := e.removeEmployeeFiles(f, deps.Clock.Now())
		lines = append(lines, removed...)
		for _, dir := range unchecked {
			notes = append(notes, notChecked(dir)+". Check it yourself.")
		}
		if c != "" {
			failed(c, "")
		}
		if target != "" {
			fields["archive"] = target
		}
		// archiveStateDirs left the recorded directory as it is, whatever
		// else failed; running uninstall again does not name it once the
		// state files are gone, so the person is told now, in a note that
		// recordedNote words once the result is known.
		noteRecorded = f.stateDirUnsafe != ""
	}

	// A recorded directory that is not the one of the device is left to the
	// employee: running uninstall again would find it the same, so the
	// state files go all the same (story 3.8). It makes the result
	// STATE_PATH_UNSAFE only when nothing else failed (see below).
	recordedLeft := code == "" && f.noEmployee == "" && f.stateDirUnsafe != ""

	files, err := paths.StateFiles(deps.Roots)
	if err != nil {
		if noteRecorded {
			notes = append(notes, recordedNote(f.stateDir, false))
		}
		return Result{Code: codes.InternalError, Fields: fields, Detail: joinLines(append(lines, err.Error())...), Notes: notes, Legacy: advice}
	}
	keepState := !employeeDone || staleLeft
	var left, kept []string
	known := map[string]bool{}
	for _, e := range f.entries {
		known[e.Path] = true
		if keepState && (e.Path == files.State.Path || e.Path == files.Device.Path) {
			if _, err := deps.PrivFS.Lstat(e.Path); err == nil {
				kept = append(kept, path.Base(e.Path))
			}
			continue
		}
		left = append(left, removeEntry(deps.PrivFS, e.Path, e.Kind, e.Contents)...)
	}
	if len(left) > 0 {
		lines = append(lines, "install directory: not removed: "+strings.Join(left, "; "))
	} else {
		lines = append(lines, "install directory: removed")
	}
	if len(kept) > 0 {
		lines = append(lines, strings.Join(kept, " and ")+" kept, so that running sudo remotecc uninstall again completes what failed")
	}
	// With neither state file kept, running uninstall again finds nothing
	// installed and does not reach the temporary configurations: the
	// person is told, in a note a terminal shows, how to remove them.
	if staleLeft && len(kept) == 0 {
		remove := "remove them yourself as named above"
		if len(staleKept) > 0 {
			remove = "remove them yourself: sudo rm -rf " + strings.Join(staleKept, " ")
		}
		lines = append(lines, "neither state.json nor device.json was kept, so running uninstall again does not retry the temporary configurations of the legacy tunnel; they hold its private key: "+remove)
		notes = append(notes, "A temporary configuration holding the private key of the legacy tunnel could not be removed, and running uninstall again does not retry it; "+remove)
	}
	lines = append(lines, "kept: antirollback.json and the lock files")
	if outside := outsideTable(deps, known); len(outside) > 0 {
		lines = append(lines, "not part of the installation, kept: "+strings.Join(outside, ", "))
	}
	// An entry that stays comes before the recorded directory: running
	// uninstall again removes it, while the directory is the employee's to
	// deal with either way.
	complete := false
	switch {
	case code != "":
	case len(left) > 0:
		code = codes.InternalError
	case recordedLeft:
		code, complete = codes.StatePathUnsafe, true
	default:
		code = codes.OK
		fields["stage"] = UninstalledStage
	}
	if noteRecorded {
		notes = append([]string{recordedNote(f.stateDir, complete)}, notes...)
	}
	res := Result{Code: code, Fields: fields, Detail: joinLines(lines...), Notes: notes, Legacy: advice}
	if complete {
		// Running uninstall again finds it uninstalled, so the next step
		// points at the note that names the directory instead of naming it
		// again.
		res.NextStep = "Uninstall is complete; check the directory named above yourself."
	}
	return res
}

// recordedNote is the note of an uninstall that left dir, the state
// directory that state.json named, which is not the one of the device: it
// may still hold a private key. When complete, the uninstall is otherwise
// done and the note says so first, since a script and --json read only
// stderr, where the next step of STATE_PATH_UNSAFE follows the notes.
func recordedNote(dir string, complete bool) string {
	note := "state.json named " + dir + ", which is not the employee state directory of this device; remotecc left that directory as it is. Check it yourself: it may still hold a private key."
	if complete {
		return "Uninstall is complete, but " + note
	}
	return note
}

// Values of the field legacy_tunnel of uninstall: what became of the legacy
// tunnel of the device, which the bootstrap script set up.
const (
	// LegacyRunning: the legacy tunnel runs.
	LegacyRunning = "running"
	// LegacyStopped: it does not run, and its legacy state directory is
	// there.
	LegacyStopped = "stopped"
	// LegacyMigrated: its legacy state directory is not there, but archives
	// of it are.
	LegacyMigrated = "migrated"
)

// The next steps of LegacyAdvice, worded like reconnectHint.
const (
	legacyKeepConnecting = "The legacy tunnel still runs; you can keep connecting the old way."
	legacyConnectOldWay  = "To connect the old way, run the connect command of the bootstrap script, or install remotecc again with the device bundle."
	legacyInstallAgain   = "To connect again, install remotecc again with the device bundle, or ask the administrator for a new one."
)

// legacyFinding is what uninstall found of the legacy tunnel of the device.
type legacyFinding struct {
	// state is the value of the field legacy_tunnel.
	state string
	// found says what was found, with paths, for the detail.
	found  string
	advice LegacyAdvice
}

// findLegacy looks, as the employee and without changing anything, at what
// the bootstrap script left for the device deviceID, whose tunnel name is
// tunnel. The first case that holds counts:
//
//   - the legacy state directory of the device is there and legacy.Find
//     finds the tunnel running (LegacyRunning): the employee can keep
//     connecting the old way;
//   - the legacy state directory is there (LegacyStopped): the connect
//     command of the bootstrap script can bring the tunnel back only while
//     the directory still holds <tunnel>.conf, which archiving removes
//     before any other key (keyFiles puts it first), so that an archive
//     that failed halfway never leaves it beside keys that are gone;
//     otherwise only a new install can;
//   - the legacy archive directory holds archives of the device
//     (LegacyMigrated): the keys of the legacy tunnel are gone, so only a
//     new install can.
//
// legacy.Find is called only when the legacy state directory is there. It
// returns nil when none of the cases holds, and why with a nil finding when
// what is there cannot be checked.
func (e *employeeFS) findLegacy(legacy port.LegacyTunnel, deviceID, tunnel string) (*legacyFinding, string) {
	home := e.user.Home
	dir, err1 := paths.LegacyDeviceDir(home, deviceID)
	conf, err2 := paths.LegacyConf(home, deviceID, tunnel)
	if err := errors.Join(err1, err2); err != nil {
		return nil, fmt.Sprintf("no legacy state directory of %s below %q: %v", deviceID, home, err)
	}
	st, err := e.ufs.Inspect(dir)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return e.findLegacyArchives(deviceID)
	case err != nil:
		return nil, e.pathStep("describe", dir, err).why
	case !st.Mode.IsDir():
		return nil, dir + " is not a directory"
	}
	info, running, err := legacy.Find(tunnel)
	switch {
	case err != nil:
		return nil, fmt.Sprintf("cannot look for a running tunnel %s: %v", tunnel, err)
	case running:
		return &legacyFinding{
			state:  LegacyRunning,
			found:  fmt.Sprintf("the legacy tunnel %s runs on %s and was not touched", tunnel, info.Interface),
			advice: LegacyAdvice{Situation: "Legacy tunnel: still running; uninstall left it as it was.", NextStep: legacyKeepConnecting},
		}, ""
	}
	haveConf := false
	switch cst, err := e.ufs.Inspect(conf); {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return nil, e.pathStep("describe", conf, err).why
	default:
		haveConf = cst.Mode.IsRegular()
	}
	if haveConf {
		return &legacyFinding{
			state:  LegacyStopped,
			found:  fmt.Sprintf("the legacy tunnel %s does not run; its legacy state directory %s is there with %s", tunnel, dir, path.Base(conf)),
			advice: LegacyAdvice{Situation: "Legacy tunnel: stopped; its files from the bootstrap script are still there.", NextStep: legacyConnectOldWay},
		}, ""
	}
	return &legacyFinding{
		state:  LegacyStopped,
		found:  fmt.Sprintf("the legacy tunnel %s does not run; its legacy state directory %s is there without %s", tunnel, dir, path.Base(conf)),
		advice: LegacyAdvice{Situation: "Legacy tunnel: stopped, and its configuration is no longer there.", NextStep: legacyInstallAgain},
	}, ""
}

// findLegacyArchives is findLegacy once the legacy state directory of
// deviceID is not there: it lists the archives of the device in the legacy
// archive directory (paths.IsLegacyArchiveOf).
func (e *employeeFS) findLegacyArchives(deviceID string) (*legacyFinding, string) {
	archive, err := paths.LegacyArchiveDir(e.user.Home)
	if err != nil {
		return nil, fmt.Sprintf("no legacy archive directory below %q: %v", e.user.Home, err)
	}
	st, err := e.ufs.Inspect(archive)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, ""
	case err != nil:
		return nil, e.pathStep("describe", archive, err).why
	case !st.Mode.IsDir():
		return nil, archive + " is not a directory"
	}
	entries, err := e.ufs.ReadDir(archive)
	if err != nil {
		return nil, e.pathStep("list", archive, err).why
	}
	var mine []string
	for _, x := range entries {
		if paths.IsLegacyArchiveOf(x.Name(), deviceID) {
			mine = append(mine, x.Name())
		}
	}
	if len(mine) == 0 {
		return nil, ""
	}
	return &legacyFinding{
		state:  LegacyMigrated,
		found:  fmt.Sprintf("the legacy state directory of %s is not there, but %s holds its archives %s", deviceID, archive, strings.Join(mine, ", ")),
		advice: LegacyAdvice{Situation: "Legacy tunnel: replaced; only archives of its files remain.", NextStep: legacyInstallAgain},
	}, ""
}

// outsideTable lists the entries of the roots that are neither in known,
// the paths of the entries uninstall removes, nor kept files.
func outsideTable(deps Deps, known map[string]bool) []string {
	kept, _ := paths.KeptFiles(deps.Roots)
	for _, k := range kept {
		known[k] = true
	}
	var out []string
	dirs := []string{path.Clean(deps.Roots.Program)}
	if d := path.Clean(deps.Roots.Data); d != dirs[0] {
		dirs = append(dirs, d)
	}
	for _, dir := range dirs {
		list, err := deps.PrivFS.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, d := range list {
			if p := path.Join(dir, d.Name()); !known[p] {
				out = append(out, p)
			}
		}
	}
	return out
}

// removeEntry removes the entry p of the install directory, of kind, and
// first what it holds as contents describe, through privFS. It checks the
// kind of p and of everything in it with Lstat and never follows a link: an
// entry of another kind, or one that contents do not describe, stays, and
// so does the directory that holds it. It returns what it left, with why.
func removeEntry(privFS port.PrivFS, p string, kind paths.Kind, contents []paths.UninstallContent) []string {
	info, err := privFS.Lstat(p)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil
	case err != nil:
		return []string{p + " (cannot be described: " + err.Error() + ")"}
	case !kind.Is(info.Mode()):
		return []string{p + " (is not a " + kind.String() + ")"}
	}
	var left []string
	if kind == paths.KindDir {
		list, err := privFS.ReadDir(p)
		if err != nil {
			return []string{p + " (cannot be listed: " + err.Error() + ")"}
		}
		for _, d := range list {
			child := path.Join(p, d.Name())
			ci, err := privFS.Lstat(child)
			if err != nil {
				left = append(left, child+" (cannot be described: "+err.Error()+")")
				continue
			}
			c, ok := matchContent(contents, d.Name(), ci.Mode())
			if !ok {
				left = append(left, child+" (not part of the installation)")
				continue
			}
			left = append(left, removeEntry(privFS, child, c.Kind, c.Contents)...)
		}
		if len(left) > 0 {
			return left
		}
	}
	if err := privFS.Remove(p); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return []string{p + " (cannot be removed: " + err.Error() + ")"}
	}
	return nil
}

func matchContent(contents []paths.UninstallContent, name string, m fs.FileMode) (paths.UninstallContent, bool) {
	for _, c := range contents {
		if c.Matches(name, m) {
			return c, true
		}
	}
	return paths.UninstallContent{}, false
}

// removeEmployeeFiles removes, as the employee, what remotecc keeps of her
// (R4): it archives the employee state directory of f (see
// archiveStateDirs), then those of the other devices whose managed blocks
// ~/.ssh/config holds (see archiveOthers), and last rewrites ~/.ssh/config
// once, without every block of the current device, wherever it is, and
// without the blocks of the other devices whose directory was archived or
// was not there. A block of the current device includes the ssh_config of
// the employee state directory that state.json records, or that of one of
// the device's own (see stateDirsOf): they are found by their paths, so that
// running uninstall again needs no block of them.
//
// A ~/.ssh/config that cannot be read, or a block whose shape or Include
// is not known, leaves the file as it is and the other devices untouched;
// the directories of the current device are archived all the same. It returns
// "" or the code of the first failure, the codes of ~/.ssh/config before
// those of the directories, the lines of the detail, the directories of the
// current device that were not checked (see archiveStateDirs) and where the
// directory of the current device was archived, or "".
func (e *employeeFS) removeEmployeeFiles(f *uninstallFacts, now time.Time) (code codes.Code, lines, unchecked []string, target string) {
	var current []string
	for _, dir := range append([]string{f.stateDir}, stateDirsOf(e.user.Home, f.deviceID)...) {
		if files, err := paths.EmployeeFiles(dir); err == nil {
			current = append(current, files.SSHConfig)
		}
	}
	blocks, sshCode, sshWhy := e.readBlocks(current)
	dirCode, lines, unchecked, target := e.archiveStateDirs(f, now)
	if blocks != nil {
		others := e.archiveOthers(blocks, f.deviceID, now)
		lines = append(lines, others.lines...)
		if dirCode == "" {
			dirCode = others.code
		}
		sshCode, sshWhy = e.removeBlocks(blocks, f.deviceID, func(i int) bool {
			o := blocks.owners[i]
			return o.id == "" || others.gone[o.id]
		})
	}
	if sshWhy != "" {
		lines = append(lines, sshConfigStep+sshWhy)
	}
	if sshCode != "" {
		return sshCode, lines, unchecked, target
	}
	return dirCode, lines, unchecked, target
}

// archiveStateDirs moves the employee state directory of f to
// paths.EmployeeArchiveTarget at now, without its private keys, as the
// employee (see checkArchive and archiveChecked): the one state.json
// records, and the one at the other place of the device (see stateDirsOf)
// when it is there too, as after a reinstall that stopped before it cleaned
// up. Each is archived whatever came of the other. When state.json records
// a directory that is not one of the device below the home directory, that
// one stays as it is and those of the device are archived instead;
// Uninstall names it in a note and still removes the state files, and
// answers STATE_PATH_UNSAFE for it when no other step failed (story 3.8).
// A place that state.json does not record and that is behind a symbolic link
// is skipped and returned in unchecked (see behindLink). With no directory
// there is nothing to do. It returns "" or the code of the first failure, a
// line for each directory, and the target of the
// recorded directory, or of the other when the recorded one is not there.
func (e *employeeFS) archiveStateDirs(f *uninstallFacts, now time.Time) (code codes.Code, lines, unchecked []string, target string) {
	const step = "employee state directory: "
	dirs := stateDirsOf(e.user.Home, f.deviceID)
	if f.stateDirUnsafe != "" {
		lines = append(lines, step+"not touched: "+f.stateDirUnsafe)
		if len(dirs) == 0 {
			return "", append(lines, step+"the directory of device "+f.deviceID+" cannot be named"), nil, ""
		}
	} else if f.stateDir != dirs[0] {
		slices.Reverse(dirs)
	}
	noFirst := false
	for i, dir := range dirs {
		if (i > 0 || f.stateDirUnsafe != "") && e.behindLink(dir) {
			noFirst = noFirst || i == 0
			lines, unchecked = append(lines, step+notChecked(dir)), append(unchecked, dir)
			continue
		}
		a, s := e.checkArchive(dir, f.deviceID, now)
		if s == nil && a != nil {
			s = e.archiveChecked(a)
		}
		switch {
		case s != nil:
			if code == "" {
				code = s.code
			}
			lines = append(lines, step+dir+" was not archived: "+s.why)
		case a != nil:
			if i == 0 || noFirst {
				target = a.target
			}
			lines = append(lines, step+dir+" was archived to "+a.target+" without its private keys")
		case i == 0:
			noFirst = true
			lines = append(lines, step+"there is no "+dir)
		}
	}
	return code, lines, unchecked, target
}

// stateArchive is an employee state directory that checkArchive found ready
// to be archived.
type stateArchive struct {
	dir string
	// archive is the archive directory, which is made when it is not there
	// (haveArchive), and target the name dir takes in it.
	archive, target string
	haveArchive     bool
	// keys are the files of dir that hold a private key (see keyFiles).
	keys []string
}

// checkArchive checks, as the employee and without changing anything, that
// the employee state directory dir of the device deviceID can be archived
// at now, to paths.EmployeeArchiveTarget: dir must be a directory of the
// employee with mode 0700 holding only plain files (see keyFiles); the
// archive directory, when it exists, a directory of the employee with mode
// 0700; and the target must not exist. Otherwise it returns the step that
// failed (STATE_PATH_UNSAFE, or INTERNAL_ERROR for what cannot be read). It
// returns neither when there is no dir. install and uninstall check this
// way before they archive the directory of any device.
func (e *employeeFS) checkArchive(dir, deviceID string, now time.Time) (*stateArchive, *archiveStep) {
	st, exists, s := e.inspectOwned(dir, true)
	switch {
	case s != nil:
		return nil, s
	case !exists:
		return nil, nil
	case st.Mode.Perm() != paths.EmployeeStateDirMode:
		return nil, unsafeStep(fmt.Sprintf("%s has the mode %v, not %v", dir, st.Mode.Perm(), paths.EmployeeStateDirMode))
	}
	archive, err := paths.EmployeeArchiveDir(dir)
	if err != nil {
		return nil, internalStep(err.Error())
	}
	archSt, haveArchive, s := e.inspectOwned(archive, true)
	switch {
	case s != nil:
		return nil, s
	case haveArchive && archSt.Mode.Perm() != paths.EmployeeStateDirMode:
		return nil, unsafeStep(fmt.Sprintf("%s has the mode %v, not %v", archive, archSt.Mode.Perm(), paths.EmployeeStateDirMode))
	}
	target, err := paths.EmployeeArchiveTarget(dir, now)
	if err != nil {
		return nil, internalStep(err.Error())
	}
	switch _, err := e.ufs.Inspect(target); {
	case err == nil:
		return nil, unsafeStep(target + " exists already and is not overwritten")
	case !errors.Is(err, fs.ErrNotExist):
		return nil, e.pathStep("describe", target, err)
	}
	keys, s := e.keyFiles(dir, bundle.TunnelName(deviceID))
	if s != nil {
		return nil, s
	}
	return &stateArchive{dir: dir, archive: archive, target: target, haveArchive: haveArchive, keys: keys}, nil
}

// archiveChecked archives a, which checkArchive found ready: it makes and
// checks the archive directory first, so that a failure there leaves the
// directory as it was, then removes the private keys and moves the
// directory. A target that came to exist meanwhile is not overwritten
// (INTERNAL_ERROR).
func (e *employeeFS) archiveChecked(a *stateArchive) *archiveStep {
	if s := e.ensureArchive(a.archive, a.haveArchive); s != nil {
		return s
	}
	if s := e.removeFiles(a.keys); s != nil {
		return s
	}
	return e.rename(a.dir, a.target)
}
