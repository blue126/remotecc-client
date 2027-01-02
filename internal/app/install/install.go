package install

import (
	"errors"
	"fmt"
	"io/fs"
	"strconv"
	"strings"

	"github.com/blue126/remotecc-client/internal/buildinfo"
	"github.com/blue126/remotecc-client/internal/core/bundle"
	"github.com/blue126/remotecc-client/internal/core/codes"
	"github.com/blue126/remotecc-client/internal/core/paths"
	"github.com/blue126/remotecc-client/internal/core/state"
	"github.com/blue126/remotecc-client/internal/core/trust"
	"github.com/blue126/remotecc-client/internal/core/update"
	"github.com/blue126/remotecc-client/internal/port"
)

// DevBuildWarning is the note of an install of a development build that
// --allow-dev-build let through.
const DevBuildWarning = "Warning: this is a development build, not for the pilot."

// Request is what the install command was given.
type Request struct {
	// Args are the arguments after "install" as they were typed. A
	// NEEDS_ADMIN result repeats them in the command to copy.
	Args []string
	// BundlePath is the absolute path of device-bundle.zip, or "" to look
	// in the downloads directory of the registered employee.
	BundlePath string
	// User is the account given with --user, or "" for the one that ran
	// sudo.
	User string
	// AllowDevBuild is --allow-dev-build.
	AllowDevBuild bool
}

// Result is the outcome of an install, for the CLI to write out.
type Result struct {
	Code codes.Code
	// Fields are non-secret fields of the JSON line.
	Fields map[string]any
	// Notes are sentences for the employee, such as warnings and reminders.
	// A terminal shows them; they never hold technical detail.
	Notes []string
	// Detail is the technical reason, in English. A terminal shows it only
	// with --verbose; it is recorded in install.log.
	Detail string
	// LogPath is the install.log this run was recorded in, or "" when it
	// was not recorded.
	LogPath string
	// NextStep, when set, replaces the next step of the result code for a
	// person. Install sets it when what other devices left on this Mac
	// could not be cleaned up (see cleanOtherDevices): it says which device,
	// what is wrong, and to run install again once that is fixed. Uninstall
	// sets it when it is complete but left the state directory that
	// state.json named, which is not the device's (story 3.8): a note names
	// that directory, and the next step says to check it.
	NextStep string
	// Legacy, set by uninstall when the device has legacy state, is what a
	// person is told of the legacy tunnel; the field legacy_tunnel names
	// the case for scripts, and the detail says both too.
	Legacy *LegacyAdvice
}

// LegacyAdvice is what uninstall tells a person of the legacy tunnel of the
// device, in English.
type LegacyAdvice struct {
	// Situation is one line on what became of the legacy tunnel.
	Situation string
	// NextStep says how the employee connects to the workspace again.
	NextStep string
}

// Deps are the ports of install.
type Deps struct {
	// Version is the semver of this build.
	Version string
	// OS and Arch are the platform of this build, as Go names it.
	OS, Arch string
	// UpdateKeys verify the release manifest beside the running binary, as
	// they verify that of an update.
	UpdateKeys trust.ReleaseKeys
	// Roots are the install directory.
	Roots paths.Roots
	Env   port.Env
	// PrivFS reaches the install directory, and the running binary with the
	// release manifest and signature beside it, which may be anywhere. It
	// reads no other path of the employee.
	PrivFS port.PrivFS
	// UserFS returns the UserFS that acts as u. Every file of the employee,
	// the device bundle included, is read through it.
	UserFS func(u port.User) (port.UserFS, error)
	// Service is the LaunchDaemon of the daemon.
	Service port.Service
	// Legacy finds a running tunnel of the bundle's tunnel name, reads
	// which interfaces hold the workspace and device addresses, and stops
	// and restores a confirmed legacy tunnel during the migration.
	Legacy port.LegacyTunnel
	// Lock is the lock of paths.InstallLockFile, which install and
	// uninstall hold while they change the install directory.
	Lock port.InstanceLock
	// Executable is the absolute path of the running binary, without
	// symbolic links. It is copied into the install directory.
	Executable string
	// Control reaches the daemon as root, to wait for its tunnel.
	Control port.ControlDialer
	// Procs runs remotecc verify as the registered employee.
	Procs port.ProcRunner
	// Clock times the wait for the tunnel and the lines of install.log.
	Clock port.Clock
}

// plan is a validated install: everything prepare needs, and nothing written
// yet.
type plan struct {
	// employeeFS holds the registered employee, the UserFS that acts as
	// her and the lines of install.log.
	employeeFS
	bundle *bundle.Bundle
	name   string
	// stateDir is the employee state directory this install writes and
	// records. earlierDir is where earlier versions of the client had it;
	// what is there goes once verify passed (see cleanEarlierDir).
	stateDir, earlierDir string
	store                *state.Store
	devBuild             bool
	// own is what prepare installs as the program.
	own ownFiles
	// fields are those of every result from here on.
	fields map[string]any
	// warnings are the notes of every result from here on, in English like
	// every other output; install.log records them too.
	warnings []string
	// technical are lines in English that every result from here on adds
	// to its detail.
	technical []string
	// logLines are lines for install.log that validate found, written once
	// log exists.
	logLines []string
	// legacy is the running legacy tunnel confirmed as this device's, which
	// the migration takes down, or nil. legacyConf is its configuration and
	// legacyTools the programs that stop and restore it; both are set
	// whenever legacy is. Run clears legacyConf at its end.
	legacy      *port.LegacyInfo
	legacyConf  *port.LegacyConf
	legacyTools port.LegacyTools
	// legacyStopped is set once the legacy tunnel is being taken down: from
	// then on every failure rolls back (see rollback).
	legacyStopped bool
	// routesDeferred is set when validate found the daemon running and
	// left the check of the addresses to prepare, after the daemon, whose
	// interface holds them, is stopped.
	routesDeferred bool
}

// Run installs: it validates without changing anything, and only when every
// check passes prepares the install directory, writes the files of the
// employee, starts the daemon and verifies the connection as the employee.
// See validate, prepare and finish. Once the install directory has a logs
// directory, the run is recorded in logs/install.log.
func Run(deps Deps, req Request) Result {
	p, res := validate(deps, req)
	if res != nil {
		return *res
	}
	defer p.clearSecrets()
	p.log = newInstallLog(deps.Clock)
	p.log.add("install %s for %s, device %s", deps.Version, p.user.Name, p.bundle.DeviceID)
	for _, w := range p.warnings {
		p.log.add("%s", w)
	}
	for _, l := range p.logLines {
		p.log.add("%s", l)
	}
	out := prepare(deps, p, func(prior port.ServiceStatus) Result {
		return p.withEarlierDirNote(finish(deps, p, prior))
	})
	p.log.add("result %s", out.Code)
	if out.Detail != "" {
		p.log.add("detail: %s", out.Detail)
	}
	logPath, w := p.log.write(deps.PrivFS, deps.Roots)
	if w != "" {
		out.Detail = joinLines(out.Detail, w)
	}
	out.LogPath = logPath
	return out
}

// sudoCommand is the command that repeats the subcommand verb (install or
// uninstall) with sudo, quoted for a POSIX shell so that it can be copied as
// it is.
func sudoCommand(verb string, args []string) string {
	parts := []string{"sudo", "remotecc", verb}
	for _, a := range args {
		parts = append(parts, shellQuote(a))
	}
	return strings.Join(parts, " ")
}

// shellQuote leaves a word of safe characters as it is and puts anything
// else in single quotes.
func shellQuote(s string) string {
	if s != "" && strings.Trim(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_./=:@+,%") == "" {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// fail returns a result with the fields, warnings and technical lines
// gathered so far.
func (p *plan) fail(code codes.Code, detail string) *Result {
	return &Result{Code: code, Fields: p.fields, Notes: p.notes(), Detail: p.detail(detail)}
}

// notes returns the notes of the warnings, followed by more.
func (p *plan) notes(more ...string) []string {
	return append(append([]string(nil), p.warnings...), more...)
}

// detail puts the technical lines after d.
func (p *plan) detail(d string) string {
	return joinLines(append([]string{d}, p.technical...)...)
}

// clearSecrets overwrites the private key of the legacy tunnel that the
// plan holds (AD-12).
func (p *plan) clearSecrets() {
	if p.legacyConf != nil {
		p.legacyConf.Clear()
	}
}

// validate runs the checks of install in their order and returns the first
// failure; see checks. A plan that fails holds no secret afterwards.
func validate(deps Deps, req Request) (*plan, *Result) {
	p := &plan{fields: map[string]any{}}
	out, res := p.checks(deps, req)
	if res != nil {
		p.clearSecrets()
	}
	return out, res
}

// checks runs the checks of install in their order and returns the first
// failure. It changes nothing: it reads the install directory through
// PrivFS, the files of the employee through UserFS and the network through
// Find and Occupants of LegacyTunnel; for a confirmed legacy tunnel it calls
// Restorable, which looks for the programs that restore it and runs
// <bash> --version as root. It asks the service manager once for the state
// of the daemon service, which it does not change. It writes nothing and
// does not take the install lock.
func (p *plan) checks(deps Deps, req Request) (*plan, *Result) {
	// 1. Elevated.
	if !deps.Env.Elevated() {
		cmd := sudoCommand("install", req.Args)
		return nil, &Result{Code: codes.NeedsAdmin, Fields: map[string]any{"command": cmd},
			Detail: "install needs root; run: " + cmd}
	}
	// 2. The registered employee.
	u, res := registeredUser(deps.Env, req.User)
	if res != nil {
		return nil, res
	}
	p.user = u
	p.fields["user"] = u.Name
	// 3. A development build.
	if deps.Version == buildinfo.DevVersion {
		if !req.AllowDevBuild {
			return nil, p.fail(codes.DevBuildRefused, "this is a development build ("+buildinfo.DevVersion+"); add --allow-dev-build to install it anyway")
		}
		p.devBuild = true
		p.fields["dev_build"] = true
		p.warnings = append(p.warnings, DevBuildWarning)
	}
	// 3b. The program itself, read once. Only the bytes in memory count from
	// here on.
	if res := p.readProgram(deps); res != nil {
		return nil, res
	}
	// 4. The device bundle, read once through the employee.
	ufs, err := deps.UserFS(u)
	if err != nil {
		return nil, p.fail(codes.InternalError, fmt.Sprintf("cannot act as %s: %v", u.Name, err))
	}
	p.ufs = ufs
	found, res := locate(ufs, u.Home, req.BundlePath)
	if res != nil {
		for k, v := range res.Fields {
			p.fields[k] = v
		}
		return nil, p.fail(res.Code, res.Detail)
	}
	p.name = found.name
	p.fields["bundle"] = found.name
	// 5. The bundle itself. Only the bytes in memory count from here on.
	b, err := VerifyBundle(found.zip, found.digest)
	clear(found.zip)
	var be *bundle.Error
	switch {
	case errors.As(err, &be):
		return nil, p.fail(be.Code, be.Error())
	case err != nil:
		return nil, p.fail(codes.InternalError, err.Error())
	}
	p.bundle = b
	p.fields["device_id"] = b.DeviceID
	// 6 and 7. antirollback.json: superseded, then downgraded.
	if res := p.checkRecord(deps); res != nil {
		return nil, res
	}
	// 8. The install directory, if it exists.
	if err := paths.CheckInstall(deps.PrivFS, deps.Roots); err != nil {
		return nil, p.fail(codes.InstallPathUnsafe, err.Error())
	}
	// 9. The employee state directory and its parents, and those of its
	// earlier location.
	if res := p.checkStateDirs(ufs); res != nil {
		return nil, nothingChanged(res)
	}
	// 10. A running tunnel of the bundle's tunnel name must be this
	// device's, and one that can be restored.
	if res := p.checkLegacy(deps); res != nil {
		return nil, res
	}
	// 11. No other interface may hold the workspace or the device address.
	// A running daemon holds them itself: then prepare checks once it is
	// stopped.
	status, err := deps.Service.Status()
	if err != nil {
		return nil, p.fail(codes.InternalError, "cannot read the state of the daemon service: "+err.Error())
	}
	if status == port.ServiceRunning {
		p.routesDeferred = true
	} else if code, d := p.checkRoutes(deps); code != "" {
		return nil, p.fail(code, d)
	}
	return p, nil
}

// registeredUser returns the account given with --user, or else the one
// that ran sudo.
func registeredUser(env port.Env, name string) (port.User, *Result) {
	unknown := func(d string) (port.User, *Result) {
		return port.User{}, &Result{Code: codes.RegisteredUserUnknown, Detail: d}
	}
	if name == "" {
		id, err := env.RegisteredUserSource()
		if err != nil || id.Kind != port.IdentityUID {
			return unknown("no account ran install through sudo; name the employee with --user <account>")
		}
		name = id.Value
	}
	u, err := env.LookupUser(name)
	switch {
	case errors.Is(err, port.ErrUnknownUser):
		return unknown(fmt.Sprintf("there is no account %q", name))
	case err != nil:
		return unknown(fmt.Sprintf("cannot look up the account %q: %v", name, err))
	case u.UID == 0:
		return unknown(fmt.Sprintf("the account %q is root, which cannot be the registered employee; name the employee with --user <account>", u.Name))
	}
	return u, nil
}

// checkRecord runs steps 6 and 7 on antirollback.json.
func (p *plan) checkRecord(deps Deps) *Result {
	store, err := state.New(deps.PrivFS, deps.Roots)
	if err != nil {
		return p.fail(codes.InternalError, err.Error())
	}
	p.store = store
	record, err := store.AntiRollback()
	if err != nil {
		return p.recordError(err)
	}
	at, seen, err := store.IssuedAt(p.bundle.DeviceID)
	if err != nil {
		return p.recordError(err)
	}
	if seen && p.bundle.IssuedAt.Before(at) {
		return p.fail(codes.BundleSuperseded, fmt.Sprintf("the bundle of %s was issued at %s, before the one already seen, issued at %s",
			p.bundle.DeviceID, p.bundle.IssuedAt.UTC().Format("2006-01-02T15:04:05Z"), at.UTC().Format("2006-01-02T15:04:05Z")))
	}
	if code, d := versionProblem(deps, record.HighestRelease); code != "" {
		return p.fail(code, d)
	}
	return nil
}

// versionProblem is step 7: a version lower than highest, the highest
// verified release, is refused, unless it is the very one current points at.
// After an update that was undone, that is the version that works, and a new
// device bundle has to be installed with it (AD-15). current is read each
// time: the daemon may switch it. The code is empty when this version may be
// installed.
func versionProblem(deps Deps, highest string) (codes.Code, string) {
	version := deps.Version
	down, err := update.IsDowngrade(version, highest)
	switch {
	case errors.Is(err, update.ErrVersion):
		return codes.InternalError, fmt.Sprintf("cannot compare the version %q with the highest verified release %q", version, highest)
	case err != nil:
		return codes.InternalError, err.Error()
	case down && currentVersion(deps) != version:
		return codes.InstallDowngradeRejected, fmt.Sprintf("this is version %s; this machine has already verified %s", version, highest)
	}
	return "", ""
}

// currentVersion returns the version that current points at, or "" when there
// is none or it cannot be told.
func currentVersion(deps Deps) string {
	link, _, err := paths.CurrentLink(deps.Roots, deps.Version)
	if err != nil {
		return ""
	}
	target, err := deps.PrivFS.Readlink(link)
	if err != nil {
		return ""
	}
	version, _ := paths.LinkVersion(deps.Roots, target)
	return version
}

// recordError is the result for antirollback.json that cannot be used. It
// is not repaired: the record is what keeps old bundles and versions out.
func (p *plan) recordError(err error) *Result { return p.fail(recordCode(err)) }

// recordCode is the code and the detail for antirollback.json that cannot
// be used, for install and uninstall alike.
func recordCode(err error) (codes.Code, string) {
	switch {
	case errors.Is(err, state.ErrCorrupt), errors.Is(err, state.ErrTooLarge):
		return codes.InternalError, "antirollback.json in the install directory is corrupt or missing although an installation exists; " +
			"it is not repaired automatically: follow the recovery steps of the operations handbook"
	case errors.Is(err, state.ErrNewerSchema):
		return codes.InstallDowngradeRejected, "the state files were written by a newer version of remotecc"
	}
	return codes.InternalError, "cannot read antirollback.json: " + err.Error()
}

// nothingChangedNote is the note of a failed step 9.
const nothingChangedNote = "Nothing was changed."

// nothingChanged says, in a note of res, that nothing was changed: a
// terminal shows it, and scripts read it on stderr. STATE_PATH_UNSAFE also
// comes after files were written or the tunnel was installed, so its
// meaning cannot say so; step 9 still can (stories 3.7, 3.8).
func nothingChanged(res *Result) *Result {
	res.Notes = append(res.Notes, nothingChangedNote)
	return res
}

// checkStateDirs is step 9: it names the employee state directory and its
// earlier location, and checks both (see checkStateDir). The earlier one is
// checked although nothing is written there: install removes what it holds
// once the tunnel is verified, and must be able to tell what is there.
func (p *plan) checkStateDirs(ufs port.UserFS) *Result {
	home, id := p.user.Home, p.bundle.DeviceID
	for _, l := range []struct {
		dir     *string
		of      func(home, deviceID string) (string, error)
		parents func(home string) ([]string, error)
	}{
		{&p.stateDir, paths.EmployeeStateDir, paths.EmployeeStateParents},
		{&p.earlierDir, paths.EarlierEmployeeStateDir, paths.EarlierEmployeeStateParents},
	} {
		dir, err1 := l.of(home, id)
		parents, err2 := l.parents(home)
		if err := errors.Join(err1, err2); err != nil {
			return p.fail(codes.StatePathUnsafe, fmt.Sprintf("no employee state directory below %q: %v", home, err))
		}
		*l.dir = dir
		if res := p.checkStateDir(ufs, append(parents, dir)); res != nil {
			return res
		}
	}
	return nil
}

// checkStateDir checks dirs, the chain from the home directory down to an
// employee state directory: nothing that exists may be a symbolic link,
// something other than a directory, or owned by another account. What does
// not exist yet passes: finish creates it as the employee.
func (p *plan) checkStateDir(ufs port.UserFS, dirs []string) *Result {
	unsafe := func(d, why string) *Result {
		return p.fail(codes.StatePathUnsafe, fmt.Sprintf("%s %s", d, why))
	}
	for _, d := range dirs {
		info, err := ufs.Lstat(d)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			return nil
		case errors.Is(err, port.ErrSymlink):
			return unsafe(d, "is or passes through a symbolic link")
		case err != nil:
			return unsafe(d, fmt.Sprintf("cannot be described as %s: %v", p.user.Name, err))
		case !info.IsDir():
			return unsafe(d, "is not a directory")
		}
		uid, _, err := ufs.Owner(d)
		switch {
		case errors.Is(err, port.ErrSymlink):
			return unsafe(d, "is or passes through a symbolic link")
		case err != nil:
			return unsafe(d, fmt.Sprintf("its owner cannot be read as %s: %v", p.user.Name, err))
		case uid != p.user.UID:
			return unsafe(d, fmt.Sprintf("is owned by uid %d, not by %s (uid %d)", uid, p.user.Name, p.user.UID))
		}
	}
	return nil
}

// employee is the registered employee as state.json records it.
func employee(u port.User) state.Employee {
	return state.Employee{Kind: port.IdentityUID, Value: strconv.FormatUint(uint64(u.UID), 10)}
}
