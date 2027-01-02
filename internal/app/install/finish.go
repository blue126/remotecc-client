package install

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/blue126/remotecc-client/internal/core/codes"
	"github.com/blue126/remotecc-client/internal/core/control"
	"github.com/blue126/remotecc-client/internal/core/paths"
	"github.com/blue126/remotecc-client/internal/core/sshconfig"
	"github.com/blue126/remotecc-client/internal/core/verify"
	"github.com/blue126/remotecc-client/internal/port"
)

// Timing of the switch-over.
const (
	// TunnelWait is how long install waits for the tunnel to come up after
	// the daemon was started: up, with a recent handshake.
	TunnelWait = 120 * time.Second
	// handshakeFresh is how old the handshake that waitTunnel accepts may be:
	// the window of remotecc verify (verify.HandshakeWindow), so that verify
	// does not fail at once on the handshake install accepted.
	handshakeFresh = 180 * time.Second
	// statusInterval is the time between two status queries.
	statusInterval = time.Second
	// statusTimeout bounds one status query.
	statusTimeout = 5 * time.Second
	// verifyTimeout bounds remotecc verify, which runs ssh.
	verifyTimeout = 3 * time.Minute
)

// verifyArg is the command install runs as the employee.
const verifyArg = "verify"

// verifyPATH is the PATH of remotecc verify: system directories only.
const verifyPATH = "/usr/bin:/bin:/usr/sbin:/sbin"

// LoginItemsReminder is the note of a successful install.
const LoginItemsReminder = "Do not turn remotecc off under System Settings > General > Login Items & Extensions: the tunnel would no longer start by itself."

// finish runs after prepare, under the install lock, with the state of the
// service before this run:
//
//  1. As the employee it creates the employee state directory (0700) and
//     writes client-key, known_hosts and the ssh_config of the device
//     (0600). A failure here stops the install before the daemon starts.
//  2. It starts the daemon unless prepare restarted it, and waits up to
//     TunnelWait for the tunnel to be up with a recent handshake: "up" alone
//     only says the device is configured, so a Hub that cannot be reached
//     would pass. When that fails on a first install, the service is
//     stopped and removed again: INSTALL_ROLLED_BACK.
//  3. Once the tunnel is up, it puts the managed block that includes that
//     ssh_config at the top of ~/.ssh/config. A failure here is
//     SSH_CONFIG_UNSAFE or SSH_CONFIG_WRITE_FAILED, but the rest goes on.
//  4. It runs current/remotecc verify as the employee, without the
//     environment of install, and checks the install directory once more.
//  5. Once verify passed and the managed block is in place, it archives
//     the legacy state directory of the bootstrap script, if there is one
//     (see archiveLegacy). A failure here is the result, not INSTALLED.
//  6. Then it archives the employee state directory that an earlier version
//     of the client made for this device elsewhere, and those of the other
//     devices installed on this Mac before, which their managed blocks in
//     ~/.ssh/config name, and removes those blocks and any other block of
//     this device below the one at the top (see cleanOtherDevices). A
//     failure here is the result too, with its own next step.
//
// A failure leaves that earlier directory, unless step 6 got past it: Run
// adds to the detail that it may hold a private key (see
// withEarlierDirNote).
//
// When prepare took a legacy tunnel down, a failure of step 1 or 2 rolls
// back instead (see rollback), on a reinstall too; a failed verify keeps the
// new tunnel.
func finish(deps Deps, p *plan, prior port.ServiceStatus) Result {
	// A first install that stops before the daemon is started must not
	// leave its new service registered: the plist runs at load, so the
	// tunnel would come up at the next boot of a failed install.
	unregister := func(res *Result) Result {
		if p.legacyStopped {
			return p.rollback(deps, string(res.Code)+": "+p.reason(res))
		}
		if prior == port.ServiceNotInstalled {
			// After the reason, before the technical lines of the plan.
			if err := deps.Service.Uninstall(); err != nil {
				res.Detail = p.detail(p.reason(res) + "; the new service could not be removed: " + err.Error())
			} else {
				res.Detail = p.detail(p.reason(res) + "; the new service was removed")
			}
		}
		return *res
	}
	files, err := paths.EmployeeFiles(p.stateDir)
	if err != nil {
		return unregister(p.fail(codes.StatePathUnsafe, err.Error()))
	}
	if res := p.writeEmployeeFiles(files); res != nil {
		return unregister(res)
	}
	p.log.add("employee files written to %s", p.stateDir)

	if prior != port.ServiceRunning {
		if err := deps.Service.Start(); err != nil {
			if p.legacyStopped {
				return p.rollback(deps, "the daemon could not be started: "+err.Error())
			}
			return p.notUp(deps, prior, codes.DaemonNotRunning, "the daemon could not be started: "+err.Error())
		}
		p.log.add("daemon started")
	}
	if code, d := waitTunnel(deps, p); code != "" {
		if p.legacyStopped {
			return p.rollback(deps, string(code)+": "+d)
		}
		return p.notUp(deps, prior, code, d)
	}
	p.log.add("tunnel up")
	// Only now does the alias of the employee lead to the new tunnel: a
	// rollback before leaves ~/.ssh/config as it was.
	sshCode, sshDetail := p.updateSSHConfig(files.SSHConfig)
	if sshCode != "" {
		p.fields["ssh_config"] = sshCode
		p.log.add("ssh config: %s: %s", sshCode, sshDetail)
	}

	verified, vd := runVerify(deps, p)
	p.log.add("verify %s", verified)
	if err := paths.CheckInstall(deps.PrivFS, deps.Roots); err != nil {
		return *p.fail(codes.InstallPathUnsafe, "after install: "+err.Error())
	}
	p.setResultFields(verified)
	switch {
	case verified != codes.ConnectionVerified:
		d := "the tunnel is up, but remotecc verify answered " + string(verified)
		if vd != "" {
			d += ": " + vd
		}
		return *p.fail(codes.InstalledVerifyFailed, joinLines(d+"; run install again to retry", sshDetail))
	case sshCode != "":
		// Without the managed block, the legacy Include may be the only
		// way in that the employee has: the legacy state stays.
		if p.legacyStatePresent() {
			sshDetail = joinLines(sshDetail, "the legacy state was not archived: run install again once ~/.ssh/config is fixed")
		}
		return *p.fail(sshCode, sshDetail)
	}
	if code, d := p.archiveLegacy(deps, files.SSHConfig); code != "" {
		return *p.fail(code, d)
	}
	code, lines, next := p.cleanOtherDevices(deps, files.SSHConfig)
	for _, l := range lines {
		p.log.add("%s", l)
	}
	if code != "" {
		res := p.fail(code, joinLines(append([]string{"the tunnel is installed and passed remotecc verify, but cleaning up after earlier installs on this Mac was not completed; run install again to retry"}, lines...)...))
		res.NextStep = next
		return *res
	}
	return Result{Code: codes.Installed, Fields: p.fields,
		Notes: p.notes(LoginItemsReminder), Detail: p.detail(joinLines(lines...))}
}

// legacyStatePresent reports whether the legacy state directory of the
// device or the archive directory of the bootstrap script may be there: a
// path that cannot be described counts as there.
func (p *plan) legacyStatePresent() bool {
	for _, f := range []func() (string, error){
		func() (string, error) { return paths.LegacyDeviceDir(p.user.Home, p.bundle.DeviceID) },
		func() (string, error) { return paths.LegacyArchiveDir(p.user.Home) },
	} {
		file, err := f()
		if err != nil {
			continue
		}
		if _, err := p.ufs.Inspect(file); !errors.Is(err, fs.ErrNotExist) {
			return true
		}
	}
	return false
}

// setResultFields adds the fields of an installed result.
func (p *plan) setResultFields(verified any) {
	p.fields["registered_user"] = p.user.Name
	p.fields["vm_hostname"] = p.bundle.VMHostname
	p.fields["desktop_url"] = p.bundle.DesktopURL
	p.fields["verify"] = verified
}

// notUp is the result when the daemon did not start or the tunnel did not
// come up. A first install removes the service again, which takes the
// tunnel down; a reinstall keeps it, so that launchd keeps trying.
func (p *plan) notUp(deps Deps, prior port.ServiceStatus, code any, why string) Result {
	p.log.add("not up: %s", why)
	if prior != port.ServiceNotInstalled {
		p.setResultFields(code)
		return *p.fail(codes.InstalledVerifyFailed, why+"; the service stays registered: run install again to retry")
	}
	var errs []error
	if st, err := deps.Service.Status(); err != nil {
		errs = append(errs, err)
	} else if st == port.ServiceRunning {
		if err := deps.Service.Stop(); err != nil {
			errs = append(errs, err)
		}
	}
	if err := deps.Service.Uninstall(); err != nil {
		errs = append(errs, err)
	}
	if err := errors.Join(errs...); err != nil {
		return *p.fail(codes.InternalError, why+"; the new service could not be removed: "+err.Error())
	}
	p.log.add("service stopped and removed")
	return *p.fail(codes.InstallRolledBack, why+"; the new service was stopped and removed")
}

// stateFileError is the result of a failure on the employee state
// directory.
func (p *plan) stateFileError(what string, err error) *Result {
	if errors.Is(err, port.ErrSymlink) || errors.Is(err, sshconfig.ErrPath) {
		return p.fail(codes.StatePathUnsafe, what+": "+err.Error())
	}
	return p.fail(codes.InternalError, what+": "+err.Error())
}

// writeEmployeeFiles writes the files of the employee state directory
// through UserFS, as the employee.
func (p *plan) writeEmployeeFiles(files paths.EmployeeFileSet) *Result {
	if err := p.ufs.MkdirAll(p.stateDir, paths.EmployeeStateDirMode); err != nil {
		return p.stateFileError("cannot create the employee state directory", err)
	}
	st, err := p.ufs.Inspect(p.stateDir)
	switch {
	case err != nil:
		return p.stateFileError("cannot describe the employee state directory", err)
	case !st.Mode.IsDir():
		return p.fail(codes.StatePathUnsafe, p.stateDir+" is not a directory")
	case st.UID != p.user.UID:
		return p.fail(codes.StatePathUnsafe, fmt.Sprintf("%s is owned by uid %d, not by %s", p.stateDir, st.UID, p.user.Name))
	case st.Mode.Perm() != paths.EmployeeStateDirMode:
		return p.fail(codes.StatePathUnsafe, fmt.Sprintf("%s has the mode %v, not %v; run chmod 700 on it", p.stateDir, st.Mode.Perm(), paths.EmployeeStateDirMode))
	}
	config, err := sshconfig.Device(p.bundle.Employee, files)
	if err != nil {
		return p.stateFileError("cannot write an ssh_config for "+p.stateDir, err)
	}
	key := p.bundle.Employee.SSHKeyFile.Reveal()
	defer clear(key)
	for _, f := range []struct {
		path string
		data []byte
	}{{files.ClientKey, key}, {files.KnownHosts, p.bundle.Employee.KnownHosts}, {files.SSHConfig, config}} {
		if err := p.ufs.WriteFileAtomic(f.path, f.data, paths.EmployeeFileMode); err != nil {
			return p.stateFileError("cannot write "+f.path, err)
		}
	}
	return nil
}

// updateSSHConfig puts the managed block that includes deviceConfig at the
// top of ~/.ssh/config through UserFS. It returns "" when the block is there
// afterwards, else SSH_CONFIG_UNSAFE (nothing in ~/.ssh was changed) or
// SSH_CONFIG_WRITE_FAILED (the file is as it was), with the reason.
func (p *plan) updateSSHConfig(deviceConfig string) (codes.Code, string) {
	cfg, err := paths.SSHConfig(p.user.Home)
	if err != nil {
		return codes.SSHConfigUnsafe, err.Error()
	}
	unsafe := func(why string) (codes.Code, string) {
		return codes.SSHConfigUnsafe, cfg + " " + why + "; it was not changed: add the line Include \"" + deviceConfig + "\" at its top yourself, or replace it with a regular file and run install again"
	}
	failed := func(err error) (codes.Code, string) {
		return codes.SSHConfigWriteFailed, "cannot update " + cfg + ", which is unchanged: " + err.Error()
	}
	block, err := sshconfig.Block(deviceConfig)
	if err != nil {
		return unsafe("cannot include " + deviceConfig + ": " + err.Error())
	}
	f, why, err := p.loadSSHConfig(cfg, true)
	switch {
	case why != "":
		return unsafe(why)
	case err != nil:
		return failed(err)
	}
	old, perm := f.data, f.perm
	out, changed := sshconfig.Prepend(old, block)
	if !changed {
		return "", ""
	}
	if err := p.ufs.WriteFileAtomic(cfg, out, perm); err != nil {
		return failed(err)
	}
	return "", ""
}

// sshConfigFile is ~/.ssh/config as loadSSHConfig found it.
type sshConfigFile struct {
	// exists is false when there is no file.
	exists bool
	// data is its content and perm its permission bits, which a rewrite
	// keeps; perm is paths.EmployeeFileMode for a new file.
	data []byte
	perm fs.FileMode
}

// loadSSHConfig reads ~/.ssh/config at cfg through UserFS for a rewrite:
// ~/.ssh must be a directory, created with paths.SSHDirMode when it is
// missing and create is set, and the file, when it exists, a regular file
// with one link owned by the employee, neither of them a symbolic link nor
// below one. It returns why the file may not be rewritten, or the error
// that kept it from being read.
func (e *employeeFS) loadSSHConfig(cfg string, create bool) (sshConfigFile, string, error) {
	none := sshConfigFile{perm: paths.EmployeeFileMode}
	dir := path.Dir(cfg)
	switch st, err := e.ufs.Inspect(dir); {
	case errors.Is(err, fs.ErrNotExist):
		if !create {
			return none, "", nil
		}
		if err := e.ufs.MkdirAll(dir, paths.SSHDirMode); err != nil {
			return none, "", err
		}
	case errors.Is(err, port.ErrSymlink):
		return none, "is in a directory that is or passes through a symbolic link", nil
	case err != nil:
		return none, "", err
	case !st.Mode.IsDir():
		return none, "is in " + dir + ", which is not a directory", nil
	}
	st, err := e.ufs.Inspect(cfg)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return none, "", nil
	case errors.Is(err, port.ErrSymlink):
		return none, "is a symbolic link", nil
	case err != nil:
		return none, "", err
	case !st.Mode.IsRegular():
		return none, "is not a regular file", nil
	case st.Links != 1:
		return none, fmt.Sprintf("has %d hard links", st.Links), nil
	case st.UID != e.user.UID:
		return none, fmt.Sprintf("is owned by uid %d, not by %s", st.UID, e.user.Name), nil
	}
	data, err := e.ufs.ReadFile(cfg)
	if err != nil {
		return none, "", err
	}
	return sshConfigFile{exists: true, data: data, perm: st.Mode.Perm()}, "", nil
}

// waitTunnel asks the daemon for its status as root until its tunnel is up
// for the device just installed and has had a handshake within
// handshakeFresh, for at most TunnelWait: a daemon that still serves another
// device or state directory (an old instance) does not count, nor does an up
// tunnel without a handshake (the Hub has not answered yet, or cannot be
// reached).
// It returns "" when it is up, else the last reason with its code:
// DAEMON_NOT_RUNNING, what the daemon names as its problem, such as
// ROUTE_CONFLICT, or TUNNEL_DOWN.
func waitTunnel(deps Deps, p *plan) (codes.Code, string) {
	start := deps.Clock.Now()
	for {
		ctx, cancel := context.WithTimeout(context.Background(), statusTimeout)
		st, err := control.QueryStatus(ctx, deps.Control)
		cancel()
		code, why := codes.TunnelDown, ""
		switch {
		case err == nil && (st.DeviceID == nil || *st.DeviceID != p.bundle.DeviceID || st.EmployeeStateDir != p.stateDir):
			code, why = codes.DaemonNotRunning, "the daemon does not serve the device just installed"
		case err == nil && st.Tunnel == control.TunnelStateUp && handshakeRecent(st.LastHandshake, deps.Clock.Now()):
			return "", ""
		case err == nil && st.Tunnel == control.TunnelStateUp:
			why = "the tunnel is up but the Hub has not answered: no recent handshake"
		case err == nil && verify.Problem(st) != "":
			code = verify.Problem(st)
			why = "the daemon cannot connect the tunnel: " + string(code)
		case err == nil:
			why = "the tunnel is " + string(st.Tunnel)
		default:
			code, why = control.CodeOf(err), "the daemon does not answer: "+err.Error()
		}
		if deps.Clock.Now().Sub(start) >= TunnelWait {
			return code, fmt.Sprintf("the tunnel did not come up within %s: %s", TunnelWait, why)
		}
		t := deps.Clock.NewTimer(statusInterval)
		<-t.C()
	}
}

// handshakeRecent reports whether last, the daemon's RFC 3339 time of the
// last handshake, is within handshakeFresh of now.
func handshakeRecent(last *string, now time.Time) bool {
	if last == nil {
		return false
	}
	at, err := time.Parse(time.RFC3339, *last)
	return err == nil && now.Sub(at) <= handshakeFresh
}

// runVerify runs current/remotecc verify as the employee and returns the
// code of the JSON line on its stdout, or INTERNAL_ERROR with the reason
// when there is none.
func runVerify(deps Deps, p *plan) (codes.Code, string) {
	exe, err := paths.ServiceExecutable(deps.Roots)
	if err != nil {
		return codes.InternalError, err.Error()
	}
	ctx, cancel := context.WithTimeout(context.Background(), verifyTimeout)
	defer cancel()
	res, err := deps.Procs.Run(ctx, port.Cmd{
		Path: exe,
		Args: []string{verifyArg},
		Env:  []string{"HOME=" + p.user.Home, "USER=" + p.user.Name, "LOGNAME=" + p.user.Name, "PATH=" + verifyPATH},
		Cred: &port.Cred{UID: p.user.UID, GID: p.user.GID},
	})
	if err != nil {
		return codes.InternalError, "remotecc verify did not run: " + err.Error()
	}
	line, _, _ := bytes.Cut(res.Stdout, []byte("\n"))
	var out struct {
		Code   codes.Code `json:"code"`
		Checks []struct {
			Check string `json:"check"`
			State string `json:"state"`
		} `json:"checks"`
	}
	if json.Unmarshal(line, &out) != nil {
		return codes.InternalError, fmt.Sprintf("remotecc verify exited with %d without a result line", res.ExitCode)
	}
	if _, ok := codes.Lookup(out.Code); !ok {
		return codes.InternalError, "remotecc verify answered an unknown result code"
	}
	// Which check failed, by its fixed name: the detail of verify itself is
	// only on its stderr, which is not read.
	for _, c := range out.Checks {
		if c.State == "failed" {
			return out.Code, "remotecc verify failed at its " + strconv.Quote(c.Check) + " check"
		}
	}
	return out.Code, ""
}

// joinLines joins the lines that are not empty.
func joinLines(lines ...string) string {
	var out []string
	for _, l := range lines {
		if l != "" {
			out = append(out, l)
		}
	}
	return strings.Join(out, "\n")
}
