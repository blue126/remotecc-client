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
	"github.com/blue126/remotecc-client/internal/core/sshconfig"
	"github.com/blue126/remotecc-client/internal/port"
)

// The files of a legacy state directory that hold a private key by their
// name; they are removed without being read. The wg-quick configuration of
// the bundle's tunnel name is a third.
var legacyKeyNames = []string{"client-key", "wg.key"}

// employeeFS acts on the files of the registered employee: user, through
// ufs, which acts as her (AD-6). log gathers lines for install.log; a nil
// one drops them. install and uninstall share its checks, the recognition
// of private keys and the move into an archive.
type employeeFS struct {
	user port.User
	ufs  port.UserFS
	log  *installLog
}

// archiveStep is a failed step of archiveLegacy: what it was, the code and
// the reason.
type archiveStep struct {
	what string
	code codes.Code
	why  string
}

// archiveLegacy runs once the new tunnel passed remotecc verify and the
// managed block that includes deviceConfig, the ssh_config of the device,
// was put at the top of ~/.ssh/config. When the legacy state directory of
// the device is there (the legacy state root with the marker of the
// bootstrap script), it does, as the employee, in this order:
//
//  1. removes the lines Include "<legacy directory>/ssh_config" from
//     ~/.ssh/config, which must still start with the managed block;
//  2. removes the private keys from the legacy directory (see
//     keyFiles), once it is sure the legacy tunnel no longer runs, its
//     wg-quick configuration first;
//  3. moves the directory to paths.LegacyArchiveTarget;
//  4. removes the private keys from the earlier archives of the device that
//     the bootstrap script left in the archive directory.
//
// A failed step stops the steps after it; what was done stays done, and a
// second run picks up from what is left. It returns "" when all is done,
// else the code of the first failure and a detail that says so.
func (p *plan) archiveLegacy(deps Deps, deviceConfig string) (codes.Code, string) {
	s := p.archiveSteps(deps, deviceConfig)
	if s == nil {
		return "", ""
	}
	p.log.add("legacy archive: %s failed: %s: %s", s.what, s.code, s.why)
	return s.code, fmt.Sprintf("the tunnel is installed and passed remotecc verify, but %s was not completed: %s; run install again to retry", s.what, s.why)
}

func (p *plan) archiveSteps(deps Deps, deviceConfig string) *archiveStep {
	home, id := p.user.Home, p.bundle.DeviceID
	root, err1 := paths.LegacyStateRoot(home)
	marker, err2 := paths.LegacyMarker(home)
	dir, err3 := paths.LegacyDeviceDir(home, id)
	archive, err4 := paths.LegacyArchiveDir(home)
	if errors.Join(err1, err2, err3, err4) != nil {
		return nil // no legacy state can be named for this account
	}
	const checking = "checking the legacy state directory"
	if _, ok, s := p.inspectOwned(root, true); s != nil || !ok {
		return s.as(checking)
	}
	if _, ok, s := p.inspectOwned(marker, false); s != nil || !ok {
		return s.as(checking)
	}
	dirSt, haveDir, s := p.inspectOwned(dir, true)
	if s != nil {
		return s.as(checking)
	}
	target := ""
	if haveDir {
		// Everything the move requires is checked before anything is
		// changed.
		if dirSt.Mode.Perm() != paths.EmployeeStateDirMode {
			return unsafeStep(fmt.Sprintf("%s has the mode %v, not %v", dir, dirSt.Mode.Perm(), paths.EmployeeStateDirMode)).as(checking)
		}
		archSt, haveArchive, s := p.inspectOwned(archive, true)
		if s != nil {
			return s.as(checking)
		}
		if haveArchive && archSt.Mode.Perm() != paths.EmployeeStateDirMode {
			return unsafeStep(fmt.Sprintf("%s has the mode %v, not %v", archive, archSt.Mode.Perm(), paths.EmployeeStateDirMode)).as(checking)
		}
		if s := p.removeLegacyInclude(deviceConfig, path.Join(dir, "ssh_config")); s != nil {
			return s.as("removing the legacy Include from ~/.ssh/config")
		}
		if s := p.removeLegacyKeys(deps, dir); s != nil {
			return s.as("removing the private keys from the legacy state directory " + dir)
		}
		var st *archiveStep
		if target, st = p.moveLegacy(deps, dir, archive, haveArchive); st != nil {
			return st.as("archiving the legacy state directory " + dir)
		}
	}
	if s := p.cleanLegacyArchives(archive, target); s != nil {
		return s.as("removing the private keys from the earlier archives of " + id)
	}
	return nil
}

// as names the step of s; a nil s stays nil.
func (s *archiveStep) as(what string) *archiveStep {
	if s != nil {
		s.what = what
	}
	return s
}

func unsafeStep(why string) *archiveStep {
	return &archiveStep{code: codes.StatePathUnsafe, why: why}
}

func internalStep(why string) *archiveStep {
	return &archiveStep{code: codes.InternalError, why: why}
}

// pathStep is the step for err of op on p: STATE_PATH_UNSAFE for a
// symbolic link, else INTERNAL_ERROR.
func (e *employeeFS) pathStep(op, file string, err error) *archiveStep {
	if errors.Is(err, port.ErrSymlink) {
		return unsafeStep(file + " is or passes through a symbolic link")
	}
	return internalStep(fmt.Sprintf("cannot %s %s as %s: %v", op, file, e.user.Name, err))
}

// inspectOwned describes file as the employee: it must be a directory
// (dir) or a plain file, owned by the employee and neither a symbolic link
// nor below one, else STATE_PATH_UNSAFE. It reports whether file exists.
func (e *employeeFS) inspectOwned(file string, dir bool) (st port.FileStat, exists bool, s *archiveStep) {
	st, err := e.ufs.Inspect(file)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return st, false, nil
	case err != nil:
		return st, false, e.pathStep("describe", file, err)
	case dir && !st.Mode.IsDir():
		return st, true, unsafeStep(file + " is not a directory")
	case !dir && !st.Mode.IsRegular():
		return st, true, unsafeStep(file + " is not a plain file")
	case st.UID != e.user.UID:
		return st, true, unsafeStep(fmt.Sprintf("%s is owned by uid %d, not by %s", file, st.UID, e.user.Name))
	}
	return st, true, nil
}

// removeLegacyInclude removes from ~/.ssh/config every line that is exactly
// the Include of legacyConfig the bootstrap script wrote. ~/.ssh/config is
// read again and must still start with the managed block that includes
// deviceConfig, which stays as it is; so does every other byte. With no
// such line nothing is written.
func (p *plan) removeLegacyInclude(deviceConfig, legacyConfig string) *archiveStep {
	cfg, err := paths.SSHConfig(p.user.Home)
	if err != nil {
		return &archiveStep{code: codes.SSHConfigUnsafe, why: err.Error()}
	}
	unsafe := func(why string) *archiveStep {
		return &archiveStep{code: codes.SSHConfigUnsafe, why: cfg + " " + why + "; it was not changed"}
	}
	block, err := sshconfig.Block(deviceConfig)
	if err != nil {
		return unsafe("cannot include " + deviceConfig + ": " + err.Error())
	}
	f, why, err := p.loadSSHConfig(cfg, false)
	switch {
	case why != "":
		return unsafe(why)
	case err != nil:
		return &archiveStep{code: codes.SSHConfigWriteFailed, why: "cannot read " + cfg + ", which is unchanged: " + err.Error()}
	case !f.exists || !bytes.HasPrefix(f.data, block):
		return unsafe("no longer starts with the managed block of remotecc: it was changed meanwhile")
	}
	rest, removed := sshconfig.RemoveIncludeLine(f.data[len(block):], legacyConfig)
	if !removed {
		p.log.add("no legacy Include in %s", cfg)
		return nil
	}
	out := append(append(make([]byte, 0, len(block)+len(rest)), block...), rest...)
	if err := p.ufs.WriteFileAtomic(cfg, out, f.perm); err != nil {
		return &archiveStep{code: codes.SSHConfigWriteFailed, why: "cannot update " + cfg + ", which is unchanged: " + err.Error()}
	}
	p.log.add("legacy Include of %s removed from %s", legacyConfig, cfg)
	return nil
}

// removeLegacyKeys removes the private keys from the legacy state
// directory dir, unless the legacy tunnel runs again, which it should not:
// then nothing is removed (INTERNAL_ERROR).
func (p *plan) removeLegacyKeys(deps Deps, dir string) *archiveStep {
	files, s := p.keyFiles(dir, p.bundle.Root.TunnelName)
	if s != nil {
		return s
	}
	name := p.bundle.Root.TunnelName
	info, running, err := deps.Legacy.Find(name)
	switch {
	case err != nil:
		return internalStep(fmt.Sprintf("cannot look for a running legacy tunnel %s: %v", name, err))
	case running:
		return internalStep(fmt.Sprintf("the legacy tunnel %s still runs on %s, so its configuration was not removed", name, info.Interface))
	}
	return p.removeFiles(files)
}

// removeFiles removes files as the employee, in their order; one already
// gone counts as removed. When one cannot be removed after others were, the
// step is INTERNAL_ERROR and names those.
func (e *employeeFS) removeFiles(files []string) *archiveStep {
	for i, f := range files {
		if err := e.ufs.Remove(f); err != nil && !errors.Is(err, fs.ErrNotExist) {
			s := e.pathStep("remove", f, err)
			if i > 0 {
				// STATE_PATH_UNSAFE would say that nothing was changed.
				s.code = codes.InternalError
				s.why += "; already removed: " + strings.Join(files[:i], ", ")
			}
			return s
		}
		e.log.add("removed %s", f)
	}
	return nil
}

// keyFiles returns the files of dir, a legacy state directory, an archive of
// one or the employee state directory, that hold a private key. client-key,
// wg.key and <tunnelName>.conf, the wg-quick configuration of the tunnel
// name of the device, count by their name and are not read; any other entry
// must be a plain file of the employee with one link and at most
// maxLegacyFile bytes, and is read and judged by isPrivateKey. Any entry
// that does not qualify, a directory, a link or a special file included, is
// STATE_PATH_UNSAFE: then nothing of dir is to be removed.
//
// <tunnelName>.conf comes first, whatever the order of the directory, so
// that removing the keys in their order takes it first: a removal that
// fails halfway never leaves the configuration that the connect command of
// the bootstrap script uses beside keys that are gone (see findLegacy).
func (e *employeeFS) keyFiles(dir, tunnelName string) ([]string, *archiveStep) {
	entries, err := e.ufs.ReadDir(dir)
	if err != nil {
		return nil, e.pathStep("list", dir, err)
	}
	conf := tunnelName + ".conf"
	var keys, read []string
	for _, entry := range entries {
		f := path.Join(dir, entry.Name())
		st, exists, s := e.inspectOwned(f, false)
		switch {
		case s != nil:
			return nil, s
		case !exists:
			continue // removed meanwhile
		case entry.Name() == conf:
			keys = append([]string{f}, keys...)
		case contains(legacyKeyNames, entry.Name()):
			keys = append(keys, f)
		case st.Links != 1:
			return nil, unsafeStep(fmt.Sprintf("%s has %d hard links", f, st.Links))
		case st.Size > maxLegacyFile:
			return nil, unsafeStep(f + " is too large")
		default:
			read = append(read, f)
		}
	}
	for _, f := range read {
		data, err := e.ufs.ReadFile(f)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			continue
		case err != nil:
			return nil, e.pathStep("read", f, err)
		case len(data) > maxLegacyFile:
			clear(data)
			return nil, unsafeStep(f + " is too large")
		}
		if isPrivateKey(data) {
			keys = append(keys, f)
		}
		clear(data)
	}
	return keys, nil
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// isPrivateKey reports whether data holds a private key: a PEM or OpenSSH
// private key ("PRIVATE KEY-----"); a line that, without the white space
// around it, starts with "PrivateKey" in any case followed by "=", as in a
// wg-quick configuration; or, without its final line break, exactly a
// WireGuard key, 43 base64 characters and "=".
func isPrivateKey(data []byte) bool {
	if bytes.Contains(data, []byte("PRIVATE KEY-----")) {
		return true
	}
	const prefix = "privatekey"
	for _, line := range bytes.Split(data, []byte("\n")) {
		l := bytes.TrimSpace(line)
		if len(l) > len(prefix) && bytes.EqualFold(l[:len(prefix)], []byte(prefix)) &&
			bytes.HasPrefix(bytes.TrimLeft(l[len(prefix):], " \t"), []byte("=")) {
			return true
		}
	}
	key := bytes.TrimRight(data, "\r\n")
	if len(key) != 44 || key[43] != '=' {
		return false
	}
	for _, c := range key[:43] {
		if !('A' <= c && c <= 'Z' || 'a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '+' || c == '/') {
			return false
		}
	}
	return true
}

// moveLegacy moves the legacy state directory dir into the archive
// directory under the name of the time of the clock (see moveDir). It
// returns the target.
func (p *plan) moveLegacy(deps Deps, dir, archive string, haveArchive bool) (string, *archiveStep) {
	target, err := paths.LegacyArchiveTarget(p.user.Home, p.bundle.DeviceID, deps.Clock.Now())
	if err != nil {
		return "", internalStep(err.Error())
	}
	if s := p.moveDir(dir, archive, haveArchive, target); s != nil {
		return "", s
	}
	p.log.add("legacy state directory %s archived to %s", dir, target)
	return target, nil
}

// moveDir moves the directory dir to target in the archive directory,
// which it first makes sure of (see ensureArchive). A target that exists is
// not overwritten (INTERNAL_ERROR).
func (e *employeeFS) moveDir(dir, archive string, haveArchive bool, target string) *archiveStep {
	if s := e.ensureArchive(archive, haveArchive); s != nil {
		return s
	}
	return e.rename(dir, target)
}

// ensureArchive creates the archive directory with
// paths.EmployeeStateDirMode when it is not there (haveArchive) and then
// requires it to be a directory of the employee with that mode.
func (e *employeeFS) ensureArchive(archive string, haveArchive bool) *archiveStep {
	if !haveArchive {
		if err := e.ufs.MkdirAll(archive, paths.EmployeeStateDirMode); err != nil {
			return e.pathStep("create", archive, err)
		}
		st, exists, s := e.inspectOwned(archive, true)
		switch {
		case s != nil:
			return s
		case !exists:
			return internalStep(archive + " was not created")
		case st.Mode.Perm() != paths.EmployeeStateDirMode:
			return unsafeStep(fmt.Sprintf("%s has the mode %v, not %v", archive, st.Mode.Perm(), paths.EmployeeStateDirMode))
		}
	}
	return nil
}

// rename moves the directory dir to target; a target that exists is not
// overwritten (INTERNAL_ERROR).
func (e *employeeFS) rename(dir, target string) *archiveStep {
	if err := e.ufs.Rename(dir, target); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return internalStep(target + " exists already and was not overwritten")
		}
		return e.pathStep("move "+dir+" to", target, err)
	}
	return nil
}

// cleanLegacyArchives removes the private keys from every earlier archive
// of the device in the archive directory, by keyFiles; skip, the
// archive just made, has none. Other files stay, and so do the archives
// themselves and those of other devices. An archive that does not qualify,
// or that cannot be read, is left as it is while the others are cleaned;
// then the result names each: STATE_PATH_UNSAFE, or INTERNAL_ERROR when
// one failed otherwise, such as a key that could not be removed after
// others were.
func (p *plan) cleanLegacyArchives(archive, skip string) *archiveStep {
	_, exists, s := p.inspectOwned(archive, true)
	if s != nil || !exists {
		return s
	}
	entries, err := p.ufs.ReadDir(archive)
	if err != nil {
		return p.pathStep("list", archive, err)
	}
	var unsafe []string
	code := codes.StatePathUnsafe
	for _, e := range entries {
		dir := path.Join(archive, e.Name())
		if !paths.IsLegacyArchiveOf(e.Name(), p.bundle.DeviceID) || dir == skip {
			continue
		}
		_, exists, s := p.inspectOwned(dir, true)
		if s == nil && exists {
			var files []string
			if files, s = p.keyFiles(dir, p.bundle.Root.TunnelName); s == nil {
				s = p.removeFiles(files)
			}
		}
		if s != nil {
			unsafe = append(unsafe, dir+" ("+s.why+")")
			// An archive that failed other than for being unsafe may have
			// lost some of its keys: STATE_PATH_UNSAFE would say that
			// nothing was changed.
			if s.code != codes.StatePathUnsafe {
				code = s.code
			}
		}
	}
	switch {
	case len(unsafe) == 0:
		return nil
	case code == codes.StatePathUnsafe:
		return unsafeStep("these archives were left as they are: " + strings.Join(unsafe, "; "))
	}
	return &archiveStep{code: code, why: "these archives were not cleaned: " + strings.Join(unsafe, "; ")}
}
