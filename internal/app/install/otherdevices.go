package install

import (
	"bytes"
	"errors"
	"fmt"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/blue126/remotecc-client/internal/core/bundle"
	"github.com/blue126/remotecc-client/internal/core/codes"
	"github.com/blue126/remotecc-client/internal/core/paths"
	"github.com/blue126/remotecc-client/internal/core/sshconfig"
)

// An employee who installed the bundle of another device on this Mac before
// still has its managed block in ~/.ssh/config and its employee state
// directory, private key included (R4). install, once the new device passed
// verify, and uninstall archive the directories of the other devices whose
// blocks ~/.ssh/config holds, and then remove those blocks. A directory is
// found only through a block: the parent of the employee state directories
// is never listed, so a directory no block includes stays as it is.

// sshConfigStep starts the lines of the detail about ~/.ssh/config.
const sshConfigStep = "~/.ssh/config: "

// blockFile is ~/.ssh/config as readBlocks found it.
type blockFile struct {
	// cfg is the path of ~/.ssh/config, and file what was read of it.
	cfg  string
	file sshConfigFile
	// blocks are its managed blocks, in their order; devices[i] is the
	// device whose employee state directory blocks[i] includes, "" for the
	// current device.
	blocks  []sshconfig.Found
	devices []string
}

// readBlocks reads ~/.ssh/config as the employee, with the checks of
// loadSSHConfig and without creating anything, and finds its managed blocks
// (see sshconfig.Blocks). A block that includes one of current, the
// ssh_config of the current device, is the current device's; one that
// includes the ssh_config of the employee state directory of another device
// below the home directory is that device's (see blockDevice).
//
// It returns SSH_CONFIG_UNSAFE when the file may not be rewritten, or holds
// a block that is not the three lines remotecc writes or that includes
// anything else, and SSH_CONFIG_WRITE_FAILED when it cannot be read, each
// with why; then no block may be removed, nor any directory of another
// device archived. With no file it returns no block.
func (e *employeeFS) readBlocks(current []string) (*blockFile, codes.Code, string) {
	cfg, err := paths.SSHConfig(e.user.Home)
	if err != nil {
		return nil, codes.SSHConfigUnsafe, err.Error()
	}
	unsafe := func(why string) (*blockFile, codes.Code, string) {
		return nil, codes.SSHConfigUnsafe, cfg + " " + why + "; it was not changed"
	}
	f, why, err := e.loadSSHConfig(cfg, false)
	switch {
	case why != "":
		return unsafe(why)
	case err != nil:
		return nil, codes.SSHConfigWriteFailed, "cannot read " + cfg + ", which is unchanged: " + err.Error()
	}
	b := &blockFile{cfg: cfg, file: f}
	if !f.exists {
		return b, "", ""
	}
	found, err := sshconfig.Blocks(f.data)
	if err != nil {
		var se *sshconfig.ShapeError
		if errors.As(err, &se) {
			return unsafe(fmt.Sprintf("has a managed block of remotecc at line %d that is not the three lines remotecc writes, so which lines are remotecc's is not known", se.Line))
		}
		return unsafe("cannot be read for managed blocks: " + err.Error())
	}
	for _, x := range found {
		id, ok := e.blockDevice(x.Config, current)
		if !ok {
			return unsafe(fmt.Sprintf("has a managed block of remotecc at line %d that includes %s, which is not the ssh_config of a device below %s", x.Line, x.Config, e.user.Home))
		}
		b.devices = append(b.devices, id)
	}
	b.blocks = found
	return b, "", ""
}

// blockDevice returns whose managed block includes config: "" for the
// current device when config is one of current, else id when config is,
// byte for byte, the ssh_config of paths.EmployeeStateDir(home, id) for a
// device ID id (see bundle.ValidDeviceID). Anything else is not the block of
// a device (false).
func (e *employeeFS) blockDevice(config string, current []string) (string, bool) {
	if slices.Contains(current, config) {
		return "", true
	}
	dir := path.Dir(config)
	id := path.Base(dir)
	if !bundle.ValidDeviceID(id) {
		return "", false
	}
	want, err := paths.EmployeeStateDir(e.user.Home, id)
	if err != nil || want != dir {
		return "", false
	}
	files, err := paths.EmployeeFiles(want)
	if err != nil || files.SSHConfig != config {
		return "", false
	}
	return id, true
}

// otherDevices is what archiveOthers did with the other devices of a
// blockFile.
type otherDevices struct {
	// gone holds the devices whose blocks may go: their employee state
	// directory was archived, or there was none.
	gone map[string]bool
	// lines say what became of each device, in their order.
	lines []string
	// code is the code of the first failure, or "". failedID is its device,
	// failedDir its employee state directory and failedWhy the reason.
	code                           codes.Code
	failedID, failedDir, failedWhy string
}

// archiveOthers archives the employee state directory of each other device
// of f, once however many blocks it has, at now (see checkArchive and
// archiveChecked). Every directory is checked first; when one fails, none
// is touched. Then each is archived in turn: one that fails stays where it
// is, and its block with it, so that a second run finds it again, while
// the others are archived all the same. A device without a directory has
// nothing to archive.
func (e *employeeFS) archiveOthers(f *blockFile, now time.Time) otherDevices {
	out := otherDevices{gone: map[string]bool{}}
	type other struct {
		id, dir string
		a       *stateArchive
		s       *archiveStep
	}
	var all []other
	failed := false
	for _, id := range f.devices {
		if id == "" || slices.ContainsFunc(all, func(o other) bool { return o.id == id }) {
			continue
		}
		o := other{id: id}
		var err error
		if o.dir, err = paths.EmployeeStateDir(e.user.Home, id); err != nil {
			o.s = internalStep(err.Error())
		} else {
			o.a, o.s = e.checkArchive(o.dir, id, now)
		}
		failed = failed || o.s != nil
		all = append(all, o)
	}
	for _, o := range all {
		if o.s == nil && !failed && o.a != nil {
			o.s = e.archiveChecked(o.a)
		}
		line := "other device " + o.id + ": "
		switch {
		case o.s != nil:
			line += o.dir + " was not archived: " + o.s.why
			if out.code == "" {
				out.code, out.failedID, out.failedDir, out.failedWhy = o.s.code, o.id, o.dir, o.s.why
			}
		case failed:
			line += "left as it is, because the employee state directory of another device cannot be archived"
		case o.a == nil:
			out.gone[o.id] = true
			line += "there is no " + o.dir
		default:
			out.gone[o.id] = true
			line += o.dir + " was archived to " + o.a.target + " without its private keys"
		}
		out.lines = append(out.lines, line)
	}
	return out
}

// removeBlocks rewrites ~/.ssh/config without the blocks of f that drop
// names by their index, with the rules of loadSSHConfig: an atomic replace
// that keeps the mode, every other byte as it was. The file is read again
// first and must still hold what f was read from; a file changed meanwhile
// stays as it is (SSH_CONFIG_UNSAFE). With no block to drop nothing is
// written. currentID names the current device in what it returns: "" or
// the code, with what became of the blocks or why not.
func (e *employeeFS) removeBlocks(f *blockFile, currentID string, drop func(i int) bool) (codes.Code, string) {
	if !f.file.exists {
		return "", "there is no " + f.cfg
	}
	if len(f.blocks) == 0 {
		return "", f.cfg + " has no managed block of remotecc"
	}
	var gone []sshconfig.Found
	var removed, kept []string
	for i, b := range f.blocks {
		id := f.devices[i]
		switch {
		case drop(i) && id == "":
			gone, removed = append(gone, b), append(removed, currentID)
		case drop(i):
			gone, removed = append(gone, b), append(removed, id)
		case id != "" && !slices.Contains(kept, id):
			kept = append(kept, id)
		}
	}
	stays := ""
	if len(kept) > 0 {
		stays = fmt.Sprintf("the managed blocks of %s stay, so that running again finds their employee state directories", deviceList(kept))
	}
	if len(gone) == 0 {
		if stays == "" {
			return "", ""
		}
		return "", f.cfg + " was not changed: " + stays
	}
	now, why, err := e.loadSSHConfig(f.cfg, false)
	switch {
	case why != "":
		return codes.SSHConfigUnsafe, f.cfg + " " + why + "; it was not changed"
	case err != nil:
		return codes.SSHConfigWriteFailed, "cannot read " + f.cfg + " again, which is unchanged: " + err.Error()
	case !now.exists || !bytes.Equal(now.data, f.file.data):
		return codes.SSHConfigUnsafe, f.cfg + " was changed meanwhile; it was not changed"
	}
	if err := e.ufs.WriteFileAtomic(f.cfg, sshconfig.RemoveBlocks(f.file.data, gone), now.perm); err != nil {
		return codes.SSHConfigWriteFailed, "cannot update " + f.cfg + ", which is unchanged: " + err.Error()
	}
	done := "the managed block was removed from " + f.cfg + " (device " + removed[0] + ")"
	if len(removed) > 1 {
		done = fmt.Sprintf("the %d managed blocks were removed from %s (devices %s)", len(removed), f.cfg, strings.Join(removed, ", "))
	}
	if stays != "" {
		done += "; " + stays
	}
	return "", done
}

// deviceList names the devices ids for a sentence.
func deviceList(ids []string) string {
	if len(ids) == 1 {
		return "device " + ids[0]
	}
	return "devices " + strings.Join(ids, ", ")
}

// cleanOtherDevices runs once the new tunnel passed remotecc verify, the
// managed block that includes deviceConfig was put at the top of
// ~/.ssh/config and the legacy state was archived. ~/.ssh/config must still
// start with that block, which stays. As the employee, it archives the
// employee state directories of the other devices whose blocks the file
// holds (see archiveOthers), then removes, in one write, the other blocks
// of this device and those of the other devices whose directory was
// archived or was not there (see removeBlocks).
//
// It returns the lines of what it did, and when something failed the code,
// SSH_CONFIG_UNSAFE and SSH_CONFIG_WRITE_FAILED before the codes of the
// directories, and the next step for the employee: what is wrong where,
// and to run install again once it is fixed.
func (p *plan) cleanOtherDevices(deps Deps, deviceConfig string) (codes.Code, []string, string) {
	// sshFailed names the devices whose blocks were dealt with, f being
	// read; with none known, such as for a block of the wrong shape, it
	// speaks of the devices used before.
	sshFailed := func(code codes.Code, why string, lines []string, f *blockFile) (codes.Code, []string, string) {
		after := "the devices used on this Mac before"
		if ids := p.cleanupDevices(f); len(ids) > 0 {
			after = deviceList(ids)
		}
		return code, append(lines, sshConfigStep+why),
			"The tunnel is installed and verified, but ~/.ssh/config was not cleaned up after " + after + ": " + why + ". Fix that, then run the install again."
	}
	block, err := sshconfig.Block(deviceConfig)
	if err != nil {
		return sshFailed(codes.SSHConfigUnsafe, "cannot include "+deviceConfig+": "+err.Error(), nil, nil)
	}
	f, code, why := p.readBlocks([]string{deviceConfig})
	switch {
	case code != "":
		return sshFailed(code, why, nil, nil)
	case !f.file.exists || !bytes.HasPrefix(f.file.data, block):
		return sshFailed(codes.SSHConfigUnsafe, f.cfg+" no longer starts with the managed block of remotecc: it was changed meanwhile; it was not changed", nil, f)
	}
	others := p.archiveOthers(f, deps.Clock.Now())
	lines := others.lines
	code, why = p.removeBlocks(f, p.bundle.DeviceID, func(i int) bool {
		id := f.devices[i]
		return f.blocks[i].Start != 0 && (id == "" || others.gone[id])
	})
	if code != "" {
		return sshFailed(code, why, lines, f)
	}
	if why != "" {
		lines = append(lines, sshConfigStep+why)
	}
	if others.code != "" {
		return others.code, lines, fmt.Sprintf("The tunnel is installed and verified, but %s, the employee state directory of device %s used on this Mac before, was not archived: %s. Fix that, then run the install again.",
			others.failedDir, others.failedID, others.failedWhy)
	}
	return "", lines, ""
}

// cleanupDevices names the devices whose blocks the cleanup of f deals
// with, once each: every block but the one of this device at the top. A
// nil f has none.
func (p *plan) cleanupDevices(f *blockFile) []string {
	var ids []string
	if f == nil {
		return nil
	}
	for i, b := range f.blocks {
		id := f.devices[i]
		if id == "" {
			if b.Start == 0 {
				continue
			}
			id = p.bundle.DeviceID
		}
		if !slices.Contains(ids, id) {
			ids = append(ids, id)
		}
	}
	return ids
}
