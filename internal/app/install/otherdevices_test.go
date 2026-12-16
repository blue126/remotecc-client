package install

import (
	"errors"
	"io/fs"
	"slices"
	"strings"
	"testing"

	"github.com/blue126/remotecc-client/internal/core/codes"
)

// Story 3.6: the managed blocks and employee state directories that other
// devices left on this Mac. Every test bundle is of the device demo, so the
// other devices are written by hand.

const (
	// laptop and tablet are other devices installed on this Mac before.
	laptop = "laptop"
	tablet = "tablet"
	// employeeDirs is the parent of the employee state directories.
	employeeDirs = home + "/EmployeeWorkspace/remotecc"
)

// otherDir is the employee state directory of device id.
func otherDir(id string) string { return employeeDirs + "/" + id }

// blockOf is the managed block that an install of device id wrote.
func blockOf(id string) string {
	return "# BEGIN remotecc (managed, do not edit)\nInclude \"" + otherDir(id) + "/ssh_config\"\n# END remotecc\n"
}

// crlf turns the line ends of s into CRLF.
func crlf(s string) string { return strings.ReplaceAll(s, "\n", "\r\n") }

// withOtherDevice gives alice the employee state directory of device id as
// an install of its bundle left it: client-key, known_hosts and ssh_config,
// in a directory 0700, all hers.
func (e *testEnv) withOtherDevice(id string) {
	e.t.Helper()
	must(e.t, e.home.MkdirAll(otherDir(id), 0o700))
	for name, data := range map[string]string{
		"client-key":  opensshKey,
		"known_hosts": "192.0.2.10 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI" + id + "\n",
		"ssh_config":  "Host oci-hub-" + id + " " + id + "-vm\n  IdentityFile " + otherDir(id) + "/client-key\n",
	} {
		e.writeLegacy(otherDir(id)+"/"+name, []byte(data))
	}
}

// withSSHConfig makes ~/.ssh/config hold config, 0644.
func (e *testEnv) withSSHConfig(config string) {
	e.t.Helper()
	must(e.t, e.home.MkdirAll(sshDir, 0o700))
	must(e.t, e.home.WriteFileAtomic(sshConfig, []byte(config), 0o644))
}

// renames returns the Renames of the employee.
func (e *testEnv) renames() []string {
	var out []string
	for _, w := range e.ufs.writes {
		if strings.HasPrefix(w, "Rename ") {
			out = append(out, w)
		}
	}
	return out
}

// wantNoKeyOf checks that the result says nothing of the private key that
// withOtherDevice wrote.
func wantNoKeyOf(t *testing.T, res Result) {
	t.Helper()
	for _, line := range strings.Split(opensshKey, "\n") {
		if len(line) >= 16 && (strings.Contains(res.Detail, line) || strings.Contains(res.NextStep, line)) {
			t.Error("the result holds a line of the private key of another device")
		}
	}
}

// R4: a bundle of another device installed and verified: only its block
// stays, at the top, every other byte as it was; the directory of the
// device before is archived without its private key. A second install
// finds nothing more to do.
func TestInstallArchivesOtherDevice(t *testing.T) {
	e := newTestEnv(t)
	e.withOtherDevice(laptop)
	const before, after = "Host work\n  User me\n", "Host x\r\n  User y\n# end"
	e.withSSHConfig(before + blockOf(laptop) + after)
	res := Run(e.deps, Request{})
	wantCode(t, res, codes.Installed)
	if got := e.readHome(sshConfig); got != block+before+after {
		t.Errorf("~/.ssh/config %q", got)
	}
	if st, _ := e.home.Inspect(sshConfig); st.Mode != 0o644 {
		t.Errorf("~/.ssh/config mode %v", st.Mode)
	}
	e.wantDirArchived(laptop)
	if res.NextStep != "" {
		t.Errorf("next step %q", res.NextStep)
	}
	if _, ok := res.Fields["archive"]; ok {
		t.Errorf("archive %v", res.Fields["archive"])
	}
	// The detail and install.log say what became of the other device.
	log := e.read(installLogPath)
	for _, want := range []string{
		"other device laptop: " + otherDir(laptop) + " was archived to " + e.archiveTarget(laptop) + " without its private keys",
		"~/.ssh/config: the managed block was removed from " + sshConfig + " (device laptop)",
	} {
		if !strings.Contains(res.Detail, want) || !strings.Contains(log, want) {
			t.Errorf("detail or install.log lacks %q:\n%s\n%s", want, res.Detail, log)
		}
	}
	wantNoSecrets(t, e, res)
	wantNoKeyOf(t, res)
	// ~/.ssh/config is written twice: the block at the top, then without
	// the other one.
	if n := e.sshWrites(); n != 2 {
		t.Errorf("~/.ssh/config written %d times", n)
	}

	// Again: nothing is written to ~/.ssh/config, nothing is moved.
	e.ufs.writes = nil
	e.clock.Advance(1e9)
	res = Run(e.deps, Request{})
	wantCode(t, res, codes.Installed)
	if n, mv := e.sshWrites(), e.renames(); n != 0 || len(mv) != 0 {
		t.Errorf("~/.ssh/config written %d times, moved %q", n, mv)
	}
	if res.Detail != "" {
		t.Errorf("detail %q", res.Detail)
	}
}

// R4: blocks that repeat: only the block of this device at the top stays;
// the directory of the other device is archived once.
func TestInstallRepeatedBlocks(t *testing.T) {
	for name, tc := range map[string]struct{ config, want string }{
		"this device, the other, this device": {
			config: block + "Host a\n" + blockOf(laptop) + "Host b\n" + block + "Host c",
			want:   block + "Host a\nHost b\nHost c",
		},
		"this device, the other twice": {
			config: block + "Host a\n" + blockOf(laptop) + blockOf(laptop) + "Host b\n",
			want:   block + "Host a\nHost b\n",
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := newTestEnv(t)
			e.withOtherDevice(laptop)
			e.withSSHConfig(tc.config)
			res := Run(e.deps, Request{})
			wantCode(t, res, codes.Installed)
			if got := e.readHome(sshConfig); got != tc.want {
				t.Errorf("~/.ssh/config %q, want %q", got, tc.want)
			}
			e.wantDirArchived(laptop)
			if mv := e.renames(); !slices.Equal(mv, []string{"Rename " + otherDir(laptop) + " -> " + e.archiveTarget(laptop)}) {
				t.Errorf("moved %q", mv)
			}
			if n := e.sshWrites(); n != 1 {
				t.Errorf("~/.ssh/config written %d times", n)
			}
			if strings.Count(res.Detail, "other device laptop: ") != 1 {
				t.Errorf("detail %q", res.Detail)
			}
		})
	}
}

// R4: a failed verify cleans up nothing: the block and the directory of the
// other device stay as they are.
func TestInstallVerifyFailedKeepsOtherDevice(t *testing.T) {
	e := newTestEnv(t)
	e.withOtherDevice(laptop)
	config := "Host work\n" + blockOf(laptop)
	e.withSSHConfig(config)
	dir := e.snapshot(otherDir(laptop))
	e.procs.Handler = verifyAnswer(codes.TLSPinFailed)
	res := Run(e.deps, Request{})
	wantCode(t, res, codes.InstalledVerifyFailed)
	if got := e.readHome(sshConfig); got != block+config {
		t.Errorf("~/.ssh/config %q", got)
	}
	if got := e.snapshot(otherDir(laptop)); !slices.Equal(got, dir) {
		t.Errorf("%s changed:\n%q\nwas\n%q", otherDir(laptop), got, dir)
	}
	if mv := e.renames(); len(mv) != 0 || res.NextStep != "" {
		t.Errorf("moved %q, next step %q", mv, res.NextStep)
	}
}

// R4: what is not safe is left as it is: an edited block leaves the whole
// of ~/.ssh/config; a directory that cannot be archived leaves every other
// device as it was, its block included. The next step says which device
// and what is wrong; fixed, a second install completes it.
func TestInstallOtherDeviceUnsafe(t *testing.T) {
	edited := "# BEGIN remotecc (managed, do not edit)\nInclude \"" + otherDir(laptop) + "/ssh_config\"\n  User root\n# END remotecc\n"
	for name, tc := range map[string]struct {
		config string
		change func(e *testEnv)
		fix    func(e *testEnv) string
		code   codes.Code
		// next is in the next step, and in the detail.
		next []string
	}{
		"edited block": {
			config: block + "Host a\n" + edited + "Host b\n",
			fix:    func(*testEnv) string { return block + "Host a\n" + blockOf(laptop) + "Host b\n" },
			code:   codes.SSHConfigUnsafe,
			next:   []string{"~/.ssh/config", sshConfig + " has a managed block of remotecc at line 5 that is not the three lines remotecc writes"},
		},
		"block of an unknown directory": {
			config: block + blockOf(laptop) + "# BEGIN remotecc (managed, do not edit)\nInclude \"" + home + "/elsewhere/ssh_config\"\n# END remotecc\n",
			fix:    func(*testEnv) string { return block + blockOf(laptop) },
			code:   codes.SSHConfigUnsafe,
			next:   []string{"at line 7 that includes " + home + "/elsewhere/ssh_config"},
		},
		"subdirectory": {
			config: block + blockOf(laptop) + "Host b\n" + blockOf(tablet),
			change: func(e *testEnv) { must(t, e.home.MkdirAll(otherDir(laptop)+"/sub", 0o700)) },
			fix: func(e *testEnv) string {
				must(t, e.home.Remove(otherDir(laptop)+"/sub"))
				return ""
			},
			code: codes.StatePathUnsafe,
			next: []string{"device laptop", otherDir(laptop) + "/sub is not a plain file"},
		},
		"archive target exists": {
			config: block + blockOf(laptop),
			change: func(e *testEnv) { must(t, e.home.MkdirAll(e.archiveTarget(laptop), 0o700)) },
			fix: func(e *testEnv) string {
				must(t, e.home.Remove(e.archiveTarget(laptop)))
				return ""
			},
			code: codes.StatePathUnsafe,
			next: []string{"device laptop", targetNow(laptop) + " exists already"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := newTestEnv(t)
			e.withOtherDevice(laptop)
			e.withOtherDevice(tablet)
			e.withSSHConfig(tc.config)
			if tc.change != nil {
				tc.change(e)
			}
			dirs := [][]string{e.snapshot(otherDir(laptop)), e.snapshot(otherDir(tablet))}
			res := Run(e.deps, Request{})
			wantCode(t, res, tc.code)
			wantInstalledFields(t, res, codes.ConnectionVerified)
			if got := e.readHome(sshConfig); got != tc.config || e.sshWrites() != 0 {
				t.Errorf("~/.ssh/config %q, written %d times", got, e.sshWrites())
			}
			for i, id := range []string{laptop, tablet} {
				if got := e.snapshot(otherDir(id)); !slices.Equal(got, dirs[i]) {
					t.Errorf("%s changed:\n%q\nwas\n%q", id, got, dirs[i])
				}
			}
			if mv := e.renames(); len(mv) != 0 {
				t.Errorf("moved %q", mv)
			}
			if !strings.HasPrefix(res.NextStep, "The tunnel is installed and verified, but ") || !strings.HasSuffix(res.NextStep, "Fix that, then run the install again.") {
				t.Errorf("next step %q", res.NextStep)
			}
			for _, want := range tc.next {
				if !strings.Contains(res.NextStep, want) || !strings.Contains(res.Detail, want) {
					t.Errorf("next step or detail lacks %q:\n%s\n%s", want, res.NextStep, res.Detail)
				}
			}
			if !strings.Contains(res.Detail, "the tunnel is installed and passed remotecc verify, but cleaning up after the other devices") {
				t.Errorf("detail %q", res.Detail)
			}
			wantNoKeyOf(t, res)

			// Fixed, install again completes it.
			if config := tc.fix(e); config != "" {
				e.withSSHConfig(config)
			}
			res = Run(e.deps, Request{})
			wantCode(t, res, codes.Installed)
			if got := e.readHome(sshConfig); strings.Contains(got, otherDir(laptop)) || !strings.HasPrefix(got, block) || strings.Count(got, "BEGIN remotecc") != 1 {
				t.Errorf("~/.ssh/config %q", got)
			}
			e.wantDirArchived(laptop)
		})
	}
}

// targetNow is where the directory of device id is archived at the time of
// the fake clock, which these tests do not move.
func targetNow(id string) string { return employeeArch + "/" + id + "-20261207-090000" }

// R4: a directory that cannot be moved once every check passed stays, and
// so does its block, so that a second run finds it; the other devices are
// archived all the same. Install again completes it.
func TestInstallOtherDeviceArchiveFails(t *testing.T) {
	e := newTestEnv(t)
	e.withOtherDevice(laptop)
	e.withOtherDevice(tablet)
	e.withSSHConfig(blockOf(laptop) + "Host a\n" + blockOf(tablet) + "Host b\n")
	e.ufs.failRename[otherDir(laptop)] = errors.New("operation not permitted")
	res := Run(e.deps, Request{})
	wantCode(t, res, codes.InternalError)
	if got := e.readHome(sshConfig); got != block+blockOf(laptop)+"Host a\nHost b\n" {
		t.Errorf("~/.ssh/config %q", got)
	}
	e.wantDirArchived(tablet)
	if _, err := e.home.Inspect(otherDir(laptop)); err != nil {
		t.Errorf("%s: %v", otherDir(laptop), err)
	}
	for _, want := range []string{
		"other device laptop: " + otherDir(laptop) + " was not archived: cannot move " + otherDir(laptop),
		"other device tablet: " + otherDir(tablet) + " was archived to",
		"(device tablet); the managed blocks of device laptop stay, so that running again finds their employee state directories",
	} {
		if !strings.Contains(res.Detail, want) {
			t.Errorf("detail lacks %q: %s", want, res.Detail)
		}
	}
	if !strings.Contains(res.NextStep, "device laptop") || !strings.Contains(res.NextStep, "operation not permitted") {
		t.Errorf("next step %q", res.NextStep)
	}

	delete(e.ufs.failRename, otherDir(laptop))
	res = Run(e.deps, Request{})
	wantCode(t, res, codes.Installed)
	if got := e.readHome(sshConfig); got != block+"Host a\nHost b\n" {
		t.Errorf("~/.ssh/config %q", got)
	}
	e.wantDirArchived(laptop)
}

// R4: ~/.ssh/config that cannot be written once the other device is
// archived: SSH_CONFIG_WRITE_FAILED, the file as it was, and the next step
// names the device whose block stays. Install again removes the block of
// the directory now gone.
func TestInstallOtherDeviceSSHWriteFails(t *testing.T) {
	e := newTestEnv(t)
	e.withOtherDevice(laptop)
	// The block of this device is on top already: the only write is the
	// cleanup's.
	config := block + blockOf(laptop) + "Host b\n"
	e.withSSHConfig(config)
	e.ufs.failWrite[sshConfig] = errors.New("disk full")
	res := Run(e.deps, Request{})
	wantCode(t, res, codes.SSHConfigWriteFailed)
	if got := e.readHome(sshConfig); got != config {
		t.Errorf("~/.ssh/config %q", got)
	}
	e.wantDirArchived(laptop)
	if !strings.Contains(res.NextStep, "~/.ssh/config was not cleaned up after device laptop: ") || !strings.Contains(res.NextStep, "disk full") {
		t.Errorf("next step %q", res.NextStep)
	}

	delete(e.ufs.failWrite, sshConfig)
	res = Run(e.deps, Request{})
	wantCode(t, res, codes.Installed)
	if got := e.readHome(sshConfig); got != block+"Host b\n" {
		t.Errorf("~/.ssh/config %q", got)
	}
	if !strings.Contains(res.Detail, "other device laptop: there is no "+otherDir(laptop)) {
		t.Errorf("detail %q", res.Detail)
	}
}

// R4: the file starts with an edited block of the device before when this
// device is installed: install puts its own block on top, as always, and
// the cleanup writes nothing more (SSH_CONFIG_UNSAFE); the directory of the
// device before stays, and the next step names no device, none being known.
func TestInstallEditedBlockOnTop(t *testing.T) {
	e := newTestEnv(t)
	e.withOtherDevice(laptop)
	edited := strings.Replace(blockOf(laptop), "\n# END", "\n  User root\n# END", 1)
	config := edited + "Host b\n"
	e.withSSHConfig(config)
	dir := e.snapshot(otherDir(laptop))
	res := Run(e.deps, Request{})
	wantCode(t, res, codes.SSHConfigUnsafe)
	wantInstalledFields(t, res, codes.ConnectionVerified)
	if got := e.readHome(sshConfig); got != block+config {
		t.Errorf("~/.ssh/config %q", got)
	}
	var writes []string
	for _, w := range e.ufs.writes {
		if strings.HasSuffix(w, sshConfig) || strings.Contains(w, sshDir+"/") {
			writes = append(writes, w)
		}
	}
	if !slices.Equal(writes, []string{"WriteFileAtomic " + sshConfig}) {
		t.Errorf("writes in ~/.ssh %q", writes)
	}
	if got := e.snapshot(otherDir(laptop)); !slices.Equal(got, dir) {
		t.Errorf("%s changed:\n%q\nwas\n%q", otherDir(laptop), got, dir)
	}
	if mv := e.renames(); len(mv) != 0 {
		t.Errorf("moved %q", mv)
	}
	if !strings.Contains(res.NextStep, "~/.ssh/config was not cleaned up after the devices used on this Mac before: ") ||
		!strings.Contains(res.NextStep, "at line 4 that is not the three lines remotecc writes") {
		t.Errorf("next step %q", res.NextStep)
	}
}

// R4: CRLF line ends, and a block at the end without a final line end, are
// recognized and removed as any other.
func TestInstallBlockLineEnds(t *testing.T) {
	for name, tc := range map[string]struct{ config, want string }{
		"CRLF":                 {crlf("Host a\n" + blockOf(laptop) + "Host b\n"), block + "Host a\r\nHost b\r\n"},
		"last without newline": {"Host a\n" + strings.TrimSuffix(blockOf(laptop), "\n"), block + "Host a\n"},
		"last without CRLF":    {crlf("Host a\n" + strings.TrimSuffix(blockOf(laptop), "\n")), block + "Host a\r\n"},
	} {
		t.Run(name, func(t *testing.T) {
			e := newTestEnv(t)
			e.withOtherDevice(laptop)
			e.withSSHConfig(tc.config)
			wantCode(t, Run(e.deps, Request{}), codes.Installed)
			if got := e.readHome(sshConfig); got != tc.want {
				t.Errorf("~/.ssh/config %q, want %q", got, tc.want)
			}
			e.wantDirArchived(laptop)
		})
	}
}

// R4: a directory no block includes is not touched, nor is anything else in
// the parent of the employee state directories, which is never listed.
func TestOtherDirectoriesWithoutBlock(t *testing.T) {
	setup := func(e *testEnv) []string {
		e.withOtherDevice(laptop)
		e.writeLegacy(employeeDirs+"/notes", []byte("mine\n"))
		return append(e.snapshot(otherDir(laptop)), e.readHome(employeeDirs+"/notes"))
	}
	check := func(e *testEnv, before []string) {
		e.t.Helper()
		if got := append(e.snapshot(otherDir(laptop)), e.readHome(employeeDirs+"/notes")); !slices.Equal(got, before) {
			e.t.Errorf("changed:\n%q\nwas\n%q", got, before)
		}
	}
	t.Run("install", func(t *testing.T) {
		e := newTestEnv(t)
		before := setup(e)
		wantCode(t, Run(e.deps, Request{}), codes.Installed)
		check(e, before)
		if _, err := e.home.Inspect(employeeArch); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s: %v", employeeArch, err)
		}
	})
	t.Run("uninstall", func(t *testing.T) {
		e := installedEnv(t)
		before := setup(e)
		res, rec := e.uninstall(nil)
		wantCode(t, res, codes.OK)
		check(e, before)
		if slices.Contains(rec.seq, "user ReadDir "+employeeDirs) {
			t.Errorf("listed %s", employeeDirs)
		}
		if got := e.names(employeeArch); !slices.Equal(got, []string{deviceID + "-20261207-090000"}) {
			t.Errorf("archives %q", got)
		}
	})
}

// R4: uninstall with the blocks and directories of two devices, the current
// one and another: OK, every block gone and every other byte as it was,
// ~/.ssh/config written once, both directories archived; the field archive
// names the current device's, the detail the other's.
func TestUninstallOtherDevices(t *testing.T) {
	e := installedEnv(t)
	e.withOtherDevice(laptop)
	before, after := "Host other\r\n", "  User x \n\n# trailing comment"
	if before+after != sshTail {
		t.Fatal("sshTail")
	}
	e.withSSHConfig(block + before + blockOf(laptop) + after)
	e.ufs.writes = nil
	res, rec := e.uninstall(nil)
	wantCode(t, res, codes.OK)
	if got := e.readHome(sshConfig); got != sshTail {
		t.Errorf("~/.ssh/config %q", got)
	}
	if n := e.sshWrites(); n != 1 {
		t.Errorf("~/.ssh/config written %d times", n)
	}
	e.wantStateDirArchived(res, deviceID)
	e.wantDirArchived(laptop)
	e.wantOnlyKept()
	for _, want := range []string{
		"other device laptop: " + otherDir(laptop) + " was archived to " + e.archiveTarget(laptop),
		"~/.ssh/config: the 2 managed blocks were removed from " + sshConfig + " (devices demo, laptop)",
	} {
		if !strings.Contains(res.Detail, want) {
			t.Errorf("detail lacks %q: %s", want, res.Detail)
		}
	}
	// ~/.ssh/config is written after both directories were moved, and
	// every call of UserFS comes before the first removal in the install
	// directory.
	write, firstRemove := -1, -1
	var moves []int
	for i, s := range rec.seq {
		switch {
		case strings.HasPrefix(s, "user Rename "):
			moves = append(moves, i)
		case s == "user WriteFileAtomic "+sshConfig:
			write = i
		case firstRemove < 0 && strings.HasPrefix(s, "priv Remove "):
			firstRemove = i
		}
		if strings.HasPrefix(s, "user ") && firstRemove >= 0 {
			t.Errorf("%s after the first removal in the install directory", s)
		}
	}
	if len(moves) != 2 || write < moves[1] {
		t.Errorf("moves %v, write %d: %q", moves, write, rec.seq)
	}
	wantNoSecrets(t, e, res)
	wantNoKeyOf(t, res)
}

// R4: blocks in any order, the current device's below another's or twice,
// all go without a report of an edited block; a device without a directory
// has nothing to archive.
func TestUninstallBlocksOutOfOrder(t *testing.T) {
	e := installedEnv(t)
	e.withSSHConfig(blockOf(laptop) + "Host a\n" + block + "Host b\n" + block)
	res, _ := e.uninstall(nil)
	wantCode(t, res, codes.OK)
	if got := e.readHome(sshConfig); got != "Host a\nHost b\n" {
		t.Errorf("~/.ssh/config %q", got)
	}
	e.wantStateDirArchived(res, deviceID)
	for _, want := range []string{"other device laptop: there is no " + otherDir(laptop), "(devices laptop, demo, demo)"} {
		if !strings.Contains(res.Detail, want) {
			t.Errorf("detail lacks %q: %s", want, res.Detail)
		}
	}
	if _, err := e.home.Inspect(e.archiveTarget(laptop)); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("%s: %v", e.archiveTarget(laptop), err)
	}
}

// R4: what is not safe on uninstall: an edited block of another device
// leaves ~/.ssh/config as it is, and that device's directory; a directory
// of another device that cannot be archived stays with its block. The
// current device is archived either way; once fixed, running uninstall
// again completes it.
func TestUninstallOtherDeviceUnsafe(t *testing.T) {
	t.Run("edited block", func(t *testing.T) {
		e := installedEnv(t)
		e.withOtherDevice(laptop)
		edited := strings.Replace(blockOf(laptop), "\n# END", "\n  User root\n# END", 1)
		config := block + edited + sshTail
		e.withSSHConfig(config)
		dir := e.snapshot(otherDir(laptop))
		e.ufs.writes = nil
		res, _ := e.uninstall(nil)
		e.wantEmployeeFailed(res, codes.SSHConfigUnsafe)
		if got := e.readHome(sshConfig); got != config || e.sshWrites() != 0 {
			t.Errorf("~/.ssh/config %q, written %d times", got, e.sshWrites())
		}
		if got := e.snapshot(otherDir(laptop)); !slices.Equal(got, dir) {
			t.Errorf("%s changed", otherDir(laptop))
		}
		e.wantStateDirArchived(res, deviceID)
		if !strings.Contains(res.Detail, "at line 4 that is not the three lines remotecc writes") {
			t.Errorf("detail %q", res.Detail)
		}

		e.withSSHConfig(block + blockOf(laptop) + sshTail)
		res, _ = e.uninstall(nil)
		wantCode(t, res, codes.OK)
		if got := e.readHome(sshConfig); got != sshTail {
			t.Errorf("~/.ssh/config %q", got)
		}
		e.wantDirArchived(laptop)
		e.wantOnlyKept()
	})
	t.Run("directory not safe", func(t *testing.T) {
		e := installedEnv(t)
		e.withOtherDevice(laptop)
		must(t, e.home.MkdirAll(otherDir(laptop)+"/sub", 0o700))
		e.withSSHConfig(block + blockOf(laptop) + sshTail)
		dir := e.snapshot(otherDir(laptop))
		res, _ := e.uninstall(nil)
		e.wantEmployeeFailed(res, codes.StatePathUnsafe)
		if got := e.readHome(sshConfig); got != blockOf(laptop)+sshTail {
			t.Errorf("~/.ssh/config %q", got)
		}
		if got := e.snapshot(otherDir(laptop)); !slices.Equal(got, dir) {
			t.Errorf("%s changed", otherDir(laptop))
		}
		e.wantStateDirArchived(res, deviceID)
		if !strings.Contains(res.Detail, "other device laptop: "+otherDir(laptop)+" was not archived: "+otherDir(laptop)+"/sub is not a plain file") {
			t.Errorf("detail %q", res.Detail)
		}

		must(t, e.home.Remove(otherDir(laptop)+"/sub"))
		res, _ = e.uninstall(nil)
		wantCode(t, res, codes.OK)
		if got := e.readHome(sshConfig); got != sshTail {
			t.Errorf("~/.ssh/config %q", got)
		}
		e.wantDirArchived(laptop)
		e.wantOnlyKept()
	})
	t.Run("~/.ssh/config changed meanwhile", func(t *testing.T) {
		// The employee edits ~/.ssh/config while the directories are
		// archived: her edit stays, and running again removes the blocks.
		e := installedEnv(t)
		e.withOtherDevice(laptop)
		e.withSSHConfig(block + blockOf(laptop) + sshTail)
		edited := block + blockOf(laptop) + sshTail + "\nHost new\n"
		reads := 0
		e.ufs.afterRead = func(p string) {
			if p == sshConfig {
				if reads++; reads == 1 {
					must(t, e.home.WriteFileAtomic(sshConfig, []byte(edited), 0o644))
				}
			}
		}
		res, _ := e.uninstall(nil)
		e.ufs.afterRead = nil
		e.wantEmployeeFailed(res, codes.SSHConfigUnsafe)
		if got := e.readHome(sshConfig); got != edited {
			t.Errorf("~/.ssh/config %q", got)
		}
		if !strings.Contains(res.Detail, sshConfig+" was changed meanwhile") {
			t.Errorf("detail %q", res.Detail)
		}
		e.wantStateDirArchived(res, deviceID)
		e.wantDirArchived(laptop)

		res, _ = e.uninstall(nil)
		wantCode(t, res, codes.OK)
		if got := e.readHome(sshConfig); got != sshTail+"\nHost new\n" {
			t.Errorf("~/.ssh/config %q", got)
		}
	})
	t.Run("~/.ssh/config cannot be read", func(t *testing.T) {
		// No block can be known: the other device stays as it is, the
		// current one is archived.
		e := installedEnv(t)
		e.withOtherDevice(laptop)
		config := block + blockOf(laptop) + sshTail
		e.withSSHConfig(config)
		dir := e.snapshot(otherDir(laptop))
		e.ufs.failRead[sshConfig] = errors.New("input/output error")
		res, _ := e.uninstall(nil)
		delete(e.ufs.failRead, sshConfig)
		e.wantEmployeeFailed(res, codes.SSHConfigWriteFailed)
		if got := e.readHome(sshConfig); got != config {
			t.Errorf("~/.ssh/config %q", got)
		}
		if got := e.snapshot(otherDir(laptop)); !slices.Equal(got, dir) || strings.Contains(res.Detail, "other device") {
			t.Errorf("%s changed; detail %q", otherDir(laptop), res.Detail)
		}
		e.wantStateDirArchived(res, deviceID)
	})
	t.Run("~/.ssh/config codes come first", func(t *testing.T) {
		// The directory fails before ~/.ssh/config is written; the code is
		// that of ~/.ssh/config all the same.
		e := installedEnv(t)
		e.withOtherDevice(laptop)
		must(t, e.home.MkdirAll(otherDir(laptop)+"/sub", 0o700))
		e.withSSHConfig(block + blockOf(laptop) + sshTail)
		e.ufs.failWrite[sshConfig] = errors.New("disk full")
		res, _ := e.uninstall(nil)
		e.wantEmployeeFailed(res, codes.SSHConfigWriteFailed)
		if got := e.readHome(sshConfig); got != block+blockOf(laptop)+sshTail {
			t.Errorf("~/.ssh/config %q", got)
		}
	})
}

// R4: state.json records a directory that is not the device's own: it is
// not touched (Story 3.4) and is no other device either, although its
// name has the form of a device ID; its block goes as the current
// device's, and the state files go (story 3.8).
func TestUninstallRecordedDirectoryNotOtherDevice(t *testing.T) {
	e := installedEnv(t)
	const recorded = employeeDirs + "/other"
	data := e.read(root + "/state.json")
	must(t, e.priv.WriteFileAtomic(root+"/state.json", []byte(strings.ReplaceAll(data, stateDir+`"`, recorded+`"`)), 0o600))
	must(t, e.home.Rename(stateDir, recorded))
	e.withSSHConfig(blockOf("other") + sshTail + "\n" + block)
	dir := e.snapshot(recorded)
	res, _ := e.uninstall(nil)
	e.wantRecordedLeft(res, recorded)
	if got := e.snapshot(recorded); !slices.Equal(got, dir) {
		t.Errorf("%s changed", recorded)
	}
	if got := e.readHome(sshConfig); got != sshTail+"\n" {
		t.Errorf("~/.ssh/config %q", got)
	}
	if strings.Contains(res.Detail, "other device") || !strings.Contains(res.Detail, "(devices demo, demo)") {
		t.Errorf("detail %q", res.Detail)
	}
	if _, err := e.home.Inspect(employeeArch); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("%s: %v", employeeArch, err)
	}
}
