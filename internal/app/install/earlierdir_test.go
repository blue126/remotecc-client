package install

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"slices"
	"strings"
	"testing"

	"github.com/blue126/remotecc-client/internal/buildinfo"
	"github.com/blue126/remotecc-client/internal/core/bundle"
	"github.com/blue126/remotecc-client/internal/core/codes"
	"github.com/blue126/remotecc-client/internal/core/control"
	"github.com/blue126/remotecc-client/internal/port"
	"github.com/blue126/remotecc-client/test/e2e/fakerelease"
)

// Earlier versions of the client had the employee state directories in
// ~/EmployeeWorkspace/remotecc. A reinstall moves that of its device to
// ~/.remotecc; uninstall and the cleanup of other devices know both places.

const (
	earlierDirs = home + "/EmployeeWorkspace/remotecc"
	earlierArch = earlierDirs + "/.archive"
	earlierDir  = earlierDirs + "/" + deviceID
)

// blockAt is the managed block that includes the ssh_config in dir.
func blockAt(dir string) string {
	return "# BEGIN remotecc (managed, do not edit)\nInclude \"" + dir + "/ssh_config\"\n# END remotecc\n"
}

// withStateDir gives alice the employee state directory dir, with a private
// key, as an install left it.
func (e *testEnv) withStateDir(dir string) {
	e.t.Helper()
	must(e.t, e.home.MkdirAll(dir, 0o700))
	for name, data := range map[string]string{
		"client-key": opensshKey, "known_hosts": "192.0.2.10 ssh-ed25519 AAAA\n", "ssh_config": "Host x\n  IdentityFile " + dir + "/client-key\n",
	} {
		must(e.t, e.home.WriteFileAtomic(dir+"/"+name, []byte(data), 0o600))
	}
}

// earlierEnv is installedEnv as an earlier version of the client left it,
// whether or not it was updated since: the files, the record in state.json
// and the block are of the earlier place, and there is no ~/.remotecc.
func earlierEnv(t *testing.T) *testEnv {
	t.Helper()
	e := installedEnv(t)
	must(t, e.home.MkdirAll(earlierDirs, 0o700))
	must(t, e.home.Rename(stateDir, earlierDir))
	must(t, e.home.Remove(employeeDirs))
	e.record(earlierDir)
	e.withSSHConfig(blockAt(earlierDir) + sshTail)
	e.ufs.writes = nil
	return e
}

// record makes state.json record dir instead of stateDir.
func (e *testEnv) record(dir string) {
	e.t.Helper()
	data := e.read(root + "/state.json")
	if !strings.Contains(data, `"`+stateDir+`"`) {
		e.t.Fatalf("state.json %s", data)
	}
	must(e.t, e.priv.WriteFileAtomic(root+"/state.json", []byte(strings.ReplaceAll(data, `"`+stateDir+`"`, `"`+dir+`"`)), 0o600))
}

// archiveOfDir is where dir is archived now.
func (e *testEnv) archiveOfDir(dir string) string {
	i := strings.LastIndex(dir, "/")
	return dir[:i] + "/.archive" + dir[i:] + "-" + e.clock.Now().UTC().Format("20060102-150405")
}

// wantArchivedBeside checks that dir is gone and archived beside itself now,
// without its private key.
func (e *testEnv) wantArchivedBeside(dir string) {
	e.t.Helper()
	if _, err := e.home.Inspect(dir); !errors.Is(err, fs.ErrNotExist) {
		e.t.Errorf("%s: %v", dir, err)
	}
	target := e.archiveOfDir(dir)
	if st, err := e.home.Inspect(target); err != nil || st.Mode != fs.ModeDir|0o700 || st.UID != alice.UID {
		e.t.Errorf("%s: %+v, %v", target, st, err)
	}
	if got := e.names(target); !slices.Equal(got, []string{"known_hosts", "ssh_config"}) {
		e.t.Errorf("%s holds %q", target, got)
	}
}

func wantDetail(t *testing.T, res Result, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(res.Detail, w) {
			t.Errorf("detail lacks %q:\n%s", w, res.Detail)
		}
	}
}

// R4: a reinstall over a device recorded at the earlier place moves it: the
// files go to ~/.remotecc, which state.json records, the earlier directory
// is archived beside itself without its key once verify passed, and its
// block goes with every other byte as it was. Run again, nothing is left to
// do.
func TestReinstallMovesEarlierDir(t *testing.T) {
	e := earlierEnv(t)
	verified := e.procs.Handler
	before := e.snapshot(earlierDir)
	e.procs.Handler = func(ctx context.Context, c port.Cmd) (port.Result, error) {
		if got := e.snapshot(earlierDir); !slices.Equal(got, before) {
			t.Errorf("%s changed before verify: %q", earlierDir, got)
		}
		return verified(ctx, c)
	}
	res := Run(e.deps, Request{})
	wantCode(t, res, codes.Installed)
	if got := e.names(stateDir); !slices.Equal(got, []string{"client-key", "known_hosts", "ssh_config"}) {
		t.Errorf("%s holds %q", stateDir, got)
	}
	for _, d := range []string{employeeDirs, stateDir} {
		if st, err := e.home.Inspect(d); err != nil || st.Mode != fs.ModeDir|0o700 || st.UID != alice.UID {
			t.Errorf("%s: %+v, %v", d, st, err)
		}
	}
	if s := e.read(root + "/state.json"); !strings.Contains(s, `"`+stateDir+`"`) || strings.Contains(s, earlierDirs) {
		t.Errorf("state.json %s", s)
	}
	e.wantArchivedBeside(earlierDir)
	if got := e.readHome(sshConfig); got != block+sshTail {
		t.Errorf("~/.ssh/config %q", got)
	}
	wantDetail(t, res, "earlier employee state directory: "+earlierDir+" was archived to "+e.archiveOfDir(earlierDir)+" without its private keys",
		"the managed block was removed from "+sshConfig+" (device demo)")
	wantNoSecrets(t, e, res)

	e.procs.Handler = verified
	e.ufs.writes = nil
	e.clock.Advance(1e9)
	res = Run(e.deps, Request{})
	wantCode(t, res, codes.Installed)
	if n, mv := e.sshWrites(), e.renames(); n != 0 || len(mv) != 0 || res.Detail != "" {
		t.Errorf("~/.ssh/config written %d times, moved %q, detail %q", n, mv, res.Detail)
	}
}

// R4: no block names the earlier directory: it is found by its path, and the
// parent of it is not listed.
func TestReinstallEarlierDirWithoutBlock(t *testing.T) {
	e := earlierEnv(t)
	e.withSSHConfig(sshTail)
	e.withStateDir(earlierDirs + "/" + laptop)
	other := e.snapshot(earlierDirs + "/" + laptop)
	res := Run(e.deps, Request{})
	wantCode(t, res, codes.Installed)
	e.wantArchivedBeside(earlierDir)
	if got := e.readHome(sshConfig); got != block+sshTail {
		t.Errorf("~/.ssh/config %q", got)
	}
	if got := e.snapshot(earlierDirs + "/" + laptop); !slices.Equal(got, other) {
		t.Errorf("a directory without a block changed: %q", got)
	}
}

// R4: whatever fails once the tunnel is up, the detail names the earlier
// directory and whether it holds a private key; once that is fixed, running
// install again completes the move.
func TestReinstallEarlierDirFails(t *testing.T) {
	holds := func(s string) string {
		return earlierDir + ", the earlier employee state directory of this device, " + s + "; fix what failed, then run install again"
	}
	const (
		still   = "still holds a private key"
		perhaps = "may still hold a private key"
		without = "is still there, without a private key"
	)
	earlierBlock := blockAt(earlierDir)
	for name, tc := range map[string]struct {
		change, fix func(e *testEnv)
		code        codes.Code
		// note is what the detail says of the earlier directory, "" when
		// it is gone.
		note string
		// config is ~/.ssh/config afterwards, where it can be read.
		config string
		// changed is set when the earlier directory is not as it was.
		changed bool
		// next is in the next step; "" when that is the one of the code.
		next string
	}{
		"~/.ssh/config is a link": {
			// As the fake describes a link; it cannot remove one.
			change: func(e *testEnv) { e.ufs.failRead[sshConfig] = port.ErrSymlink },
			fix:    func(e *testEnv) { delete(e.ufs.failRead, sshConfig) },
			code:   codes.SSHConfigUnsafe, note: still,
		},
		"edited block": {
			change: func(e *testEnv) {
				e.withSSHConfig(strings.Replace(earlierBlock, "\n# END", "\n  User root\n# END", 1) + sshTail)
			},
			fix:  func(e *testEnv) { e.withSSHConfig(block + earlierBlock + sshTail) },
			code: codes.SSHConfigUnsafe, note: still, next: "~/.ssh/config was not cleaned up",
			config: block + strings.Replace(earlierBlock, "\n# END", "\n  User root\n# END", 1) + sshTail,
		},
		"verify": {
			change: func(e *testEnv) { e.procs.Handler = verifyAnswer(codes.TLSPinFailed) },
			fix:    func(e *testEnv) { e.procs.Handler = verifyAnswer(codes.ConnectionVerified) },
			code:   codes.InstalledVerifyFailed, note: still, config: block + earlierBlock + sshTail,
		},
		"bootstrap archive": {
			change: func(e *testEnv) {
				must(e.t, e.home.MkdirAll(legacyDir, 0o755))
				must(e.t, e.home.WriteFileAtomic(legacyRoot+"/.workspace-onboarding", []byte("1\n"), 0o600))
			},
			fix:  func(e *testEnv) { must(e.t, e.home.Chmod(legacyDir, 0o700)) },
			code: codes.StatePathUnsafe, note: still, config: block + earlierBlock + sshTail,
		},
		"not a plain file in it": {
			change: func(e *testEnv) { must(e.t, e.home.MkdirAll(earlierDir+"/sub", 0o700)) },
			fix:    func(e *testEnv) { must(e.t, e.home.Remove(earlierDir+"/sub")) },
			code:   codes.StatePathUnsafe, note: perhaps, config: block + earlierBlock + sshTail,
			next: earlierDir + ", the earlier employee state directory of this device, was not archived: " + earlierDir + "/sub is not a plain file",
		},
		"its mode": {
			change: func(e *testEnv) { must(e.t, e.home.Chmod(earlierDir, 0o755)) },
			fix:    func(e *testEnv) { must(e.t, e.home.Chmod(earlierDir, 0o700)) },
			code:   codes.StatePathUnsafe, note: still, config: block + earlierBlock + sshTail, next: "has the mode",
		},
		"its key cannot be removed": {
			change: func(e *testEnv) { e.ufs.failRemove[earlierDir+"/client-key"] = errors.New("not permitted") },
			fix:    func(e *testEnv) { delete(e.ufs.failRemove, earlierDir+"/client-key") },
			code:   codes.InternalError, note: still, config: block + earlierBlock + sshTail, next: "not permitted",
		},
		"it cannot be moved": {
			change: func(e *testEnv) { e.ufs.failRename[earlierDir] = errors.New("not permitted") },
			fix:    func(e *testEnv) { delete(e.ufs.failRename, earlierDir) },
			code:   codes.InternalError, note: without, config: block + earlierBlock + sshTail, changed: true, next: "not permitted",
		},
		"~/.ssh/config cannot be written": {
			change: func(e *testEnv) {
				// The block of this install is on top already.
				e.withSSHConfig(block + earlierBlock + sshTail)
				e.ufs.failWrite[sshConfig] = errors.New("disk full")
			},
			fix:  func(e *testEnv) { delete(e.ufs.failWrite, sshConfig) },
			code: codes.SSHConfigWriteFailed, config: block + earlierBlock + sshTail, changed: true, next: "after device demo: ",
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := earlierEnv(t)
			tc.change(e)
			before := e.snapshot(earlierDir)
			res := Run(e.deps, Request{})
			wantCode(t, res, tc.code)
			if tc.note != "" {
				wantDetail(t, res, holds(tc.note))
			} else if strings.Contains(res.Detail, "private key;") {
				t.Errorf("detail %q", res.Detail)
			}
			if !tc.changed {
				if got := e.snapshot(earlierDir); !slices.Equal(got, before) {
					t.Errorf("%s changed:\n%q\nwas\n%q", earlierDir, got, before)
				}
			}
			if tc.config != "" && e.readHome(sshConfig) != tc.config {
				t.Errorf("~/.ssh/config %q", e.readHome(sshConfig))
			}
			if (tc.next == "") != (res.NextStep == "") || !strings.Contains(res.NextStep, tc.next) {
				t.Errorf("next step %q", res.NextStep)
			}
			wantNoSecrets(t, e, res)

			tc.fix(e)
			res = Run(e.deps, Request{})
			wantCode(t, res, codes.Installed)
			e.wantArchivedBeside(earlierDir)
			if got := e.readHome(sshConfig); got != block+sshTail {
				t.Errorf("~/.ssh/config after the second run %q", got)
			}
		})
	}
}

// R4: this device and the others do not hold each other back.
func TestReinstallEarlierDirAndOtherDevice(t *testing.T) {
	laptopDir := earlierDirs + "/" + laptop
	for name, bad := range map[string]string{"other device unsafe": laptopDir, "this device unsafe": earlierDir} {
		t.Run(name, func(t *testing.T) {
			e := earlierEnv(t)
			e.withStateDir(laptopDir)
			e.withSSHConfig(blockAt(earlierDir) + blockAt(laptopDir) + sshTail)
			must(t, e.home.MkdirAll(bad+"/sub", 0o700))
			res := Run(e.deps, Request{})
			wantCode(t, res, codes.StatePathUnsafe)
			good := laptopDir
			if bad == laptopDir {
				good = earlierDir
			}
			e.wantArchivedBeside(good)
			if got := e.readHome(sshConfig); got != block+blockAt(bad)+sshTail {
				t.Errorf("~/.ssh/config %q", got)
			}
			if !strings.Contains(res.NextStep, bad) {
				t.Errorf("next step %q", res.NextStep)
			}
			must(t, e.home.Remove(bad+"/sub"))
			wantCode(t, Run(e.deps, Request{}), codes.Installed)
			e.wantArchivedBeside(bad)
			if got := e.readHome(sshConfig); got != block+sshTail {
				t.Errorf("~/.ssh/config %q", got)
			}
		})
	}
}

// R4: the directories of another device, at either place or both, are
// archived each beside itself, by install and by uninstall; one that cannot
// be moved keeps every block of the device. "unnamed" has a directory that
// no block includes.
func TestOtherDeviceAtEitherPlace(t *testing.T) {
	now, earlier := otherDir(laptop), earlierDirs+"/"+laptop
	for name, tc := range map[string]struct {
		dirs   []string
		blocks string
	}{
		"earlier":     {[]string{earlier}, blockAt(earlier)},
		"both":        {[]string{now, earlier}, blockAt(now) + blockAt(earlier)},
		"new unnamed": {[]string{now, earlier}, blockAt(earlier)},
		"old unnamed": {[]string{now, earlier}, blockAt(now)},
	} {
		dirs, blocks := tc.dirs, tc.blocks
		setup := func(e *testEnv) {
			for _, d := range dirs {
				e.withStateDir(d)
			}
			e.withSSHConfig(block + blocks + sshTail)
		}
		for role, run := range map[string]func(e *testEnv) (Result, codes.Code, string){
			"install":   func(e *testEnv) (Result, codes.Code, string) { return Run(e.deps, Request{}), codes.Installed, block },
			"uninstall": func(e *testEnv) (Result, codes.Code, string) { res, _ := e.uninstall(nil); return res, codes.OK, "" },
		} {
			t.Run(role+" "+name, func(t *testing.T) {
				e := installedEnv(t)
				setup(e)
				res, code, top := run(e)
				wantCode(t, res, code)
				for _, d := range dirs {
					e.wantArchivedBeside(d)
					wantDetail(t, res, "other device laptop: "+d+" was archived to "+e.archiveOfDir(d))
				}
				if got := e.readHome(sshConfig); got != top+sshTail {
					t.Errorf("~/.ssh/config %q", got)
				}
				if len(dirs) == 1 && strings.Contains(res.Detail, now) {
					t.Errorf("the detail names a place where nothing was: %s", res.Detail)
				}
			})
			t.Run(role+" "+name+" fails", func(t *testing.T) {
				e := installedEnv(t)
				setup(e)
				e.ufs.failRename[earlier] = errors.New("not permitted")
				res, code, top := run(e)
				wantCode(t, res, codes.InternalError)
				if got := e.readHome(sshConfig); got != top+blocks+sshTail {
					t.Errorf("~/.ssh/config %q", got)
				}
				delete(e.ufs.failRename, earlier)
				res, _, _ = run(e)
				wantCode(t, res, code)
				for _, d := range dirs {
					e.wantArchivedBeside(d)
				}
				if got := e.readHome(sshConfig); got != top+sshTail {
					t.Errorf("~/.ssh/config %q", got)
				}
			})
		}
	}
}

// R4: uninstall of a device that state.json records at the earlier place, as
// after an update alone: archived beside itself, and nothing is made at the
// place of today.
func TestUninstallEarlierDir(t *testing.T) {
	e := earlierEnv(t)
	res, rec := e.uninstall(nil)
	wantCode(t, res, codes.OK)
	wantFields(t, res, map[string]any{"stage": UninstalledStage, "archive": e.archiveOfDir(earlierDir)})
	e.wantArchivedBeside(earlierDir)
	e.wantOnlyKept()
	if got := e.readHome(sshConfig); got != sshTail {
		t.Errorf("~/.ssh/config %q", got)
	}
	if _, err := e.home.Inspect(employeeDirs); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("%s: %v", employeeDirs, err)
	}
	if strings.Contains(res.Detail, employeeDirs) || len(res.Notes) != 0 {
		t.Errorf("detail %q, notes %q", res.Detail, res.Notes)
	}
	for _, d := range []string{employeeDirs, earlierDirs} {
		if slices.Contains(rec.seq, "user ReadDir "+d) {
			t.Errorf("listed %s", d)
		}
	}
}

// R4: a reinstall stopped before it cleaned up, so the device is at both
// places: both are archived, whichever state.json records, also without a
// block. One that fails leaves the state files, and running again completes
// it.
func TestUninstallBothDirs(t *testing.T) {
	for name, recorded := range map[string]string{"records the new": stateDir, "records the earlier": earlierDir} {
		other := earlierDir
		if recorded == earlierDir {
			other = stateDir
		}
		setup := func(t *testing.T) *testEnv {
			e := installedEnv(t)
			e.withStateDir(earlierDir)
			if recorded != stateDir {
				e.record(recorded)
			}
			e.withSSHConfig(block + blockAt(earlierDir) + sshTail)
			return e
		}
		t.Run(name, func(t *testing.T) {
			e := setup(t)
			res, _ := e.uninstall(nil)
			wantCode(t, res, codes.OK)
			wantFields(t, res, map[string]any{"archive": e.archiveOfDir(recorded)})
			for _, d := range []string{recorded, other} {
				e.wantArchivedBeside(d)
				wantDetail(t, res, "employee state directory: "+d+" was archived to "+e.archiveOfDir(d))
			}
			if got := e.readHome(sshConfig); got != sshTail {
				t.Errorf("~/.ssh/config %q", got)
			}
			e.wantOnlyKept()
			wantNoSecrets(t, e, res)
		})
		for _, bad := range []string{recorded, other} {
			t.Run(name+", "+bad+" fails", func(t *testing.T) {
				e := setup(t)
				must(t, e.home.MkdirAll(bad+"/sub", 0o700))
				res, _ := e.uninstall(nil)
				e.wantEmployeeFailed(res, codes.StatePathUnsafe)
				wantDetail(t, res, "employee state directory: "+bad+" was not archived: ")
				good, field := other, any(nil)
				if bad == other {
					good, field = recorded, e.archiveOfDir(recorded)
				}
				e.wantArchivedBeside(good)
				if res.Fields["archive"] != field {
					t.Errorf("archive %v, want %v", res.Fields["archive"], field)
				}
				if got := e.readHome(sshConfig); got != sshTail {
					t.Errorf("~/.ssh/config %q", got)
				}
				must(t, e.home.Remove(bad+"/sub"))
				res, _ = e.uninstall(nil)
				wantCode(t, res, codes.OK)
				wantFields(t, res, map[string]any{"archive": e.archiveOfDir(bad)})
				e.wantArchivedBeside(bad)
				e.wantOnlyKept()
			})
		}
	}
}

// otherBundle replaces the bundle in alice's downloads by one of the device
// id, with everything else as in ok-base, signed by a key the build trusts
// from here on.
func (e *testEnv) otherBundle(id string) {
	e.t.Helper()
	zipData, _ := readVector(e.t, "ok-base")
	r, err := zip.NewReader(bytes.NewReader(zipData), int64(len(zipData)))
	must(e.t, err)
	signer := fakerelease.NewSigner(7, 7)
	setBuild(e.t, buildinfo.DevVersion, strings.Split(strings.TrimSpace(string(signer.Public())), "\n")[1])
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	var manifest []byte
	for _, f := range r.File {
		in, err := f.Open()
		must(e.t, err)
		data, err := io.ReadAll(in)
		must(e.t, err)
		switch f.Name {
		case "manifest.json":
			data = []byte(strings.NewReplacer(`"demo"`, `"`+id+`"`, `"oci-hub-demo"`, `"oci-hub-`+id+`"`,
				bundle.TunnelName("demo"), bundle.TunnelName(id)).Replace(string(data)))
			manifest = data
		case "manifest.json.minisig":
			data = signer.Sign(manifest)
		}
		out, err := w.CreateHeader(&zip.FileHeader{Name: f.Name, Method: f.Method})
		must(e.t, err)
		_, err = out.Write(data)
		must(e.t, err)
	}
	must(e.t, w.Close())
	must(e.t, e.home.WriteFileAtomic(downloads+"/device-bundle.zip", buf.Bytes(), 0o600))
	must(e.t, e.home.WriteFileAtomic(downloads+"/device-bundle.sha256", fmt.Appendf(nil, "%x\n", sha256.Sum256(buf.Bytes())), 0o600))
}

// R4: a reinstall of a device at the earlier place whose tunnel does not
// come up leaves a key at both places, and a block of the earlier one alone;
// the detail says so. Then another device is installed: both are archived.
func TestStoppedReinstallThenOtherDevice(t *testing.T) {
	e := earlierEnv(t)
	up := e.daemon.tunnel
	e.daemon.tunnel = func(int) control.TunnelState { return control.TunnelStateConnecting }
	stop := e.advanceWhileWaiting()
	res := Run(e.deps, Request{})
	stop()
	wantCode(t, res, codes.InstalledVerifyFailed)
	const note = earlierDir + ", the earlier employee state directory of this device, still holds a private key"
	wantDetail(t, res, "the tunnel did not come up within", note)
	if !strings.Contains(e.read(installLogPath), note) {
		t.Error("install.log does not name the earlier directory")
	}
	for _, d := range []string{stateDir, earlierDir} {
		if _, err := e.home.Inspect(d + "/client-key"); err != nil {
			t.Fatal(err)
		}
	}
	if got := e.readHome(sshConfig); got != blockAt(earlierDir)+sshTail {
		t.Fatalf("~/.ssh/config %q", got)
	}

	e.otherBundle(laptop)
	e.daemon.tunnel, e.daemon.device, e.daemon.dir = up, laptop, otherDir(laptop)
	res = Run(e.deps, Request{})
	wantCode(t, res, codes.Installed)
	e.wantArchivedBeside(stateDir)
	e.wantArchivedBeside(earlierDir)
	if got := e.readHome(sshConfig); got != blockOf(laptop)+sshTail {
		t.Errorf("~/.ssh/config %q", got)
	}
}

// R4: the files cannot be written to the new place: the device goes on with
// its old record, program, daemon and files. Run again, the move completes.
func TestReinstallNewDirNotWritten(t *testing.T) {
	for name, tc := range map[string]struct {
		change, fix func(e *testEnv)
		code        codes.Code
		why         string
	}{
		"disk full": {
			func(e *testEnv) { e.ufs.failWrite[stateDir+"/known_hosts"] = errors.New("disk full") },
			func(e *testEnv) { delete(e.ufs.failWrite, stateDir+"/known_hosts") },
			codes.InternalError, "disk full",
		},
		"mode": {
			func(e *testEnv) { must(e.t, e.home.MkdirAll(stateDir, 0o755)) },
			func(e *testEnv) { must(e.t, e.home.Chmod(stateDir, 0o700)) },
			codes.StatePathUnsafe, "run chmod 700 on it",
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := earlierEnv(t)
			tc.change(e)
			before, record := e.snapshot(earlierDir), e.read(root+"/state.json")
			link, err := e.priv.Readlink(root + "/current")
			must(t, err)
			e.setVersion("1.2.4")
			e.startMark()
			res := Run(e.deps, Request{})
			wantCode(t, res, tc.code)
			wantDetail(t, res, tc.why, "; the daemon was started again", earlierDir+", the earlier employee state directory of this device, still holds a private key")
			if got := e.read(root + "/state.json"); got != record {
				t.Errorf("state.json %s", got)
			}
			if got, err := e.priv.Readlink(root + "/current"); err != nil || got != link {
				t.Errorf("current %q, %v", got, err)
			}
			if c := e.svc.Calls()[e.svcMark:]; !slices.Equal(c[len(c)-2:], []string{"Stop", "Start"}) || !running(e.svc) {
				t.Errorf("service calls %q", c)
			}
			if got := e.snapshot(earlierDir); !slices.Equal(got, before) {
				t.Errorf("%s changed: %q", earlierDir, got)
			}
			if got := e.readHome(sshConfig); got != blockAt(earlierDir)+sshTail {
				t.Errorf("~/.ssh/config %q", got)
			}

			tc.fix(e)
			wantCode(t, Run(e.deps, Request{}), codes.Installed)
			e.wantArchivedBeside(earlierDir)
			if s := e.read(root + "/state.json"); !strings.Contains(s, `"`+stateDir+`"`) {
				t.Errorf("state.json %s", s)
			}
		})
	}
}

// R4: the place in use is not held back by the other one being behind a
// link, for the current device and for others; the result says that it was
// not checked. The place in use behind a link fails.
func TestUninstallOtherPlaceBehindLink(t *testing.T) {
	workspace := home + "/EmployeeWorkspace"
	for name, tc := range map[string]struct {
		env          func(t *testing.T) *testEnv
		dir, skipped string
		link         string
	}{
		"~/.remotecc":         {earlierEnv, earlierDir, stateDir, employeeDirs},
		"~/EmployeeWorkspace": {installedEnv, stateDir, earlierDir, workspace},
	} {
		beside := func(dir string) string { return strings.TrimSuffix(dir, deviceID) + laptop }
		t.Run(name, func(t *testing.T) {
			e := tc.env(t)
			other := beside(tc.dir)
			e.withStateDir(other)
			e.withSSHConfig(blockAt(tc.dir) + blockAt(other) + sshTail)
			must(t, e.home.MkdirAll(home+"/real", 0o700))
			must(t, e.home.Symlink(home+"/real", tc.link))
			res, _ := e.uninstall(nil)
			wantCode(t, res, codes.OK)
			e.wantArchivedBeside(tc.dir)
			e.wantArchivedBeside(other)
			e.wantOnlyKept()
			if got := e.readHome(sshConfig); got != sshTail {
				t.Errorf("~/.ssh/config %q", got)
			}
			const why = " was not checked, because "
			wantDetail(t, res, "employee state directory: "+tc.skipped+why, "other device laptop: "+beside(tc.skipped)+why)
			if len(res.Notes) != 1 || !strings.HasPrefix(res.Notes[0], tc.skipped+why) ||
				!strings.Contains(res.Notes[0], "symbolic link; it may hold a private key. Check it yourself.") {
				t.Errorf("notes %q", res.Notes)
			}
		})
		t.Run(name+" in use", func(t *testing.T) {
			e := tc.env(t)
			e.ufs.failRead[strings.TrimSuffix(tc.dir, "/"+deviceID)] = port.ErrSymlink
			e.ufs.failRead[tc.dir] = port.ErrSymlink
			res, _ := e.uninstall(nil)
			e.wantEmployeeFailed(res, codes.StatePathUnsafe)
			if len(res.Notes) != 0 {
				t.Errorf("notes %q", res.Notes)
			}
		})
	}
}
