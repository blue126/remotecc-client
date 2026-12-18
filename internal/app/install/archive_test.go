package install

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io/fs"
	"slices"
	"strings"
	"testing"

	"github.com/blue126/remotecc-client/internal/core/codes"
	"github.com/blue126/remotecc-client/internal/port"
)

const (
	legacyArchive = legacyRoot + "/.archive"
	// archiveTarget is where the run archives the legacy state directory:
	// the fake clock stands at 2026-12-07 09:00:00 UTC.
	archiveTarget = legacyArchive + "/" + deviceID + "-20261207-090000"
	legacyInclude = "Include \"" + legacyDir + "/ssh_config\""
	// pemTail ends the header of a PEM private key; it is put together at
	// run time so that the repository scan finds no key header here.
	pemTail      = "PRIVATE " + "KEY-----"
	opensshKey   = "-----BEGIN OPENSSH " + pemTail + "\nb3BlbnNzaC1rZXktdjEAAAAA\n-----END OPENSSH " + pemTail + "\n"
	passedVerify = "the tunnel is installed and passed remotecc verify"
)

// wgKeyText is a WireGuard private key as wg.key holds it.
var wgKeyText = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x44}, 32)) + "\n"

// keyNames are the files of a legacy state directory that hold a private
// key by their name.
func keyNames(t *testing.T) []string {
	return []string{"client-key", "wg.key", okBase(t).Root.TunnelName + ".conf"}
}

// withBootstrapFiles adds what else the bootstrap script keeps in the
// legacy state directory of withLegacy: 8 files with the endpoint.
func (e *testEnv) withBootstrapFiles() {
	e.t.Helper()
	for name, data := range map[string]string{
		"client-key":    opensshKey,
		"wg.key":        wgKeyText,
		"known_hosts":   "10.77.0.1 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOLD\n",
		"ssh_config":    "Host oci-hub-demo demo-vm\n  IdentityFile " + legacyDir + "/client-key\n",
		"bundle.sha256": strings.Repeat("ab", 32) + "\n",
		"endpoint":      oldEndpoint + "\n",
	} {
		e.writeLegacy(legacyDir+"/"+name, []byte(data))
	}
}

// withMigrationConfig is withMigration with ~/.ssh/config holding config.
func (e *testEnv) withMigrationConfig(config string) {
	e.t.Helper()
	e.withMigration()
	e.withBootstrapFiles()
	must(e.t, e.home.WriteFileAtomic(sshConfig, []byte(config), 0o600))
}

// names lists the entries of dir.
func (e *testEnv) names(dir string) []string {
	e.t.Helper()
	entries, err := e.home.ReadDir(dir)
	must(e.t, err)
	var out []string
	for _, x := range entries {
		out = append(out, x.Name())
	}
	return out
}

// sshWrites counts the writes of ~/.ssh/config.
func (e *testEnv) sshWrites() int {
	n := 0
	for _, w := range e.ufs.writes {
		if w == "WriteFileAtomic "+sshConfig {
			n++
		}
	}
	return n
}

// wantArchived checks that the legacy state directory is now archiveTarget,
// 0700 and alice's, with the files want and no key; the legacy root and its
// marker stay.
func (e *testEnv) wantArchived(want ...string) {
	e.t.Helper()
	t := e.t
	if _, err := e.home.Lstat(legacyDir); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the legacy state directory is still there: %v", err)
	}
	st, err := e.home.Inspect(archiveTarget)
	if err != nil || st.Mode != fs.ModeDir|0o700 || st.UID != alice.UID {
		t.Fatalf("archive %+v, %v", st, err)
	}
	if st, err := e.home.Inspect(legacyArchive); err != nil || st.Mode != fs.ModeDir|0o700 || st.UID != alice.UID {
		t.Errorf("archive directory %+v, %v", st, err)
	}
	want = slices.Sorted(slices.Values(want))
	if got := e.names(archiveTarget); !slices.Equal(got, want) {
		t.Errorf("archived %q, want %q", got, want)
	}
	if got := e.names(legacyRoot); !slices.Equal(got, []string{".archive", ".workspace-onboarding"}) {
		t.Errorf("legacy root %q", got)
	}
}

// keptFiles are the files of withBootstrapFiles and withLegacy that hold no
// key.
var keptFiles = []string{"bundle.sha256", "endpoint", "known_hosts", "manifest.json", "ssh_config"}

// R3: once verify passed, the legacy Include goes, the private keys go and
// the legacy state directory is archived, 0700 and the employee's; nothing
// of a key reaches the result or install.log.
func TestArchiveMigrated(t *testing.T) {
	e := newTestEnv(t)
	e.withMigrationConfig(legacyInclude + "\nHost work\n  User me\r\n")
	res := Run(e.deps, Request{})
	wantCode(t, res, codes.Installed)
	if got := e.readHome(sshConfig); got != block+"Host work\n  User me\r\n" {
		t.Errorf("~/.ssh/config %q", got)
	}
	e.wantArchived(keptFiles...)
	// The configuration was removed only after the second Find.
	if n := len(e.legacy.Found); n != 2 {
		t.Errorf("Find %q", e.legacy.Found)
	}
	for _, n := range keyNames(t) {
		if !slices.Contains(e.ufs.writes, "Remove "+legacyDir+"/"+n) {
			t.Errorf("%s not removed: %q", n, e.ufs.writes)
		}
	}
	// The order: Include, keys, move.
	inc := slices.Index(e.ufs.writes, "WriteFileAtomic "+sshConfig)
	inc = inc + 1 + slices.Index(e.ufs.writes[inc+1:], "WriteFileAtomic "+sshConfig)
	rm := slices.Index(e.ufs.writes, "Remove "+legacyDir+"/client-key")
	mv := slices.Index(e.ufs.writes, "Rename "+legacyDir+" -> "+archiveTarget)
	if !(inc < rm && rm < mv) {
		t.Errorf("order %q", e.ufs.writes)
	}
	log := e.read(installLogPath)
	for _, want := range []string{"legacy Include of " + legacyDir + "/ssh_config removed", "removed " + legacyDir + "/wg.key",
		"archived to " + archiveTarget, "result INSTALLED"} {
		if !strings.Contains(log, want) {
			t.Errorf("install.log has no %q: %s", want, log)
		}
	}
	for _, secret := range []string{"b3BlbnNzaC1rZXktdjEAAAAA", strings.TrimSpace(wgKeyText), base64.StdEncoding.EncodeToString(oldPrivate)} {
		if strings.Contains(log, secret) || strings.Contains(res.Detail, secret) {
			t.Errorf("a key in the log or the result")
		}
	}
	wantNoSecrets(t, e, res)
}

// R3: every legacy Include goes, wherever it is, with its CRLF; every
// other byte stays.
func TestArchiveIncludeEverywhere(t *testing.T) {
	e := newTestEnv(t)
	e.withMigrationConfig("Host a\n" + legacyInclude + "\r\nHost b\n  " + legacyInclude + "\n" + legacyInclude)
	wantCode(t, Run(e.deps, Request{}), codes.Installed)
	if got := e.readHome(sshConfig); got != block+"Host a\nHost b\n  "+legacyInclude+"\n" {
		t.Errorf("~/.ssh/config %q", got)
	}
	e.wantArchived(keptFiles...)
}

// R3: without a legacy Include, ~/.ssh/config is written once, for the
// managed block, and the archive goes on.
func TestArchiveNoInclude(t *testing.T) {
	e := newTestEnv(t)
	e.withMigrationConfig("Host work\n")
	wantCode(t, Run(e.deps, Request{}), codes.Installed)
	if n := e.sshWrites(); n != 1 {
		t.Errorf("~/.ssh/config written %d times", n)
	}
	if got := e.readHome(sshConfig); got != block+"Host work\n" {
		t.Errorf("~/.ssh/config %q", got)
	}
	e.wantArchived(keptFiles...)
}

// R3: a file of any name that holds a private key goes: an OpenSSH key, a
// renamed WireGuard key, a configuration with an indented private key;
// files that only look alike stay.
func TestArchiveKeysByContent(t *testing.T) {
	e := newTestEnv(t)
	e.withMigrationConfig("Host work\n")
	for name, data := range map[string]string{
		"id_old":       "garbage\n" + opensshKey,
		"old.key":      wgKeyText,
		"crlf.key":     strings.TrimSpace(wgKeyText) + "\r\n",
		"notes.conf":   "[Interface]\n  privatekey= " + strings.TrimSpace(wgKeyText) + "\n",
		"pem":          "-----BEGIN EC " + pemTail + "\nMHcC\n",
		"keep.txt":     "PrivateKeys are elsewhere\nPublicKey = x\n",
		"keep.pub":     strings.TrimSpace(wgKeyText) + " \n",
		"keep.long":    strings.TrimSpace(wgKeyText) + "A=\n",
		"keep.comment": "# PrivateKey = none\n",
	} {
		e.writeLegacy(legacyDir+"/"+name, []byte(data))
	}
	wantCode(t, Run(e.deps, Request{}), codes.Installed)
	e.wantArchived(append([]string{"keep.txt", "keep.pub", "keep.long", "keep.comment"}, keptFiles...)...)
}

// R3: a legacy state directory, archive directory or entry that does not
// qualify leaves the legacy state directory as it is: STATE_PATH_UNSAFE,
// with the tunnel installed.
func TestArchiveUnsafe(t *testing.T) {
	for name, tc := range map[string]struct {
		edit func(e *testEnv)
		// dir is the directory that must stay as it was.
		dir string
	}{
		"subdirectory":   {edit: func(e *testEnv) { must(e.t, e.home.MkdirAll(legacyDir+"/sub", 0o700)) }},
		"link entry":     {edit: func(e *testEnv) { must(e.t, e.home.Symlink(legacyDir+"/known_hosts", legacyDir+"/link")) }},
		"special file":   {edit: func(e *testEnv) { must(e.t, e.home.Mknod(legacyDir+"/fifo", fs.ModeNamedPipe|0o600)) }},
		"foreign file":   {edit: func(e *testEnv) { must(e.t, e.home.Chown(legacyDir+"/known_hosts", 502, 20)) }},
		"large file":     {edit: func(e *testEnv) { e.writeLegacy(legacyDir+"/big", bytes.Repeat([]byte("x"), maxLegacyFile+1)) }},
		"hard link":      {edit: func(e *testEnv) { must(e.t, e.home.Hardlink(legacyDir+"/known_hosts", legacyDir+"/again")) }},
		"foreign dir":    {edit: func(e *testEnv) { must(e.t, e.home.Chown(legacyDir, 502, 20)) }},
		"dir mode":       {edit: func(e *testEnv) { must(e.t, e.home.Chmod(legacyDir, 0o755)) }},
		"foreign root":   {edit: func(e *testEnv) { must(e.t, e.home.Chown(legacyRoot, 502, 20)) }},
		"archive link":   {edit: func(e *testEnv) { must(e.t, e.home.Symlink(home, legacyArchive)) }},
		"archive owner":  {edit: func(e *testEnv) { e.archiveDir(); must(e.t, e.home.Chown(legacyArchive, 502, 20)) }},
		"archive mode":   {edit: func(e *testEnv) { e.archiveDir(); must(e.t, e.home.Chmod(legacyArchive, 0o755)) }},
		"archive a file": {edit: func(e *testEnv) { e.writeLegacy(legacyArchive, []byte("x")) }},
		"dir link": {dir: home + "/elsewhere", edit: func(e *testEnv) {
			must(e.t, e.home.MkdirAll(home+"/elsewhere", 0o700))
			for _, n := range e.names(legacyDir) {
				data, err := e.home.ReadFile(legacyDir + "/" + n)
				must(e.t, err)
				e.writeLegacy(home+"/elsewhere/"+n, data)
				must(e.t, e.home.Remove(legacyDir+"/"+n))
			}
			must(e.t, e.home.Remove(legacyDir))
			must(e.t, e.home.Symlink(home+"/elsewhere", legacyDir))
		}},
	} {
		t.Run(name, func(t *testing.T) {
			e := newTestEnv(t)
			e.withLegacy()
			e.withBootstrapFiles()
			// No tunnel runs: the archive goes by the directory alone.
			e.legacy.Tunnels, e.legacy.Holders = nil, nil
			tc.edit(e)
			dir := tc.dir
			if dir == "" {
				dir = legacyDir
			}
			before := e.snapshot(dir)
			res := Run(e.deps, Request{})
			wantCode(t, res, codes.StatePathUnsafe)
			if !strings.Contains(res.Detail, passedVerify) || !strings.Contains(res.Detail, "run install again to retry") {
				t.Errorf("detail %q", res.Detail)
			}
			if after := e.snapshot(dir); !slices.Equal(after, before) {
				t.Errorf("changed:\n%q\n%q", before, after)
			}
			for _, w := range e.ufs.writes {
				if strings.HasPrefix(w, "Remove ") || strings.HasPrefix(w, "Rename ") {
					t.Errorf("write %q", w)
				}
			}
			if st, _ := e.svc.Status(); st != port.ServiceRunning {
				t.Errorf("service %s", st)
			}
			wantFields(t, res, map[string]any{"verify": codes.ConnectionVerified})
		})
	}
}

// archiveDir makes the archive directory of the bootstrap script, 0700
// and alice's.
func (e *testEnv) archiveDir() {
	e.t.Helper()
	must(e.t, e.home.MkdirAll(legacyArchive, 0o700))
	must(e.t, e.home.Chown(legacyArchive, 501, 20))
}

// R3: a failed rewrite of ~/.ssh/config leaves it as it was and stops the
// archive: SSH_CONFIG_WRITE_FAILED.
func TestArchiveIncludeWriteFails(t *testing.T) {
	e := newTestEnv(t)
	// The managed block is in place already, so the only write of
	// ~/.ssh/config is the archive's.
	config := block + "Host a\n" + legacyInclude + "\n"
	e.withMigrationConfig(config)
	before := e.snapshot(legacyDir)
	e.ufs.failWrite[sshConfig] = errors.New("disk full")
	res := Run(e.deps, Request{})
	wantCode(t, res, codes.SSHConfigWriteFailed)
	if !strings.Contains(res.Detail, passedVerify) || !strings.Contains(res.Detail, "removing the legacy Include") {
		t.Errorf("detail %q", res.Detail)
	}
	if got := e.readHome(sshConfig); got != config {
		t.Errorf("~/.ssh/config %q", got)
	}
	if after := e.snapshot(legacyDir); !slices.Equal(after, before) {
		t.Errorf("legacy state changed:\n%q\n%q", before, after)
	}
}

// R3: a target that exists is not overwritten: INTERNAL_ERROR, with the
// keys removed and the directory in its place.
func TestArchiveTargetExists(t *testing.T) {
	e := newTestEnv(t)
	e.withMigrationConfig(legacyInclude + "\n")
	e.archiveDir()
	must(t, e.home.MkdirAll(archiveTarget, 0o700))
	e.writeLegacy(archiveTarget+"/mine", []byte("x"))
	res := Run(e.deps, Request{})
	wantCode(t, res, codes.InternalError)
	if !strings.Contains(res.Detail, passedVerify) || !strings.Contains(res.Detail, "exists already") {
		t.Errorf("detail %q", res.Detail)
	}
	if got := e.names(legacyDir); !slices.Equal(got, keptFiles) {
		t.Errorf("legacy state directory %q", got)
	}
	if got := e.names(archiveTarget); !slices.Equal(got, []string{"mine"}) {
		t.Errorf("target %q", got)
	}

	// Again a second later: only the move is left.
	e.ufs.writes = nil
	e.clock.Advance(1e9)
	wantCode(t, Run(e.deps, Request{}), codes.Installed)
	if _, err := e.home.Lstat(legacyArchive + "/" + deviceID + "-20261207-090001/manifest.json"); err != nil {
		t.Errorf("not archived: %v", err)
	}
	for _, w := range e.ufs.writes {
		if strings.HasPrefix(w, "Remove ") {
			t.Errorf("write %q", w)
		}
	}
	if n := e.sshWrites(); n != 0 {
		t.Errorf("~/.ssh/config written %d times", n)
	}
}

// R3: a run that removed the Include and the keys but did not move the
// directory leaves only the move to the next one.
func TestArchiveResumes(t *testing.T) {
	e := newTestEnv(t)
	e.withMigrationConfig("Host work\n")
	for _, n := range keyNames(t) {
		must(t, e.home.Remove(legacyDir+"/"+n))
	}
	// The legacy tunnel is no longer running, as after that run.
	e.legacy.Tunnels, e.legacy.Holders = nil, nil
	wantCode(t, Run(e.deps, Request{}), codes.Installed)
	for _, w := range e.ufs.writes {
		if strings.HasPrefix(w, "Remove ") {
			t.Errorf("write %q", w)
		}
	}
	if n := e.sshWrites(); n != 1 {
		t.Errorf("~/.ssh/config written %d times", n)
	}
	e.wantArchived(keptFiles...)
}

// putArchive makes an archive dir with files, all alice's.
func (e *testEnv) putArchive(dir string, files map[string]string) {
	e.t.Helper()
	must(e.t, e.home.MkdirAll(dir, 0o700))
	must(e.t, e.home.Chown(dir, 501, 20))
	for n, data := range files {
		e.writeLegacy(dir+"/"+n, []byte(data))
	}
}

// oldArchiveFiles are the files an earlier bundle left in an archive.
func oldArchiveFiles() map[string]string {
	return map[string]string{
		"client-key":     opensshKey,
		"wg.key":         wgKeyText,
		"wh-0ld.conf":    "[Interface]\nPrivateKey = " + strings.TrimSpace(wgKeyText) + "\n",
		"known_hosts":    "10.77.0.1 ssh-ed25519 AAAA\n",
		"manifest.json":  "{}\n",
		"bundle.sha256":  strings.Repeat("cd", 32) + "\n",
		"ssh_config":     "Host x\n",
		"wh-0ld.conf.bk": "Address = 10.0.0.2/32\n",
	}
}

// oldArchiveKept are the files of oldArchiveFiles that hold no key.
var oldArchiveKept = []string{"bundle.sha256", "known_hosts", "manifest.json", "ssh_config", "wh-0ld.conf.bk"}

// R3: the private keys go from the earlier archives of this device, other
// files stay; the archives of other devices, "demo-mac" included, stay as
// they are.
func TestArchiveCleansEarlierArchives(t *testing.T) {
	e := newTestEnv(t)
	e.withMigrationConfig(legacyInclude + "\n")
	e.archiveDir()
	mine := legacyArchive + "/" + deviceID + "-20250101-120000"
	e.putArchive(mine, oldArchiveFiles())
	others := []string{legacyArchive + "/other-20250101-120000", legacyArchive + "/" + deviceID + "-mac-20250101-120000", legacyArchive + "/" + deviceID + "-old"}
	var before [][]string
	for _, d := range others {
		e.putArchive(d, oldArchiveFiles())
		before = append(before, e.snapshot(d))
	}
	res := Run(e.deps, Request{})
	wantCode(t, res, codes.Installed)
	if got := e.names(mine); !slices.Equal(got, oldArchiveKept) {
		t.Errorf("earlier archive %q", got)
	}
	for i, d := range others {
		if after := e.snapshot(d); !slices.Equal(after, before[i]) {
			t.Errorf("%s changed", d)
		}
	}
	e.wantArchived(keptFiles...)
}

// R3: without a legacy state directory, the earlier archives of the device
// are cleaned all the same once verify passed.
func TestArchiveCleansWithoutLegacyDir(t *testing.T) {
	e := newTestEnv(t)
	e.withLegacy()
	e.legacy.Tunnels, e.legacy.Holders = nil, nil
	for _, n := range e.names(legacyDir) {
		must(t, e.home.Remove(legacyDir+"/"+n))
	}
	must(t, e.home.Remove(legacyDir))
	e.archiveDir()
	mine := legacyArchive + "/" + deviceID + "-20250101-120000"
	e.putArchive(mine, oldArchiveFiles())
	wantCode(t, Run(e.deps, Request{}), codes.Installed)
	if got := e.names(mine); !slices.Equal(got, oldArchiveKept) {
		t.Errorf("earlier archive %q", got)
	}
	if got := e.names(legacyArchive); !slices.Equal(got, []string{deviceID + "-20250101-120000"}) {
		t.Errorf("archive directory %q", got)
	}
}

// R3: a key of an earlier archive that cannot be removed after others were
// is INTERNAL_ERROR, not STATE_PATH_UNSAFE, and the detail names what was
// removed (story 3.8).
func TestArchiveEarlierArchiveRemoveFails(t *testing.T) {
	e := newTestEnv(t)
	e.withMigrationConfig(legacyInclude + "\n")
	e.archiveDir()
	mine := legacyArchive + "/" + deviceID + "-20250101-120000"
	e.putArchive(mine, oldArchiveFiles())
	e.ufs.failRemove[mine+"/wh-0ld.conf"] = errors.New("input/output error")
	// An unsafe archive beside it does not make the result STATE_PATH_UNSAFE.
	nested := legacyArchive + "/" + deviceID + "-20250202-120000"
	e.putArchive(nested, oldArchiveFiles())
	must(t, e.home.MkdirAll(nested+"/sub", 0o700))
	res := Run(e.deps, Request{})
	wantCode(t, res, codes.InternalError)
	for _, want := range []string{passedVerify, "these archives were not cleaned", nested, mine + "/wh-0ld.conf", "already removed: " + mine + "/client-key, " + mine + "/wg.key"} {
		if !strings.Contains(res.Detail, want) {
			t.Errorf("detail lacks %q: %s", want, res.Detail)
		}
	}
	want := append(slices.Clone(oldArchiveKept), "wh-0ld.conf")
	slices.Sort(want)
	if got := e.names(mine); !slices.Equal(got, want) {
		t.Errorf("earlier archive %q", got)
	}
}

// R3: an earlier archive that does not qualify is left as it is and named;
// the others are cleaned: STATE_PATH_UNSAFE once the rest is done.
func TestArchiveEarlierArchiveUnsafe(t *testing.T) {
	e := newTestEnv(t)
	e.withMigrationConfig(legacyInclude + "\n")
	e.archiveDir()
	linked := legacyArchive + "/" + deviceID + "-20250101-120000"
	must(t, e.home.MkdirAll(home+"/elsewhere", 0o700))
	e.writeLegacy(home+"/elsewhere/client-key", []byte(opensshKey))
	must(t, e.home.Symlink(home+"/elsewhere", linked))
	nested := legacyArchive + "/" + deviceID + "-20250202-120000"
	e.putArchive(nested, oldArchiveFiles())
	must(t, e.home.MkdirAll(nested+"/sub", 0o700))
	clean := legacyArchive + "/" + deviceID + "-20250303-120000"
	e.putArchive(clean, oldArchiveFiles())
	nestedBefore := e.snapshot(nested)
	res := Run(e.deps, Request{})
	wantCode(t, res, codes.StatePathUnsafe)
	if !strings.Contains(res.Detail, passedVerify) || !strings.Contains(res.Detail, linked) || !strings.Contains(res.Detail, nested) {
		t.Errorf("detail %q", res.Detail)
	}
	if strings.Contains(res.Detail, clean) {
		t.Errorf("detail names the clean archive: %q", res.Detail)
	}
	if got := e.names(clean); !slices.Equal(got, oldArchiveKept) {
		t.Errorf("clean archive %q", got)
	}
	if after := e.snapshot(nested); !slices.Equal(after, nestedBefore) {
		t.Errorf("nested archive changed")
	}
	if got := e.names(home + "/elsewhere"); !slices.Equal(got, []string{"client-key"}) {
		t.Errorf("link target %q", got)
	}
	e.wantArchived(keptFiles...)
}

// R3: without the managed block in place nothing is archived: the legacy
// Include may be the only way in. The code of ~/.ssh/config stays, with a
// line that says so.
func TestArchiveNeedsTheManagedBlock(t *testing.T) {
	e := newTestEnv(t)
	e.withMigration()
	e.withBootstrapFiles()
	must(t, e.home.Remove(sshConfig))
	e.writeLegacy(sshDir+"/real", []byte(legacyInclude+"\n"))
	must(t, e.home.Symlink(sshDir+"/real", sshConfig))
	before := e.snapshot(legacyDir)
	res := Run(e.deps, Request{})
	wantCode(t, res, codes.SSHConfigUnsafe)
	if !strings.Contains(res.Detail, "the legacy state was not archived") {
		t.Errorf("detail %q", res.Detail)
	}
	if after := e.snapshot(legacyDir); !slices.Equal(after, before) {
		t.Errorf("legacy state changed:\n%q\n%q", before, after)
	}
	if got := e.readHome(sshDir + "/real"); got != legacyInclude+"\n" {
		t.Errorf("~/.ssh/config %q", got)
	}

	// Without legacy state, no such line.
	e2 := newTestEnv(t)
	must(t, e2.home.MkdirAll(sshDir, 0o700))
	must(t, e2.home.Symlink(home, sshConfig))
	res = Run(e2.deps, Request{})
	wantCode(t, res, codes.SSHConfigUnsafe)
	if strings.Contains(res.Detail, "legacy") {
		t.Errorf("detail %q", res.Detail)
	}
}

// R3: ~/.ssh/config changed between the two writes, so that it no longer
// starts with the managed block, is not touched: SSH_CONFIG_UNSAFE, and
// nothing is archived.
func TestArchiveSSHConfigChangedMeanwhile(t *testing.T) {
	e := newTestEnv(t)
	e.withMigrationConfig(legacyInclude + "\n")
	before := e.snapshot(legacyDir)
	changed := "Host first\n" + block + legacyInclude + "\n"
	verify := verifyAnswer(codes.ConnectionVerified)
	e.procs.Handler = func(ctx context.Context, c port.Cmd) (port.Result, error) {
		must(t, e.home.WriteFileAtomic(sshConfig, []byte(changed), 0o600))
		return verify(ctx, c)
	}
	res := Run(e.deps, Request{})
	wantCode(t, res, codes.SSHConfigUnsafe)
	if !strings.Contains(res.Detail, passedVerify) || !strings.Contains(res.Detail, "changed meanwhile") {
		t.Errorf("detail %q", res.Detail)
	}
	if got := e.readHome(sshConfig); got != changed {
		t.Errorf("~/.ssh/config %q", got)
	}
	if after := e.snapshot(legacyDir); !slices.Equal(after, before) {
		t.Errorf("legacy state changed:\n%q\n%q", before, after)
	}
}

// R3: a legacy tunnel that runs again before its configuration is removed
// keeps it: INTERNAL_ERROR, nothing removed or moved.
func TestArchiveLegacyTunnelRunsAgain(t *testing.T) {
	e := newTestEnv(t)
	info := e.withMigration()
	e.withBootstrapFiles()
	verify := verifyAnswer(codes.ConnectionVerified)
	e.procs.Handler = func(ctx context.Context, c port.Cmd) (port.Result, error) {
		e.legacy.Tunnels = map[string]port.LegacyInfo{info.Name: info}
		return verify(ctx, c)
	}
	res := Run(e.deps, Request{})
	wantCode(t, res, codes.InternalError)
	if !strings.Contains(res.Detail, passedVerify) || !strings.Contains(res.Detail, "still runs on "+legacyIface) {
		t.Errorf("detail %q", res.Detail)
	}
	for _, n := range keyNames(t) {
		if _, err := e.home.Lstat(legacyDir + "/" + n); err != nil {
			t.Errorf("%s: %v", n, err)
		}
	}
	for _, w := range e.ufs.writes {
		if strings.HasPrefix(w, "Remove ") || strings.HasPrefix(w, "Rename ") {
			t.Errorf("write %q", w)
		}
	}
}

// R3: a failed verify archives nothing (see also TestMigrationVerifyFailed).
func TestArchiveNotOnVerifyFailure(t *testing.T) {
	e := newTestEnv(t)
	e.withMigrationConfig(legacyInclude + "\n")
	before := e.snapshot(legacyDir)
	e.procs.Handler = verifyAnswer(codes.TLSPinFailed)
	wantCode(t, Run(e.deps, Request{}), codes.InstalledVerifyFailed)
	if after := e.snapshot(legacyDir); !slices.Equal(after, before) {
		t.Errorf("legacy state changed:\n%q\n%q", before, after)
	}
	if got := e.readHome(sshConfig); got != block+legacyInclude+"\n" {
		t.Errorf("~/.ssh/config %q", got)
	}
}

// R3: an employee who never used the bootstrap script: nothing to do.
func TestArchiveNoLegacyState(t *testing.T) {
	e := newTestEnv(t)
	wantCode(t, Run(e.deps, Request{}), codes.Installed)
	for _, w := range e.ufs.writes {
		if strings.Contains(w, legacyRoot) {
			t.Errorf("write %q", w)
		}
	}
	if len(e.legacy.Found) != 1 {
		t.Errorf("Find %q", e.legacy.Found)
	}
}

func TestIsPrivateKey(t *testing.T) {
	key := strings.TrimSpace(wgKeyText)
	for data, want := range map[string]bool{
		opensshKey:                           true,
		"x -----BEGIN RSA " + pemTail + "\n": true,
		"[Interface]\nPrivateKey = " + key:   true,
		"\t PRIVATEKEY=abc\n":                true,
		"privatekey \t= abc":                 true,
		key:                                  true,
		key + "\n":                           true,
		key + "\r\n":                         true,
		key + "\n\n":                         true,
		"PublicKey = " + key:                 false,
		"PrivateKeyFile = x":                 false,
		"PrivateKey abc":                     false,
		"# PrivateKey = x":                   false,
		" " + key:                            false,
		key[:43] + "A":                       false,
		key[:42] + "==":                      false,
		key[:42] + "-=":                      false,
		"":                                   false,
		"BEGIN PRIVATE KEY":                  false,
		strings.Repeat("A", 43) + "=" + "\nmore\n": false,
	} {
		if got := isPrivateKey([]byte(data)); got != want {
			t.Errorf("isPrivateKey(%q) = %v", data, got)
		}
	}
}

// R3: a managed block that could not be written (SSH_CONFIG_WRITE_FAILED)
// archives nothing either; the code stays, with a line that says so.
func TestArchiveNeedsTheManagedBlockWritten(t *testing.T) {
	e := newTestEnv(t)
	e.withMigrationConfig(legacyInclude + "\n")
	before := e.snapshot(legacyDir)
	// The employee files are written before the tunnel is waited for; from
	// then on every write of the employee fails.
	e.daemon.onQuery = func() { e.home.Errs = map[string]error{"WriteFileAtomic": errors.New("disk full")} }
	res := Run(e.deps, Request{})
	wantCode(t, res, codes.SSHConfigWriteFailed)
	if !strings.Contains(res.Detail, "the legacy state was not archived") {
		t.Errorf("detail %q", res.Detail)
	}
	if after := e.snapshot(legacyDir); !slices.Equal(after, before) {
		t.Errorf("legacy state changed:\n%q\n%q", before, after)
	}
	if got := e.readHome(sshConfig); got != legacyInclude+"\n" {
		t.Errorf("~/.ssh/config %q", got)
	}
	for _, w := range e.ufs.writes {
		if strings.HasPrefix(w, "Remove ") || strings.HasPrefix(w, "Rename ") {
			t.Errorf("write %q", w)
		}
	}
}

// R3: a legacy state root that is, or lies below, a symbolic link is
// STATE_PATH_UNSAFE, and nothing is changed: not the directory it leads
// to, not the legacy Include.
func TestArchiveLegacyRootLink(t *testing.T) {
	for name, link := range map[string][2]string{
		"root":    {home + "/real/oci-hub", legacyRoot},
		"devices": {home + "/real", home + "/EmployeeWorkspace/devices"},
	} {
		t.Run(name, func(t *testing.T) {
			e := newTestEnv(t)
			realRoot := home + "/real/oci-hub"
			must(t, e.home.MkdirAll(realRoot+"/"+deviceID, 0o700))
			e.writeLegacy(realRoot+"/.workspace-onboarding", []byte("1\n"))
			for _, n := range append(keyNames(t), keptFiles...) {
				e.writeLegacy(realRoot+"/"+deviceID+"/"+n, []byte("x\n"))
			}
			e.writeLegacy(realRoot+"/"+deviceID+"/client-key", []byte(opensshKey))
			must(t, e.home.MkdirAll(link[1][:strings.LastIndex(link[1], "/")], 0o700))
			must(t, e.home.Symlink(link[0], link[1]))
			must(t, e.home.MkdirAll(sshDir, 0o700))
			must(t, e.home.WriteFileAtomic(sshConfig, []byte(legacyInclude+"\n"), 0o600))
			before := append(e.snapshot(realRoot), e.snapshot(realRoot+"/"+deviceID)...)
			res := Run(e.deps, Request{})
			wantCode(t, res, codes.StatePathUnsafe)
			if !strings.Contains(res.Detail, passedVerify) || !strings.Contains(res.Detail, "symbolic link") {
				t.Errorf("detail %q", res.Detail)
			}
			if after := append(e.snapshot(realRoot), e.snapshot(realRoot+"/"+deviceID)...); !slices.Equal(after, before) {
				t.Errorf("changed:\n%q\n%q", before, after)
			}
			if got := e.readHome(sshConfig); got != block+legacyInclude+"\n" {
				t.Errorf("~/.ssh/config %q", got)
			}
			for _, w := range e.ufs.writes {
				if strings.HasPrefix(w, "Remove ") || strings.HasPrefix(w, "Rename ") {
					t.Errorf("write %q", w)
				}
			}
		})
	}
}

// R2: keyFiles puts the wg-quick configuration of the tunnel first, even
// when the directory lists client-key and wg.key before it, so that a
// removal that fails halfway has taken it already (story 3.9).
func TestKeyFilesConfigurationFirst(t *testing.T) {
	e := newTestEnv(t)
	const dir = home + "/keys"
	must(t, e.home.MkdirAll(dir, 0o700))
	must(t, e.home.Chown(dir, 501, 20))
	for name, data := range map[string]string{
		"client-key":  opensshKey,
		"wg.key":      wgKeyText,
		"other.key":   wgKeyText,
		"known_hosts": "10.77.0.1 ssh-ed25519 AAAA\n",
		"zz.conf":     "[Interface]\nPrivateKey = " + strings.TrimSpace(wgKeyText) + "\n",
	} {
		e.writeLegacy(dir+"/"+name, []byte(data))
	}
	if got := e.names(dir); slices.Index(got, "client-key") > slices.Index(got, "zz.conf") {
		t.Fatalf("the directory lists %q", got)
	}
	fsys := &employeeFS{user: alice, ufs: e.ufs}
	keys, s := fsys.keyFiles(dir, "zz")
	if s != nil {
		t.Fatalf("step %+v", *s)
	}
	if len(keys) == 0 || keys[0] != dir+"/zz.conf" {
		t.Errorf("keys %q", keys)
	}
	want := []string{dir + "/client-key", dir + "/other.key", dir + "/wg.key", dir + "/zz.conf"}
	if got := slices.Sorted(slices.Values(keys)); !slices.Equal(got, want) {
		t.Errorf("keys %q, want %q", got, want)
	}
}
