package darwin

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/blue126/remotecc-client/internal/port"
	"github.com/blue126/remotecc-client/internal/port/fake"
)

// wgRun is one run of wg-quick as the rig saw it.
type wgRun struct {
	cmd port.Cmd
	// conf is the content of the configuration file during the run, and
	// fileMode and dirMode the modes of the file and of its directory.
	conf              string
	fileMode, dirMode fs.FileMode
	file              string
}

// wgRig is an ltRig whose runner also plays bash --version and wg-quick.
type wgRig struct {
	*ltRig
	tools port.LegacyTools
	tmp   string
	mu    sync.Mutex
	runs  []wgRun
	// bashVersion is what bash --version prints.
	bashVersion string
	// onWGQuick answers a run of wg-quick; nil plays it on the sim.
	onWGQuick func(verb string) (port.Result, error)
}

const bashVersionText = "GNU bash, version 5.2.37(1)-release (aarch64-apple-darwin24.0.0)\nCopyright (C) 2022 Free Software Foundation, Inc.\n"

func newWGRig(t *testing.T) *wgRig {
	t.Helper()
	r := &wgRig{ltRig: newLTRig(t), tmp: t.TempDir(), bashVersion: bashVersionText}
	bin := t.TempDir()
	r.tools = port.LegacyTools{
		WG: filepath.Join(bin, "wg"), WGQuick: filepath.Join(bin, "wg-quick"),
		WireGuardGo: filepath.Join(bin, "wireguard-go"), Bash: filepath.Join(bin, "bash"),
	}
	r.lt.tmpParent = r.tmp
	r.lt.addrWait, r.lt.addrPoll = 300*time.Millisecond, 10*time.Millisecond
	r.lt.run = &fake.ProcRunner{Handler: r.handle}
	return r
}

func (r *wgRig) handle(ctx context.Context, cmd port.Cmd) (port.Result, error) {
	if cmd.Path == r.tools.Bash && slices.Equal(cmd.Args, []string{"--version"}) {
		return port.Result{Stdout: []byte(r.bashVersion)}, nil
	}
	if cmd.Path != r.tools.Bash {
		return r.s.run(ctx, cmd)
	}
	run := wgRun{cmd: cmd}
	if len(cmd.Args) == 3 {
		run.file = cmd.Args[2]
		if data, err := os.ReadFile(run.file); err == nil {
			run.conf = string(data)
		}
		if fi, err := os.Lstat(run.file); err == nil {
			run.fileMode = fi.Mode()
		}
		if fi, err := os.Lstat(filepath.Dir(run.file)); err == nil {
			run.dirMode = fi.Mode()
		}
	}
	r.mu.Lock()
	r.runs = append(r.runs, run)
	r.mu.Unlock()
	verb := ""
	if len(cmd.Args) > 1 {
		verb = cmd.Args[1]
	}
	if r.onWGQuick != nil {
		return r.onWGQuick(verb)
	}
	switch verb {
	case "down":
		r.down()
	case "up":
		r.up()
	}
	return port.Result{}, nil
}

// down plays wg-quick down: the interface goes with its routes and name
// file.
func (r *wgRig) down() {
	r.s.removeIface(ltIface)
	_ = os.Remove(r.namePath())
}

// up plays wg-quick up: the interface comes back with its address and
// route, and its name file.
func (r *wgRig) up() {
	r.s.do(func() {
		r.s.addIface(ltIface, true, 1420, inetAddr{
			local: netip.MustParseAddr(ltDevice), dest: netip.MustParseAddr(ltDevice), mask: hostMask,
		})
		r.s.routes = append(r.s.routes,
			simRoute{dest: ltDevice, gateway: ltDevice, flags: "UH", netif: ltIface},
			simRoute{dest: ltGateway, gateway: ltIface, flags: "UHS", netif: ltIface})
	})
	r.writeName(ltIface + "\n")
}

func (r *wgRig) wgRuns() []wgRun {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.runs)
}

func ltConf() port.LegacyConf {
	return port.LegacyConf{
		PrivateKey:          port.NewSecret(ltPrivate),
		Address:             netip.MustParsePrefix(ltDevice + "/32"),
		PeerPublicKey:       base64.StdEncoding.EncodeToString(ltPeer),
		Endpoint:            "203.0.113.5:51824",
		AllowedIPs:          netip.MustParsePrefix(ltGateway + "/32"),
		PersistentKeepalive: 15,
	}
}

// wantConfText is the configuration of ltConf as wg-quick must get it.
func wantConfText() string {
	return "[Interface]\nPrivateKey = " + base64.StdEncoding.EncodeToString(ltPrivate) + "\nAddress = " + ltDevice + "/32\n\n" +
		"[Peer]\nPublicKey = " + base64.StdEncoding.EncodeToString(ltPeer) + "\nEndpoint = 203.0.113.5:51824\n" +
		"AllowedIPs = " + ltGateway + "/32\nPersistentKeepalive = 15\n"
}

// wantRun checks one run of wg-quick: the exact command and environment,
// detached, the configuration in a file of root alone named after the
// tunnel, removed afterwards with its directory.
func (r *wgRig) wantRun(run wgRun, verb string) {
	r.t.Helper()
	c := run.cmd
	if c.Path != r.tools.Bash || len(c.Args) != 3 || c.Args[0] != r.tools.WGQuick || c.Args[1] != verb {
		r.t.Errorf("command %s %q", c.Path, c.Args)
	}
	bin := filepath.Dir(r.tools.Bash)
	wantEnv := []string{
		"PATH=" + bin + ":/usr/bin:/bin:/usr/sbin:/sbin",
		"WG_QUICK_USERSPACE_IMPLEMENTATION=" + r.tools.WireGuardGo,
		"WG_ENDPOINT_RESOLUTION_RETRIES=2",
	}
	if !slices.Equal(c.Env, wantEnv) || c.InheritEnv || !c.Detached || c.Stdin != nil || c.Interactive || c.Cred != nil {
		r.t.Errorf("command %+v", c)
	}
	if filepath.Base(run.file) != ltName+".conf" || filepath.Dir(filepath.Dir(run.file)) != r.tmp {
		r.t.Errorf("file %s", run.file)
	}
	if run.fileMode != 0o600 || run.dirMode != fs.ModeDir|0o700 {
		r.t.Errorf("modes %v, %v", run.fileMode, run.dirMode)
	}
	if run.conf != wantConfText() {
		r.t.Errorf("configuration %q", run.conf)
	}
	if _, err := os.Lstat(filepath.Dir(run.file)); !errors.Is(err, fs.ErrNotExist) {
		r.t.Errorf("the configuration was not removed: %v", err)
	}
}

// writeTool writes an executable file of the current user.
func writeTool(t *testing.T, p string, mode fs.FileMode) {
	t.Helper()
	ltMust(t, os.MkdirAll(filepath.Dir(p), 0o755))
	ltMust(t, os.WriteFile(p, []byte("#!/bin/sh\n"), mode))
	ltMust(t, os.Chmod(p, mode))
}

// toolDirs makes the two directories of Homebrew with every tool in the
// first one, wg as a link into a cellar as Homebrew installs it.
func (r *wgRig) toolDirs() (first, second string) {
	r.t.Helper()
	base := r.t.TempDir()
	first, second = filepath.Join(base, "opt"), filepath.Join(base, "usr")
	ltMust(r.t, os.MkdirAll(second, 0o755))
	writeTool(r.t, filepath.Join(base, "Cellar", "wireguard-tools", "bin", "wg"), 0o755)
	ltMust(r.t, os.MkdirAll(first, 0o755))
	ltMust(r.t, os.Symlink("../Cellar/wireguard-tools/bin/wg", filepath.Join(first, "wg")))
	for _, n := range []string{"wg-quick", "wireguard-go", "bash"} {
		writeTool(r.t, filepath.Join(first, n), 0o755)
	}
	r.lt.toolDirs = []string{first, second}
	resolved := func(p string) string {
		s, err := filepath.EvalSymlinks(p)
		ltMust(r.t, err)
		return s
	}
	r.tools = port.LegacyTools{
		WG: resolved(filepath.Join(first, "wg")), WGQuick: resolved(filepath.Join(first, "wg-quick")),
		WireGuardGo: resolved(filepath.Join(first, "wireguard-go")), Bash: resolved(filepath.Join(first, "bash")),
	}
	return first, second
}

func TestLegacyRestorable(t *testing.T) {
	uid := uint32(os.Getuid())
	r := newWGRig(t)
	r.toolDirs()
	got, err := r.lt.Restorable(uid)
	if err != nil || got != r.tools {
		t.Fatalf("got %+v, %v; want %+v", got, err, r.tools)
	}
	// bash --version ran through the runner with the tool environment.
	calls := r.lt.run.(*fake.ProcRunner).Calls
	if len(calls) != 1 || calls[0].Path != r.tools.Bash || !slices.Equal(calls[0].Args, []string{"--version"}) || !slices.Equal(calls[0].Env, toolEnv) {
		t.Errorf("calls %+v", calls)
	}
	// The tools may also sit in the second directory.
	r2 := newWGRig(t)
	first, second := r2.toolDirs()
	ltMust(t, os.Rename(filepath.Join(first, "wireguard-go"), filepath.Join(second, "wireguard-go")))
	want, err := filepath.EvalSymlinks(filepath.Join(second, "wireguard-go"))
	ltMust(t, err)
	if got, err := r2.lt.Restorable(uid); err != nil || got.WireGuardGo != want {
		t.Errorf("second directory: %+v, %v", got, err)
	}
}

func TestLegacyRestorableRefuses(t *testing.T) {
	uid := uint32(os.Getuid())
	for name, tc := range map[string]struct {
		edit func(r *wgRig, first, second string)
		uid  uint32
		why  string
	}{
		"missing": {edit: func(r *wgRig, first, _ string) { ltMust(t, os.Remove(filepath.Join(first, "wg-quick"))) }, why: "wg-quick is in none of"},
		"not a file": {edit: func(r *wgRig, first, _ string) {
			ltMust(t, os.Remove(filepath.Join(first, "bash")))
			ltMust(t, os.Mkdir(filepath.Join(first, "bash"), 0o755))
		}, why: "not a plain file"},
		"writable":             {edit: func(r *wgRig, first, _ string) { ltMust(t, os.Chmod(filepath.Join(first, "wireguard-go"), 0o775)) }, why: "writable by its group"},
		"link target writable": {edit: func(r *wgRig, _, _ string) { ltMust(t, os.Chmod(r.tools.WG, 0o757)) }, why: "writable by its group or others"},
		"not executable":       {edit: func(r *wgRig, first, _ string) { ltMust(t, os.Chmod(filepath.Join(first, "wg-quick"), 0o644)) }, why: "not executable"},
		"dangling link":        {edit: func(r *wgRig, _, _ string) { ltMust(t, os.Remove(r.tools.WG)) }, why: "cannot be resolved"},
		"other owner":          {uid: uid + 1, why: "owned by neither root nor the employee"},
		// The first directory with the name decides: a bad one there is not
		// passed over for a good one in the second.
		"first decides": {edit: func(r *wgRig, first, second string) {
			writeTool(t, filepath.Join(second, "wg-quick"), 0o755)
			ltMust(t, os.Chmod(filepath.Join(first, "wg-quick"), 0o777))
		}, why: "writable"},
		"old bash": {edit: func(r *wgRig, _, _ string) {
			r.bashVersion = "GNU bash, version 3.2.57(1)-release (arm64-apple-darwin24)\n"
		}, why: "older than 4"},
		"not gnu bash": {edit: func(r *wgRig, _, _ string) { r.bashVersion = "zsh 5.9\n" }, why: "not a GNU bash"},
	} {
		t.Run(name, func(t *testing.T) {
			r := newWGRig(t)
			first, second := r.toolDirs()
			if tc.edit != nil {
				tc.edit(r, first, second)
			}
			u := uid
			if tc.uid != 0 {
				u = tc.uid
			}
			got, err := r.lt.Restorable(u)
			if !errors.Is(err, ErrLegacyTool) || !strings.Contains(err.Error(), tc.why) || got != (port.LegacyTools{}) {
				t.Errorf("got %+v, %v", got, err)
			}
		})
	}
	// bash --version that fails.
	r := newWGRig(t)
	r.toolDirs()
	r.lt.run = &fake.ProcRunner{Handler: func(context.Context, port.Cmd) (port.Result, error) { return port.Result{ExitCode: 2}, nil }}
	if _, err := r.lt.Restorable(uid); !errors.Is(err, ErrLegacyTool) {
		t.Errorf("bash fails: %v", err)
	}
}

func TestLegacyStop(t *testing.T) {
	r := newWGRig(t)
	info, found, err := r.find()
	if err != nil || !found {
		t.Fatal(found, err)
	}
	conf := ltConf()
	if err := r.lt.Stop(info, conf, r.tools); err != nil {
		t.Fatal(err)
	}
	runs := r.wgRuns()
	if len(runs) != 1 {
		t.Fatalf("runs %+v", runs)
	}
	r.wantRun(runs[0], "down")
	// The caller's key is untouched: Stop clears only its own copies.
	if k := conf.PrivateKey.Reveal(); len(k) != 32 {
		t.Error("the key of the caller was cleared")
	}
	entries, err := os.ReadDir(r.tmp)
	if err != nil || len(entries) != 0 {
		t.Errorf("left in the temporary directory: %v, %v", entries, err)
	}
}

func TestLegacyStopFails(t *testing.T) {
	t.Run("wg-quick down fails", func(t *testing.T) {
		r := newWGRig(t)
		info, _, _ := r.find()
		r.onWGQuick = func(string) (port.Result, error) { return port.Result{ExitCode: 1}, nil }
		err := r.lt.Stop(info, ltConf(), r.tools)
		if !errors.Is(err, ErrWGQuick) || !strings.Contains(err.Error(), "exited with 1") {
			t.Errorf("err %v", err)
		}
		noSecret(t, err)
		r.wantRun(r.wgRuns()[0], "down")
	})
	t.Run("wg-quick does not finish", func(t *testing.T) {
		r := newWGRig(t)
		info, _, _ := r.find()
		r.onWGQuick = func(string) (port.Result, error) { return port.Result{}, context.DeadlineExceeded }
		if err := r.lt.Stop(info, ltConf(), r.tools); !errors.Is(err, ErrWGQuick) || !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("err %v", err)
		}
		if entries, _ := os.ReadDir(r.tmp); len(entries) != 0 {
			t.Errorf("left %v", entries)
		}
	})
	t.Run("addresses stay held", func(t *testing.T) {
		r := newWGRig(t)
		info, _, _ := r.find()
		r.onWGQuick = func(string) (port.Result, error) { return port.Result{}, nil } // the interface stays
		start := time.Now()
		err := r.lt.Stop(info, ltConf(), r.tools)
		if !errors.Is(err, ErrLegacyHeld) || !strings.Contains(err.Error(), ltIface) {
			t.Errorf("err %v", err)
		}
		if d := time.Since(start); d < r.lt.addrWait {
			t.Errorf("gave up after %v", d)
		}
	})
	t.Run("bad configuration", func(t *testing.T) {
		r := newWGRig(t)
		info, _, _ := r.find()
		for name, edit := range map[string]func(c *port.LegacyConf){
			"no key":    func(c *port.LegacyConf) { c.PrivateKey = port.Secret{} },
			"endpoint":  func(c *port.LegacyConf) { c.Endpoint = "203.0.113.5:51824\nPostUp = id" },
			"peer key":  func(c *port.LegacyConf) { c.PeerPublicKey = "x" },
			"address":   func(c *port.LegacyConf) { c.Address = netip.MustParsePrefix("192.0.2.0/24") },
			"keepalive": func(c *port.LegacyConf) { c.PersistentKeepalive = -1 },
		} {
			c := ltConf()
			edit(&c)
			if err := r.lt.Stop(info, c, r.tools); !errors.Is(err, ErrLegacyConf) {
				t.Errorf("%s: %v", name, err)
			}
		}
		if len(r.wgRuns()) != 0 {
			t.Error("wg-quick ran")
		}
		bad := info
		bad.Name = "../x"
		if err := r.lt.Stop(bad, ltConf(), r.tools); !errors.Is(err, ErrLegacyName) {
			t.Errorf("name: %v", err)
		}
		if err := r.lt.Stop(info, ltConf(), port.LegacyTools{}); !errors.Is(err, ErrLegacyTool) {
			t.Errorf("no tools: %v", err)
		}
	})
}

func TestLegacyRestore(t *testing.T) {
	t.Run("already running", func(t *testing.T) {
		r := newWGRig(t)
		info, _, _ := r.find()
		if err := r.lt.Restore(info, ltConf(), r.tools); err != nil {
			t.Fatal(err)
		}
		if len(r.wgRuns()) != 0 {
			t.Error("wg-quick ran")
		}
	})
	t.Run("another tunnel of the name runs", func(t *testing.T) {
		r := newWGRig(t)
		info, _, _ := r.find()
		info.PeerPublicKey = base64.StdEncoding.EncodeToString(ltPrivate)
		if err := r.lt.Restore(info, ltConf(), r.tools); !errors.Is(err, ErrLegacyNotRestored) {
			t.Errorf("err %v", err)
		}
		if len(r.wgRuns()) != 0 {
			t.Error("wg-quick ran")
		}
	})
	t.Run("brought up", func(t *testing.T) {
		r := newWGRig(t)
		info, _, _ := r.find()
		r.down()
		if err := r.lt.Restore(info, ltConf(), r.tools); err != nil {
			t.Fatal(err)
		}
		runs := r.wgRuns()
		if len(runs) != 1 {
			t.Fatalf("runs %+v", runs)
		}
		r.wantRun(runs[0], "up")
	})
	t.Run("up fails", func(t *testing.T) {
		r := newWGRig(t)
		info, _, _ := r.find()
		r.down()
		r.onWGQuick = func(string) (port.Result, error) { return port.Result{ExitCode: 1}, nil }
		err := r.lt.Restore(info, ltConf(), r.tools)
		if !errors.Is(err, ErrWGQuick) {
			t.Errorf("err %v", err)
		}
		noSecret(t, err)
	})
	t.Run("not running after up", func(t *testing.T) {
		r := newWGRig(t)
		info, _, _ := r.find()
		r.down()
		r.onWGQuick = func(string) (port.Result, error) { return port.Result{}, nil }
		if err := r.lt.Restore(info, ltConf(), r.tools); !errors.Is(err, ErrLegacyNotRestored) {
			t.Errorf("err %v", err)
		}
	})
	t.Run("other keys after up", func(t *testing.T) {
		r := newWGRig(t)
		info, _, _ := r.find()
		r.down()
		r.reply = func(string) string {
			return strings.Replace(ltReply(), "allowed_ip="+ltGateway+"/32", "allowed_ip=0.0.0.0/0", 1)
		}
		if err := r.lt.Restore(info, ltConf(), r.tools); !errors.Is(err, ErrLegacyNotRestored) {
			t.Errorf("err %v", err)
		}
		if len(r.wgRuns()) != 1 {
			t.Error("wg-quick did not run once")
		}
	})
}

// What a killed run left below the temporary parent is removed before the
// next run of wg-quick: only directories of the prefix owned by root (the
// owner of the rig), never a link, a file or another name.
func TestLegacyRemovesStaleConfiguration(t *testing.T) {
	r := newWGRig(t)
	info, _, _ := r.find()
	stale := filepath.Join(r.tmp, "remotecc-legacy-123")
	ltMust(t, os.Mkdir(stale, 0o700))
	ltMust(t, os.WriteFile(filepath.Join(stale, ltName+".conf"), []byte(wantConfText()), 0o600))
	target := t.TempDir()
	ltMust(t, os.WriteFile(filepath.Join(target, "keep"), []byte("x"), 0o600))
	link := filepath.Join(r.tmp, "remotecc-legacy-link")
	ltMust(t, os.Symlink(target, link))
	file := filepath.Join(r.tmp, "remotecc-legacy-file")
	ltMust(t, os.WriteFile(file, []byte("x"), 0o600))
	other := filepath.Join(r.tmp, "other")
	ltMust(t, os.Mkdir(other, 0o700))

	// A directory of another owner is left alone.
	r.lt.owner = uint32(os.Getuid()) + 1
	if removed, err := r.lt.RemoveStaleConfigs(); err != nil || len(removed) != 0 {
		t.Errorf("removed %q, %v", removed, err)
	}
	if _, err := os.Lstat(stale); err != nil {
		t.Fatalf("a directory of another owner was removed: %v", err)
	}
	r.lt.owner = uint32(os.Getuid())

	if err := r.lt.Stop(info, ltConf(), r.tools); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(stale); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("stale directory left: %v", err)
	}
	for _, p := range []string{link, file, other, filepath.Join(target, "keep")} {
		if _, err := os.Lstat(p); err != nil {
			t.Errorf("%s removed: %v", p, err)
		}
	}
}

// R4: uninstall removes what a killed run left through the port: it
// reports each directory it removed, and names each it could not remove.
func TestLegacyRemoveStaleConfigs(t *testing.T) {
	r := newWGRig(t)
	if removed, err := r.lt.RemoveStaleConfigs(); err != nil || len(removed) != 0 {
		t.Errorf("nothing left: removed %q, %v", removed, err)
	}
	var stale []string
	for _, n := range []string{"remotecc-legacy-1", "remotecc-legacy-2"} {
		d := filepath.Join(r.tmp, n)
		ltMust(t, os.Mkdir(d, 0o700))
		ltMust(t, os.WriteFile(filepath.Join(d, ltName+".conf"), []byte(wantConfText()), 0o600))
		stale = append(stale, d)
	}
	file := filepath.Join(r.tmp, "remotecc-legacy-file")
	ltMust(t, os.WriteFile(file, []byte("x"), 0o600))
	removed, err := r.lt.RemoveStaleConfigs()
	if err != nil || !slices.Equal(removed, stale) {
		t.Errorf("removed %q, %v; want %q", removed, err, stale)
	}
	for _, d := range stale {
		if _, err := os.Lstat(d); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s left: %v", d, err)
		}
	}
	if _, err := os.Lstat(file); err != nil {
		t.Errorf("a file of the name was removed: %v", err)
	}

	t.Run("cannot be removed", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root removes a directory it cannot write to")
		}
		r := newWGRig(t)
		locked := filepath.Join(r.tmp, "remotecc-legacy-3")
		ltMust(t, os.Mkdir(locked, 0o700))
		ltMust(t, os.WriteFile(filepath.Join(locked, ltName+".conf"), []byte(wantConfText()), 0o600))
		ltMust(t, os.Chmod(locked, 0o500))
		t.Cleanup(func() { _ = os.Chmod(locked, 0o700) })
		free := filepath.Join(r.tmp, "remotecc-legacy-4")
		ltMust(t, os.Mkdir(free, 0o700))
		removed, err := r.lt.RemoveStaleConfigs()
		var se *port.StaleConfigsError
		if !errors.Is(err, ErrLegacyStale) || !strings.Contains(err.Error(), locked) ||
			!errors.As(err, &se) || !slices.Equal(se.Left, []string{locked}) {
			t.Errorf("err %v", err)
		}
		if strings.Contains(fmt.Sprint(err), "PrivateKey") {
			t.Errorf("err holds the configuration: %v", err)
		}
		if !slices.Equal(removed, []string{free}) {
			t.Errorf("removed %q", removed)
		}
		if _, err := os.Lstat(locked); err != nil {
			t.Errorf("%s: %v", locked, err)
		}
	})
}
