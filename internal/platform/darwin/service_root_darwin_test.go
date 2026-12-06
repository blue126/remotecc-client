package darwin

// A test that registers a real LaunchDaemon. It needs root and is meant for
// an isolated test Mac:
//
//	go test -c -o darwin.test ./internal/platform/darwin
//	sudo env -i REMOTECC_ROOT_TESTS=1 ./darwin.test -test.run RootService -test.v
//
// It registers a test label, never the production one, and runs a stand-in
// script instead of remotecc.

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/blue126/remotecc-client/internal/port"
)

const (
	rootServiceLabel = "com.github.blue126.remotecc.roottest"
	launchctlPath    = "/bin/launchctl"
	plutilPath       = "/usr/bin/plutil"
	// respawnLimit is how long launchd may take to start the daemon again.
	respawnLimit = 10 * time.Second
	// throttle is ThrottleInterval of launchd: it starts a job again no
	// sooner than this after the last start.
	throttle = 10 * time.Second
)

var launchdPID = regexp.MustCompile(`"PID" = ([0-9]+);`)

// servicePID returns the pid launchd lists for label, or 0 if it lists
// none or does not know the label.
func servicePID(t *testing.T, label string) int {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	res, err := NewProcRunner().Run(ctx, port.Cmd{Path: launchctlPath, Args: []string{"list", label}, Env: toolEnv})
	if err != nil {
		t.Fatalf("launchctl list: %v", err)
	}
	if res.ExitCode != 0 {
		return 0
	}
	m := launchdPID.FindSubmatch(res.Stdout)
	if m == nil {
		return 0
	}
	pid, err := strconv.Atoi(string(m[1]))
	if err != nil {
		t.Fatalf("pid %q: %v", m[1], err)
	}
	return pid
}

// waitPID polls until launchd lists a pid other than not, and returns it.
func waitPID(t *testing.T, label string, not int, limit time.Duration) int {
	t.Helper()
	start := time.Now()
	for {
		pid := servicePID(t, label)
		elapsed := time.Since(start)
		if pid != 0 && pid != not && elapsed <= limit {
			t.Logf("pid %d after %v", pid, elapsed.Round(time.Millisecond))
			return pid
		}
		if elapsed > limit {
			t.Fatalf("no new pid within %v (old %d)", limit, not)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// plistValue extracts key from the plist at path in the given plutil format.
func plistValue(t *testing.T, path, key, format string) string {
	t.Helper()
	return strings.TrimSpace(string(output(t, plutilPath, "-extract", key, format, "-o", "-", path)))
}

func TestRootService(t *testing.T) {
	needRoot(t)
	// The library runs launchctl through PATH, which env -i empties; launchd
	// gives the daemon this PATH.
	t.Setenv("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
	plist := "/Library/LaunchDaemons/" + rootServiceLabel + ".plist"
	if _, err := os.Lstat(plist); err == nil {
		t.Fatalf("%s exists: remove it after checking that no earlier run is still loaded", plist)
	}

	dir := t.TempDir()
	stub := filepath.Join(dir, "remotecc")
	if err := os.WriteFile(stub, []byte("#!/bin/sh\nexec /bin/sleep 86400\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	logDir := filepath.Join(dir, "logs")
	if err := os.Mkdir(logDir, 0o700); err != nil {
		t.Fatal(err)
	}

	s, err := NewService(rootServiceLabel, stub, logDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.Uninstall(); err != nil {
			t.Errorf("cleanup Uninstall: %v", err)
		}
		if _, err := os.Lstat(plist); err == nil {
			t.Errorf("%s left after cleanup", plist)
		}
	})
	wantStatus := func(stage string, want port.ServiceStatus) {
		t.Helper()
		if got, err := s.Status(); got != want || err != nil {
			t.Fatalf("%s: status %q, %v; want %q", stage, got, err, want)
		}
	}

	wantStatus("before Install", port.ServiceNotInstalled)
	if err := s.Uninstall(); err != nil {
		t.Fatalf("Uninstall before Install: %v", err)
	}
	if err := s.Install(); err != nil {
		t.Fatalf("Install: %v", err)
	}
	if err := s.Install(); err == nil {
		t.Error("a second Install succeeded")
	}

	output(t, plutilPath, "-lint", plist)
	for key, want := range map[string]string{
		"Label":             rootServiceLabel,
		"KeepAlive":         "true",
		"RunAtLoad":         "true",
		"StandardOutPath":   filepath.Join(logDir, rootServiceLabel+".out.log"),
		"StandardErrorPath": filepath.Join(logDir, rootServiceLabel+".err.log"),
	} {
		if got := plistValue(t, plist, key, "raw"); got != want {
			t.Errorf("%s = %q, want %q", key, got, want)
		}
	}
	var args []string
	if err := json.Unmarshal([]byte(plistValue(t, plist, "ProgramArguments", "json")), &args); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(args, []string{stub, "daemon"}) {
		t.Errorf("ProgramArguments %q", args)
	}
	info, err := os.Lstat(plist)
	if err != nil {
		t.Fatal(err)
	}
	st := info.Sys().(*syscall.Stat_t)
	t.Logf("%s: mode %v, uid %d, gid %d", plist, info.Mode(), st.Uid, st.Gid)
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o022 != 0 || st.Uid != 0 {
		t.Errorf("%s: mode %v, uid %d; launchd wants a root file that only root can write", plist, info.Mode(), st.Uid)
	}
	wantStatus("after Install", port.ServiceStopped)

	if err := s.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	first := waitPID(t, rootServiceLabel, 0, respawnLimit)
	started := time.Now()
	wantStatus("after Start", port.ServiceRunning)

	// Past the throttle the respawn time is that of launchd alone, as for
	// a daemon that has been running for a while.
	time.Sleep(throttle + time.Second - time.Since(started))
	if err := syscall.Kill(first, syscall.SIGKILL); err != nil {
		t.Fatalf("kill %d: %v", first, err)
	}
	killed := time.Now()
	second := waitPID(t, rootServiceLabel, first, respawnLimit)
	t.Logf("pid %d replaced %d %v after kill -9", second, first, time.Since(killed).Round(time.Millisecond))
	wantStatus("after the respawn", port.ServiceRunning)

	if err := s.Stop(); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if pid := servicePID(t, rootServiceLabel); pid != 0 {
		t.Errorf("pid %d listed after Stop", pid)
	}
	wantStatus("after Stop", port.ServiceStopped)
	for deadline := time.Now().Add(5 * time.Second); syscall.Kill(second, 0) == nil; time.Sleep(100 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Errorf("pid %d still exists 5s after Stop", second)
			break
		}
	}

	if err := s.Uninstall(); err != nil {
		t.Fatalf("Uninstall: %v", err)
	}
	if _, err := os.Lstat(plist); err == nil {
		t.Errorf("%s left after Uninstall", plist)
	}
	wantStatus("after Uninstall", port.ServiceNotInstalled)
	if err := s.Uninstall(); err != nil {
		t.Errorf("second Uninstall: %v", err)
	}
}
