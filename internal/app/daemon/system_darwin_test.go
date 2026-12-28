package daemon

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"syscall"
	"testing"

	"github.com/blue126/remotecc-client/internal/core/paths"
	"github.com/blue126/remotecc-client/internal/core/trust"
	"github.com/blue126/remotecc-client/internal/platform/darwin"
)

func TestSystemPorts(t *testing.T) {
	roots := defaultRoots(t)
	lock, _ := paths.LockFile(roots)
	d := systemPorts(roots, lock)
	for name, ok := range map[string]bool{
		"Lock":      reflect.DeepEqual(d.Lock, darwin.NewInstanceLock(lock.Path)),
		"FS":        reflect.TypeOf(d.FS) == reflect.TypeFor[*darwin.PrivFS](),
		"Control":   reflect.TypeOf(d.Control) == reflect.TypeFor[*darwin.ControlListener](),
		"Peers":     reflect.TypeOf(d.Peers) == reflect.TypeFor[*darwin.PeerCred](),
		"Clock":     d.Clock == systemClock{},
		"NetConfig": reflect.TypeOf(d.NetConfig) == reflect.TypeFor[*darwin.Net](),
		"Resolver":  reflect.TypeOf(d.Resolver) == reflect.TypeFor[*darwin.Resolver](),
		"NetEvents": reflect.TypeOf(d.NetEvents) == reflect.TypeFor[*darwin.NetEvents](),
		"OpenTUN":   d.OpenTUN != nil,
		"Procs":     reflect.TypeOf(d.Procs) == reflect.TypeFor[*darwin.ProcRunner](),
		"Fetcher":   reflect.TypeOf(d.Fetcher) == reflect.TypeFor[*darwin.Fetcher](),
		"UpdateKeys": reflect.DeepEqual(d.UpdateKeys, trust.EmbeddedReleaseKeys()) &&
			!reflect.DeepEqual(d.UpdateKeys, trust.ReleaseKeys{}),
		// Filled in by runOn, or left to their defaults.
		"Version": d.Version == "", "Roots": d.Roots == paths.Roots{}, "Bind": d.Bind == nil, "Log": d.Log == nil, "Logs": d.Logs == nil,
	} {
		if !ok {
			t.Errorf("%s: %#v", name, reflect.ValueOf(d).FieldByName(name).Interface())
		}
	}
}

func TestSystemHost(t *testing.T) {
	h := systemHost()
	if got := h.parent(); got != os.Getppid() {
		t.Errorf("parent %d, want %d", got, os.Getppid())
	}
	if reflect.ValueOf(h.trial).Pointer() != reflect.ValueOf(Trial).Pointer() {
		t.Error("trial is not Trial")
	}
	if reflect.ValueOf(h.restart).Pointer() != reflect.ValueOf(restartSelf).Pointer() {
		t.Error("restart is not restartSelf")
	}
}

func TestOpenLog(t *testing.T) {
	data := t.TempDir()
	f, err := paths.DaemonLog(paths.Roots{Program: data, Data: data})
	if err != nil {
		t.Fatal(err)
	}
	// The modes are 0700 and 0600 under any umask that leaves the owner
	// alone.
	w, err := openLog(f)
	if err != nil {
		t.Fatal(err)
	}
	dir, _ := os.Lstat(filepath.Dir(f.Path))
	file, _ := os.Lstat(f.Path)
	if dir == nil || !dir.IsDir() || dir.Mode().Perm() != 0o700 || file == nil || file.Mode() != 0o600 || file.Size() != 0 {
		t.Fatalf("directory %v, file %v", dir, file)
	}
	if _, err := w.Write([]byte("one\n")); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	// Again: it appends, and opening writes nothing.
	w, err = openLog(f)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(f.Path); string(got) != "one\n" {
		t.Errorf("after opening: %q", got)
	}
	if _, err := w.Write([]byte("two\n")); err != nil {
		t.Fatal(err)
	}
	_ = w.Close()
	if got, _ := os.ReadFile(f.Path); string(got) != "one\ntwo\n" {
		t.Errorf("after appending: %q", got)
	}
}

func TestOpenLogRefuses(t *testing.T) {
	for name, tc := range map[string]struct {
		prepare func(t *testing.T, data string)
		is      error
	}{
		"no data root": {func(t *testing.T, data string) {
			if err := os.Remove(data); err != nil {
				t.Fatal(err)
			}
		}, fs.ErrNotExist},
		"directory is a link": {func(t *testing.T, data string) {
			other := t.TempDir()
			if err := os.Symlink(other, filepath.Join(data, "logs")); err != nil {
				t.Fatal(err)
			}
		}, syscall.ENOTDIR},
		"directory is a file": {func(t *testing.T, data string) {
			if err := os.WriteFile(filepath.Join(data, "logs"), nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}, syscall.ENOTDIR},
		"file is a link": {func(t *testing.T, data string) {
			target := filepath.Join(t.TempDir(), "target")
			if err := os.WriteFile(target, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(filepath.Join(data, "logs"), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, filepath.Join(data, "logs", "daemon.log")); err != nil {
				t.Fatal(err)
			}
		}, syscall.ELOOP},
		"file is a directory": {func(t *testing.T, data string) {
			if err := os.MkdirAll(filepath.Join(data, "logs", "daemon.log"), 0o700); err != nil {
				t.Fatal(err)
			}
		}, syscall.EISDIR},
	} {
		t.Run(name, func(t *testing.T) {
			data := filepath.Join(t.TempDir(), "data")
			if err := os.Mkdir(data, 0o700); err != nil {
				t.Fatal(err)
			}
			tc.prepare(t, data)
			f, _ := paths.DaemonLog(paths.Roots{Program: data, Data: data})
			w, err := openLog(f)
			if err == nil {
				_ = w.Close()
			}
			if !errors.Is(err, tc.is) {
				t.Errorf("%v, want %v", err, tc.is)
			}
		})
	}
}

// TestOpenLogFileRotates rotates the log of the daemon role: the new file has
// the same mode and checks, and what is written after goes into it.
func TestOpenLogFileRotates(t *testing.T) {
	data := t.TempDir()
	f, err := paths.DaemonLog(paths.Roots{Program: data, Data: data})
	if err != nil {
		t.Fatal(err)
	}
	store, err := openLogFile(f)
	if err != nil {
		t.Fatal(err)
	}
	l := store.(*rotatingLog)
	defer l.Close()
	if l.limit != paths.LogMaxSize {
		t.Errorf("limit %d", l.limit)
	}
	l.limit = 10
	for _, line := range []string{"one\n", "12345678\n", "three\n", "12345679\n"} {
		l.put(t, line)
	}
	l.wantFiles(t, "12345679\n", "three\n", "12345678\n")
	for i := range 1 + paths.LogBackups {
		if info, err := os.Lstat(l.path(i)); err != nil || info.Mode() != 0o600 {
			t.Errorf("%s: %v, %v", l.path(i), info, err)
		}
	}
	if got := l.read(t, 3); got != "three\n" {
		t.Errorf("read %q", got)
	}

	// A link in place of a rotated file is not followed.
	target := filepath.Join(t.TempDir(), "target")
	if err := os.WriteFile(target, []byte("MARKER"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(os.Remove(l.path(1)), os.Symlink(target, l.path(1))); err != nil {
		t.Fatal(err)
	}
	if n, err := l.ReadAt(3, make([]byte, 6), 0); n != 0 || !errors.Is(err, syscall.ELOOP) {
		t.Errorf("read %d bytes through a link, %v", n, err)
	}
}
