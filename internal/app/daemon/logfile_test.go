package daemon

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/blue126/remotecc-client/internal/core/paths"
)

// needsRotation skips a test that renames or removes a log that is open. That
// takes an adapter on Windows, as openLog has to share the file for it.
func needsRotation(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("no log rotation on Windows")
	}
}

// newTestLog returns a log of at most limit bytes a file in a directory of its
// own. before is what is in the log, .1 and .2 when it is opened; "" is none.
func newTestLog(t *testing.T, limit int64, before ...string) *rotatingLog {
	t.Helper()
	f := paths.File{Path: filepath.Join(t.TempDir(), "daemon.log"), Mode: 0o600}
	for i, text := range before {
		if text != "" {
			if err := os.WriteFile(paths.RotatedLog(f, i).Path, []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	l, err := openRotating(f, func(f paths.File) (*os.File, error) {
		return os.OpenFile(f.Path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, f.Mode)
	}, os.Open)
	if err != nil {
		t.Fatal(err)
	}
	l.limit = limit
	t.Cleanup(func() { _ = l.Close() })
	return l
}

func (l *rotatingLog) put(t *testing.T, text string) {
	t.Helper()
	if n, err := l.Write([]byte(text)); n != len(text) || err != nil {
		t.Fatalf("Write: %d, %v", n, err)
	}
}

// wantFiles checks what is in the log, .1 and .2, "" being no file, and that
// there is nothing else.
func (l *rotatingLog) wantFiles(t *testing.T, want ...string) {
	t.Helper()
	var got []string
	for i := range 1 + paths.LogBackups {
		data, err := os.ReadFile(l.path(i))
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			t.Fatal(err)
		}
		got = append(got, string(data))
	}
	for len(want) < len(got) {
		want = append(want, "")
	}
	if !slices.Equal(got, want) {
		t.Errorf("files %q, want %q", got, want)
	}
	entries, err := os.ReadDir(filepath.Dir(l.file.Path))
	if err != nil || len(entries) > 1+paths.LogBackups {
		t.Errorf("entries %v, %v", entries, err)
	}
}

// read returns a file by its number.
func (l *rotatingLog) read(t *testing.T, file uint32) string {
	t.Helper()
	size, err := l.Size(file)
	if err != nil {
		return err.Error()
	}
	buf := make([]byte, size+1)
	n, err := l.ReadAt(file, buf, 0)
	if err != io.EOF || int64(n) != size {
		t.Errorf("file %d of %d bytes: read %d, %v", file, size, n, err)
	}
	return string(buf[:n])
}

func TestRotatingLog(t *testing.T) {
	needsRotation(t)
	l := newTestLog(t, 10)
	l.put(t, "aaaa\n")
	l.put(t, "bbbb\n") // exactly the limit
	l.wantFiles(t, "aaaa\nbbbb\n")
	l.put(t, "c\n")
	l.wantFiles(t, "c\n", "aaaa\nbbbb\n")
	l.put(t, "dddddddd\n") // moves as a whole
	l.wantFiles(t, "dddddddd\n", "c\n", "aaaa\nbbbb\n")
	l.put(t, "a line above the limit\n")
	l.put(t, "e\n")
	l.wantFiles(t, "e\n", "a line above the limit\n", "dddddddd\n")

	if file, size := l.End(); file != 5 || size != 2 {
		t.Errorf("End: %d, %d", file, size)
	}
	for file, want := range []string{0: "file does not exist", 1: "file does not exist", 2: "file does not exist", 3: "dddddddd\n", 4: "a line above the limit\n", 5: "e\n", 6: "file does not exist"} {
		if got := l.read(t, uint32(file)); got != want {
			t.Errorf("file %d: %q, want %q", file, got, want)
		}
	}
}

// TestRotatingLogLimit writes the real limit.
func TestRotatingLogLimit(t *testing.T) {
	needsRotation(t)
	l := newTestLog(t, paths.LogMaxSize)
	if l.limit != 10_000_000 {
		t.Errorf("limit %d", l.limit)
	}
	line := strings.Repeat("x", 99_998) + "\n"
	for range 4 * l.limit / int64(len(line)) {
		l.put(t, line)
	}
	for i := range 1 + paths.LogBackups {
		info, err := os.Stat(l.path(i))
		if err != nil {
			t.Fatal(err)
		}
		if info.Size() > l.limit || info.Size()%int64(len(line)) != 0 {
			t.Errorf("file %d: %d bytes", i, info.Size())
		}
	}
	if _, err := os.Stat(l.path(3)); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a fourth file: %v", err)
	}
}

// TestRotatingLogOpens has logs of an earlier run.
func TestRotatingLogOpens(t *testing.T) {
	needsRotation(t)
	l := newTestLog(t, 10, "longer than the limit\n", "one\n", "two\n")
	l.wantFiles(t, "longer than the limit\n", "one\n", "two\n") // opening changes nothing
	l.put(t, "new\n")
	l.wantFiles(t, "new\n", "longer than the limit\n", "one\n")

	// Without .1, as an interrupted rotation leaves it: .2 stays.
	l = newTestLog(t, 10, "12345678\n", "", "two\n")
	if file, _ := l.End(); file != 2 || l.read(t, 1) != "two\n" || l.read(t, 2) != "12345678\n" {
		t.Errorf("End %d", file)
	}
	l.put(t, "new\n")
	l.wantFiles(t, "new\n", "12345678\n", "two\n")
}

// TestRotatingLogFails fails the steps of a rotation: the write goes to the
// same file as before, and the next one tries again.
func TestRotatingLogFails(t *testing.T) {
	needsRotation(t)
	const old, one, two = "12345678\n", "one\n", "two\n"
	type step struct{ from, to int }
	for name, tc := range map[string]struct {
		fail []step // renames, by number
		open bool   // fails, too
		// meanwhile is what is there after a write of "a", and after the
		// next one, which works, of "b".
		meanwhile, after []string
	}{
		"rename of .1":      {[]step{{1, 2}}, false, []string{old + "a\n", one, two}, []string{"b\n", old + "a\n", one}},
		"rename of the log": {[]step{{0, 1}}, false, []string{old + "a\n", "", one}, []string{"b\n", old + "a\n", one}},
		"open":              {nil, true, []string{old + "a\n", "", one}, []string{"b\n", old + "a\n", one}},
		"open and back":     {[]step{{1, 0}}, true, []string{"", old + "a\n", one}, []string{"b\n", old + "a\n", one}},
	} {
		t.Run(name, func(t *testing.T) {
			l := newTestLog(t, 10, old, one, two)
			rename, open := l.rename, l.open
			l.rename = func(from, to string) error {
				for _, s := range tc.fail {
					if from == l.path(s.from) && to == l.path(s.to) {
						return errInjected
					}
				}
				return rename(from, to)
			}
			if tc.open {
				l.open = func(paths.File) (*os.File, error) { return nil, errInjected }
			}
			l.put(t, "a\n")
			l.wantFiles(t, tc.meanwhile...)
			file, size := l.End()
			if file != 3 || size != int64(len(old)+2) || l.read(t, 3) != old+"a\n" || l.read(t, 2) != one {
				t.Errorf("End %d, %d", file, size)
			}
			l.rename, l.open = rename, open
			l.put(t, "b\n")
			l.wantFiles(t, tc.after...)
			if file, _ := l.End(); file != 4 || l.read(t, 4) != "b\n" || l.read(t, 3) != old+"a\n" || l.read(t, 2) != one {
				t.Errorf("End %d", file)
			}
		})
	}
}

// TestRotatingLogRemoved has files that someone removed.
func TestRotatingLogRemoved(t *testing.T) {
	needsRotation(t)
	l := newTestLog(t, 10, "12345678\n", "one\n", "two\n")
	for i := range 1 + paths.LogBackups {
		if err := os.Remove(l.path(i)); err != nil {
			t.Fatal(err)
		}
	}
	l.put(t, "new\n")
	l.wantFiles(t, "new\n")
	if got := l.read(t, 3); got != "file does not exist" {
		t.Errorf("read %q", got)
	}
	l.put(t, "123456789\n")
	l.wantFiles(t, "123456789\n", "new\n")
}

func TestRotatingLogOpenFails(t *testing.T) {
	_, err := openRotating(paths.File{Path: "x"}, func(paths.File) (*os.File, error) { return nil, errInjected }, os.Open)
	if !errors.Is(err, errInjected) {
		t.Errorf("%v", err)
	}
}

// TestRotatingLogConcurrent reads while others write and rotate: a file has
// the lines of its number and only whole ones.
func TestRotatingLogConcurrent(t *testing.T) {
	needsRotation(t)
	l := newTestLog(t, 200)
	const writers, count = 4, 200
	var wg sync.WaitGroup
	for w := range writers {
		wg.Go(func() {
			for i := range count {
				if _, err := fmt.Fprintf(l, "%d %04d\n", w, i); err != nil {
					t.Error(err)
				}
			}
		})
	}
	stop := make(chan struct{})
	reader := make(chan struct{})
	go func() {
		defer close(reader)
		seen := map[uint32]string{}
		for {
			select {
			case <-stop:
				return
			default:
			}
			file, size := l.End()
			buf := make([]byte, size)
			n, err := l.ReadAt(file, buf, 0)
			switch {
			case errors.Is(err, fs.ErrNotExist): // rotated away since
			case err != nil && err != io.EOF || int64(n) != size || size%7 != 0:
				t.Errorf("file %d of %d bytes: %d, %v", file, size, n, err)
			case !strings.HasPrefix(string(buf), seen[file]):
				t.Errorf("file %d changed", file)
			default:
				seen[file] = string(buf)
			}
		}
	}()
	wg.Wait()
	close(stop)
	<-reader
	for i := range 1 + paths.LogBackups {
		if info, err := os.Stat(l.path(i)); err != nil || info.Size() > 200 {
			t.Errorf("file %d: %v, %v", i, info, err)
		}
	}
}
