package daemon

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"
	"testing"

	"github.com/blue126/remotecc-client/internal/core/codes"
	"github.com/blue126/remotecc-client/internal/core/control"
	"github.com/blue126/remotecc-client/internal/core/paths"
)

// logPage is an answer to logs.
type logPage struct {
	Code string
	Data *control.LogsData
	Next *string
}

// page asks for one page over the control channel, with the longest request
// ID there can be, and checks the length of the answer.
func (cl *client) page(cursor *string) logPage {
	cl.e.t.Helper()
	args := "{}"
	if cursor != nil {
		args = `{"cursor":"` + *cursor + `"}`
	}
	got := cl.exchange(`{"id":"` + strings.Repeat(`\"`, 64) + `","cmd":"logs","args":` + args + `}`)
	if n := len(got) + 1; n > control.MaxLine {
		cl.e.t.Errorf("a page of %d bytes", n)
	}
	var p logPage
	if err := json.Unmarshal([]byte(got), &p); err != nil {
		cl.e.t.Fatal(err)
	}
	return p
}

// pages fetches all pages and returns the lines. between runs after each page
// that has a next one.
func (cl *client) pages(between func(n int)) (lines []string, last logPage) {
	cl.e.t.Helper()
	var cursor *string
	for n := 1; ; n++ {
		last = cl.page(cursor)
		if last.Code != "OK" {
			return lines, last
		}
		if last.Data == nil || last.Data.Lines == nil {
			cl.e.t.Fatal("no lines member")
		}
		lines = append(lines, last.Data.Lines...)
		if last.Next == nil {
			return lines, last
		}
		cursor = last.Next
		if between != nil {
			between(n)
		}
	}
}

// withLog runs f with a client of a daemon whose logs come from l. What the
// daemon itself writes goes elsewhere.
func withLog(t *testing.T, l LogReader, f func(cl *client)) {
	t.Helper()
	bubble(t, func(t *testing.T) {
		e := connected(t, func(e *env) { e.deps.Logs = l })
		cl := e.dial(employee)
		f(cl)
		_ = cl.conn.Close()
		e.finish()
	})
}

func wantLogLines(t *testing.T, got []string, want string) {
	t.Helper()
	text := ""
	for _, l := range got {
		text += l + "\n"
	}
	if text != want {
		t.Errorf("%d bytes in %d lines, want %d bytes", len(text), len(got), len(want))
	}
}

// numbered returns lines from up to before to, of different lengths, with
// characters that JSON escapes.
func numbered(from, to int) string {
	var b strings.Builder
	for i := from; i < to; i++ {
		fmt.Fprintf(&b, `{"n":%d,"x":"%s<&>\t线"}`+"\n", i, strings.Repeat(`\"`, i%90))
	}
	return b.String()
}

func TestLogsPages(t *testing.T) {
	l := newTestLog(t, paths.LogMaxSize)
	withLog(t, l, func(cl *client) {
		// No log.
		lines, last := cl.pages(nil)
		if len(lines) != 0 || last.Next != nil || last.Data.Truncated {
			t.Errorf("no log: %q, %+v", lines, last)
		}
		// Everything, across pages.
		text := numbered(0, 500)
		l.put(t, text)
		pages := 1
		lines, last = cl.pages(func(int) { pages++ })
		wantLogLines(t, lines, text)
		if pages < len(text)/control.MaxLine || last.Data.Truncated {
			t.Errorf("%d pages for %d bytes", pages, len(text))
		}
		// The end is that of the first page.
		lines, _ = cl.pages(func(int) { l.put(t, "{\"later\":1}\n") })
		wantLogLines(t, lines, text)
	})
}

// TestLogsTail has more log than is given out: it starts with the first
// whole line of the last 256 KiB.
func TestLogsTail(t *testing.T) {
	line := strings.Repeat("x", 1023) + "\n" // 256 are 256 KiB
	for name, tc := range map[string]struct{ first, want string }{
		"on a line":     {line, strings.Repeat(line, 256)},
		"within a line": {strings.Repeat("y", 100) + "\n" + strings.Repeat("z", 9) + "\n", strings.Repeat(line, 256)},
	} {
		t.Run(name, func(t *testing.T) {
			l := newTestLog(t, paths.LogMaxSize, tc.first)
			l.put(t, strings.Repeat(line, 256))
			withLog(t, l, func(cl *client) {
				lines, _ := cl.pages(nil)
				wantLogLines(t, lines, tc.want)
			})
		})
	}
	t.Run("cut line", func(t *testing.T) {
		l := newTestLog(t, paths.LogMaxSize)
		l.put(t, strings.Repeat(line, 256)+"123\n")
		withLog(t, l, func(cl *client) {
			lines, _ := cl.pages(nil)
			wantLogLines(t, lines, strings.Repeat(line, 255)+"123\n")
		})
	})
	t.Run("across files", func(t *testing.T) {
		// The log has just been rotated.
		l := newTestLog(t, paths.LogMaxSize, "new\n", strings.Repeat(line, 100), strings.Repeat(line, 300))
		withLog(t, l, func(cl *client) {
			lines, _ := cl.pages(nil)
			wantLogLines(t, lines, strings.Repeat(line, 255)+"new\n")
		})
	})
}

// TestLogsRotatedMeanwhile rotates the log between pages.
func TestLogsRotatedMeanwhile(t *testing.T) {
	needsRotation(t)
	for name, rotations := range map[string]int{"once": 1, "twice": 2} {
		t.Run(name, func(t *testing.T) {
			text := numbered(0, 300)
			l := newTestLog(t, int64(len(text)), text)
			withLog(t, l, func(cl *client) {
				lines, last := cl.pages(func(n int) {
					if n == 2 {
						for range rotations {
							l.put(t, numbered(1000, 1200)+strings.Repeat("z", 9000)+"\n")
						}
					}
				})
				if file, _ := l.End(); file != uint32(1+rotations) {
					t.Fatalf("file %d", file)
				}
				if last.Code != "OK" {
					t.Errorf("code %s", last.Code)
				}
				wantLogLines(t, lines, text)
			})
		})
	}
	t.Run("away", func(t *testing.T) {
		text := numbered(0, 300)
		l := newTestLog(t, int64(len(text)), text)
		withLog(t, l, func(cl *client) {
			lines, last := cl.pages(func(n int) {
				if n == 2 {
					for range 1 + paths.LogBackups {
						l.put(t, text)
					}
				}
			})
			if last.Code != "COMMAND_REJECTED" || last.Data != nil || last.Next != nil {
				t.Errorf("%+v", last)
			}
			if got := strings.Join(lines, "\n") + "\n"; len(lines) == 0 || !strings.HasPrefix(text, got) {
				t.Errorf("%d lines before", len(lines))
			}
		})
	})
}

// TestLogsChangedByHand has a log that someone removed, replaced or emptied
// while the daemon runs: what is written after can be read, at once.
func TestLogsChangedByHand(t *testing.T) {
	remove := func(l *rotatingLog) error { return os.Remove(l.path(0)) }
	for name, tc := range map[string]struct {
		change func(l *rotatingLog) error
		left   string
	}{
		"removed": {remove, ""},
		"replaced": {func(l *rotatingLog) error {
			return errors.Join(remove(l), os.WriteFile(l.path(0), []byte("other\n"), 0o600))
		}, "other\n"},
		"emptied": {func(l *rotatingLog) error { return os.Truncate(l.path(0), 0) }, ""},
	} {
		t.Run(name, func(t *testing.T) {
			if name != "emptied" {
				needsRotation(t)
			}
			l := newTestLog(t, paths.LogMaxSize, "one\ntwo\n")
			withLog(t, l, func(cl *client) {
				if err := tc.change(l); err != nil {
					t.Fatal(err)
				}
				for _, want := range []string{tc.left, tc.left + "new\n"} {
					lines, last := cl.pages(nil)
					if last.Code != "OK" {
						t.Errorf("code %s", last.Code)
					}
					wantLogLines(t, lines, want)
					if want == tc.left {
						l.put(t, "new\n")
					}
				}
				l.wantFiles(t, tc.left+"new\n")
			})
		})
	}
}

// TestLogsLongLine has lines that do not fit in a page.
func TestLogsLongLine(t *testing.T) {
	for name, long := range map[string]string{
		"just above": strings.Repeat("x", control.MaxLine),
		"far above":  strings.Repeat("x", 10*logChunk+17),
		"escaped":    strings.Repeat(`"`, control.MaxLine/2),
		"runes":      strings.Repeat("线", control.MaxLine/3),
	} {
		t.Run(name, func(t *testing.T) {
			l := newTestLog(t, paths.LogMaxSize)
			l.put(t, "before\n"+long+"\nafter\n"+long+"\n")
			withLog(t, l, func(cl *client) {
				first := cl.page(nil)
				if len(first.Data.Lines) != 1 || first.Data.Lines[0] != "before" || first.Data.Truncated {
					t.Fatalf("%+v", first)
				}
				cut := cl.page(first.Next)
				if len(cut.Data.Lines) != 1 || !cut.Data.Truncated || cut.Next == nil {
					t.Fatalf("%+v", cut)
				}
				got := cut.Data.Lines[0]
				if !strings.HasPrefix(long, got) || len(got) == len(long) {
					t.Errorf("%d bytes of %d", len(got), len(long))
				}
				// One more character does not fit.
				more := control.Result{Code: codes.OK, Data: control.LogsData{Lines: []string{long[:len(got)+len(string([]rune(long)[0]))]}, Truncated: true}, Next: *cut.Next}
				if control.Fits(more) {
					t.Errorf("cut to %d bytes, more fits", len(got))
				}
				after := cl.page(cut.Next)
				if len(after.Data.Lines) != 1 || after.Data.Lines[0] != "after" || after.Data.Truncated {
					t.Fatalf("%+v", after)
				}
				if last := cl.page(after.Next); !last.Data.Truncated || last.Next != nil {
					t.Errorf("%+v", last)
				}
			})
		})
	}
}

// TestLogsLineAtTheLimit has a line that fits exactly, and one that is a byte
// longer: as a line that is cut it would fit whole, since true is a byte
// shorter than false.
func TestLogsLineAtTheLimit(t *testing.T) {
	room := 0
	for control.Fits(control.Result{Code: codes.OK, Data: control.LogsData{Lines: []string{strings.Repeat("x", room+1)}}}) {
		room++
	}
	for extra, truncated := range []bool{false, true} {
		line := strings.Repeat("x", room+extra)
		l := newTestLog(t, paths.LogMaxSize, line+"\n")
		res, err := newLogPager(l).logs(context.Background(), control.LogsArgs{})
		if err != nil || res.Code != codes.OK || res.Next != "" || !control.Fits(res) {
			t.Fatalf("%d bytes: %s, next %q, %v", len(line), res.Code, res.Next, err)
		}
		data := res.Data.(control.LogsData)
		if len(data.Lines) != 1 || data.Truncated != truncated || data.Lines[0] != line[:room] {
			t.Errorf("%d bytes: %d lines, truncated %v, %d bytes", len(line), len(data.Lines), data.Truncated, len(data.Lines[0]))
		}
	}
}

// TestLogsTornLine has files whose last line has no newline, and bytes that
// are no text, as a crash can leave them.
func TestLogsTornLine(t *testing.T) {
	l := newTestLog(t, paths.LogMaxSize, "three\nto", "two\n{\"to", "one\n\xff\x00\n")
	withLog(t, l, func(cl *client) {
		lines, last := cl.pages(nil)
		if want := "one|\ufffd\x00|two|{\"to|three|to"; strings.Join(lines, "|") != want || last.Code != "OK" {
			t.Errorf("%q", lines)
		}
	})
}

func TestLogsCursors(t *testing.T) {
	text := numbered(0, 200)
	l := newTestLog(t, paths.LogMaxSize, text)
	size := int64(len(text))
	p := newLogPager(l)
	start := logPos{1, int64(strings.Index(text, "\n")) + 1}
	ask := func(cursor string) codes.Code {
		t.Helper()
		res, err := p.logs(context.Background(), control.LogsArgs{Cursor: cursor})
		if err != nil {
			t.Fatal(err)
		}
		return res.Code
	}
	good := p.cursor(start, logPos{1, size})
	if got := ask(good); got != codes.OK {
		t.Fatalf("a good cursor: %s", got)
	}
	if len(p.cursor(logPos{1<<32 - 1, 1<<63 - 1}, logPos{1<<32 - 1, 1<<63 - 1})) > 64 {
		t.Error("cursors can be too long")
	}
	raw, _ := base64.RawURLEncoding.DecodeString(good)
	for name, cursor := range map[string]string{
		"no cursor":          "a",
		"not base64":         strings.Repeat("a", 45),
		"cut":                good[:len(good)-4],
		"longer":             base64.RawURLEncoding.EncodeToString(append(raw, 0)),
		"another run":        newLogPager(l).cursor(start, logPos{1, size}),
		"within a line":      p.cursor(logPos{1, start.off + 1}, logPos{1, size}),
		"negative":           p.cursor(logPos{1, -1}, logPos{1, size}),
		"at the end":         p.cursor(logPos{1, size}, logPos{1, size}),
		"after the end":      p.cursor(logPos{1, size}, start),
		"end after the file": p.cursor(start, logPos{1, size + 1}),
		"end in a next file": p.cursor(start, logPos{2, 0}),
		"file 0":             p.cursor(logPos{0, 0}, logPos{1, size}),
	} {
		if got := ask(cursor); got != codes.CommandRejected {
			t.Errorf("%s: %s", name, got)
		}
	}

	// An end before the start of a file that is there.
	p = newLogPager(newTestLog(t, paths.LogMaxSize, "new\n", "one\ntwo\n"))
	if got := ask(p.cursor(logPos{1, 4}, logPos{2, -5})); got != codes.CommandRejected {
		t.Errorf("negative end: %s", got)
	}
}

// brokenLog cannot be read.
type brokenLog struct{ LogReader }

func (brokenLog) ReadAt(uint32, []byte, int64) (int, error) { return 0, errInjected }

func TestLogsReadFails(t *testing.T) {
	l := newTestLog(t, paths.LogMaxSize, "one\n")
	if _, err := newLogPager(brokenLog{l}).logs(context.Background(), control.LogsArgs{}); !errors.Is(err, errInjected) {
		t.Errorf("%v", err)
	}
	withLog(t, brokenLog{l}, func(cl *client) {
		if p := cl.page(nil); p.Code != "INTERNAL_ERROR" {
			t.Errorf("%+v", p)
		}
		if text := cl.e.log.text(); !strings.Contains(text, `"msg":"command_failed","reason":"error","command":"logs"`) {
			t.Errorf("log %s", text)
		}
	})
}

// TestLogsWithoutReader is a daemon without Deps.Logs.
func TestLogsWithoutReader(t *testing.T) {
	withLog(t, nil, func(cl *client) {
		if p := cl.page(nil); p.Code != "COMMAND_REJECTED" {
			t.Errorf("%+v", p)
		}
	})
}

// TestLogsLeavesInstallLog: install.log belongs to install. The daemon does
// not open it, nor does it give it out. Its own log is not opened through
// PrivFS either.
func TestLogsLeavesInstallLog(t *testing.T) {
	bubble(t, func(t *testing.T) {
		e := newEnv(t)
		f, err := paths.InstallLog(e.roots)
		if err != nil {
			t.Fatal(err)
		}
		dir := strings.TrimSuffix(f.Path, "install.log")
		e.own++
		if err := e.fs.MkdirAll(dir[:len(dir)-1], paths.LogDirMode); err != nil {
			t.Fatal(err)
		}
		e.put(f, "MARKER\n")
		writes := len(e.fs.Writes())
		e.begin()
		cl := e.dial(employee)
		lines, _ := cl.pages(nil)
		_ = cl.conn.Close()
		if len(lines) == 0 || strings.Contains(strings.Join(lines, ""), "MARKER") {
			t.Errorf("logs %q", lines)
		}
		e.finish()
		for _, c := range append(e.fs.Reads(), e.fs.Writes()[writes:]...) {
			if strings.HasPrefix(c.Path, dir) {
				t.Errorf("%s of %s", c.Op, c.Path)
			}
		}
		if _, err := e.fs.ReadFile(f.Path); errors.Is(err, fs.ErrNotExist) {
			t.Error("install.log is gone")
		}
	})
}
