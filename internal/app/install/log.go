package install

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"path"
	"strings"
	"time"

	"github.com/blue126/remotecc-client/internal/core/paths"
	"github.com/blue126/remotecc-client/internal/port"
)

// maxInstallLog is how long install.log gets before it is rotated.
const maxInstallLog = paths.LogMaxSize

// installLog gathers the lines of one run for logs/install.log, which only
// install writes: JSON lines of log/slog. They hold codes, paths and reasons,
// never the content of the device bundle or of a key. A nil installLog drops
// every line.
type installLog struct {
	clock port.Clock
	lines bytes.Buffer
}

func newInstallLog(clock port.Clock) *installLog { return &installLog{clock: clock} }

// add records one line; newlines in it are flattened.
func (l *installLog) add(format string, args ...any) {
	if l == nil {
		return
	}
	var at time.Time // zero, which leaves the time out
	if l.clock != nil {
		at = l.clock.Now().UTC()
	}
	r := slog.NewRecord(at, slog.LevelInfo, strings.ReplaceAll(fmt.Sprintf(format, args...), "\n", " | "), 0)
	r.AddAttrs(slog.String("component", "install"))
	_ = slog.NewJSONHandler(&l.lines, nil).Handle(context.Background(), r) // a buffer takes everything
}

// write appends the lines to logs/install.log through PrivFS, with the mode
// of paths.InstallLog, when the logs directory exists: a run that has not
// changed the install directory leaves no log. A log that would get longer
// than maxInstallLog is rotated first; when that fails, the lines are
// appended all the same. It returns the path of the log once written, and a
// warning when the log cannot be written or rotated; the install stands
// without it.
func (l *installLog) write(privFS port.PrivFS, roots paths.Roots) (written, warning string) {
	if l == nil || l.lines.Len() == 0 {
		return "", ""
	}
	f, err := paths.InstallLog(roots)
	if err != nil {
		return "", "cannot write install.log: " + err.Error()
	}
	if info, err := privFS.Lstat(path.Dir(f.Path)); err != nil || !info.IsDir() {
		return "", ""
	}
	old, err := privFS.ReadFile(f.Path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return "", "cannot read install.log: " + err.Error()
	}
	if len(old) > 0 && len(old)+l.lines.Len() > maxInstallLog {
		if err := rotateInstallLog(privFS, f, old); err != nil {
			warning = "cannot rotate install.log: " + err.Error()
		} else {
			old = nil
		}
	}
	if err := privFS.WriteFileAtomic(f.Path, append(old, l.lines.Bytes()...), f.Mode); err != nil {
		return "", joinLines(warning, "cannot write install.log: "+err.Error())
	}
	return f.Path, warning
}

// rotateInstallLog copies the rotated files of f one further, the oldest
// first, and data, the content of f, to the first of them. The caller then
// replaces f. A run cut short in between leaves a file twice, and the next
// one starts over from what is there: there are never more files.
func rotateInstallLog(privFS port.PrivFS, f paths.File, data []byte) error {
	for i := paths.LogBackups; i > 0; i-- {
		from := data
		if i > 1 {
			var err error
			from, err = privFS.ReadFile(paths.RotatedLog(f, i-1).Path)
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			if err != nil {
				return err
			}
		}
		if err := privFS.WriteFileAtomic(paths.RotatedLog(f, i).Path, from, f.Mode); err != nil {
			return err
		}
	}
	return nil
}

// flush writes the lines gathered so far, like write, and drops them once
// written, so that a later write appends only what came after. It is used
// before a step after which the run may not get to its end, such as taking
// the legacy tunnel down. It returns a warning when the lines could not be
// written; they are kept for the next write then.
func (l *installLog) flush(privFS port.PrivFS, roots paths.Roots) (warning string) {
	written, warning := l.write(privFS, roots)
	if written != "" {
		l.lines.Reset()
	}
	return warning
}
