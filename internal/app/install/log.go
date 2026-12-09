package install

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
	"strings"
	"time"

	"github.com/blue126/remotecc-client/internal/core/paths"
	"github.com/blue126/remotecc-client/internal/port"
)

// maxInstallLog is how much of install.log is kept: the oldest lines go
// first.
const maxInstallLog = 256 << 10

// installLog gathers the lines of one run for logs/install.log. Its lines
// hold codes, paths and reasons, never the content of the device bundle or
// of a key. A nil installLog drops every line.
type installLog struct {
	clock port.Clock
	lines []string
}

func newInstallLog(clock port.Clock) *installLog { return &installLog{clock: clock} }

// add records one line; newlines in it are flattened.
func (l *installLog) add(format string, args ...any) {
	if l == nil {
		return
	}
	at := ""
	if l.clock != nil {
		at = l.clock.Now().UTC().Format(time.RFC3339) + " "
	}
	line := strings.ReplaceAll(fmt.Sprintf(format, args...), "\n", " | ")
	l.lines = append(l.lines, at+line)
}

// write appends the lines to logs/install.log through PrivFS, with the mode
// of paths.InstallLog, when the logs directory exists: a run that has not
// changed the install directory leaves no log. It returns the path of the
// log once written, or a warning when the log cannot be written; the install
// stands without it.
func (l *installLog) write(privFS port.PrivFS, roots paths.Roots) (written, warning string) {
	if l == nil || len(l.lines) == 0 {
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
	data := append(old, []byte(strings.Join(l.lines, "\n")+"\n")...)
	if len(data) > maxInstallLog {
		data = data[len(data)-maxInstallLog:]
		if i := strings.IndexByte(string(data), '\n'); i >= 0 {
			data = data[i+1:]
		}
	}
	if err := privFS.WriteFileAtomic(f.Path, data, f.Mode); err != nil {
		return "", "cannot write install.log: " + err.Error()
	}
	return f.Path, ""
}

// flush writes the lines gathered so far, like write, and drops them once
// written, so that a later write appends only what came after. It is used
// before a step after which the run may not get to its end, such as taking
// the legacy tunnel down. It returns a warning when the lines could not be
// written; they are kept for the next write then.
func (l *installLog) flush(privFS port.PrivFS, roots paths.Roots) (warning string) {
	written, warning := l.write(privFS, roots)
	if written != "" {
		l.lines = nil
	}
	return warning
}
