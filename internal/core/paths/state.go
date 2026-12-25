package paths

import (
	"errors"
	"io/fs"
	"path"
	"runtime"
	"strconv"
	"strings"
)

// ErrRoots reports a root directory that is empty or not absolute.
var ErrRoots = errors.New("paths: a root directory is not an absolute path")

// Roots are the directories everything remotecc installs is in.
type Roots struct {
	// Program holds what is executed.
	Program string
	// Data holds state, the private key and logs.
	Data string
}

// defaultRoots are the fixed roots per operating system. On Windows they
// depend on the installation, and its adapter finds them.
var defaultRoots = map[string]Roots{
	"darwin": {Program: "/Library/Application Support/remotecc", Data: "/Library/Application Support/remotecc"},
	"linux":  {Program: "/opt/remotecc", Data: "/opt/remotecc"},
}

// DefaultRoots returns the roots that are constants of the operating system.
// It returns false when they are not known, as on Windows.
func DefaultRoots() (Roots, bool) { return defaultRootsOf(runtime.GOOS) }

func defaultRootsOf(goos string) (Roots, bool) {
	r, ok := defaultRoots[goos]
	return r, ok
}

// File is the place of a file and the mode it is created with. On Windows
// the adapter maps the mode to a security descriptor.
type File struct {
	Path string
	Mode fs.FileMode
}

// StateFileSet is every state file of the data root.
type StateFileSet struct {
	// State is state.json.
	State File
	// AntiRollback is antirollback.json, which uninstall keeps.
	AntiRollback File
	// Device is device.json.
	Device File
	// WGKey is the WireGuard private key.
	WGKey File
}

const privateMode fs.FileMode = 0o600

// StateFiles returns the state files below roots, or ErrRoots.
func StateFiles(roots Roots) (StateFileSet, error) { return stateFiles(runtime.GOOS, roots) }

func stateFiles(goos string, roots Roots) (StateFileSet, error) {
	if !isAbs(goos, roots.Program) || !isAbs(goos, roots.Data) {
		return StateFileSet{}, ErrRoots
	}
	file := func(name string) File { return dataFile(goos, roots, name) }
	return StateFileSet{
		State:        file("state.json"),
		AntiRollback: file("antirollback.json"),
		Device:       file("device.json"),
		WGKey:        file("wg.key"),
	}, nil
}

// LockFile returns the instance lock file of the daemon below roots, or
// ErrRoots. Its content is never read; only the lock on it counts.
func LockFile(roots Roots) (File, error) { return lockFile(runtime.GOOS, roots) }

func lockFile(goos string, roots Roots) (File, error) {
	if !isAbs(goos, roots.Program) || !isAbs(goos, roots.Data) {
		return File{}, ErrRoots
	}
	return dataFile(goos, roots, "daemon.lock"), nil
}

// DaemonLog returns the log file of the daemon below roots, or ErrRoots. It
// is logs/daemon.log in the data root; LogDirMode is the mode of logs.
func DaemonLog(roots Roots) (File, error) { return daemonLog(runtime.GOOS, roots) }

// LogDirMode is the mode the directory of the logs is created with.
const LogDirMode fs.FileMode = 0o700

func daemonLog(goos string, roots Roots) (File, error) {
	if !isAbs(goos, roots.Program) || !isAbs(goos, roots.Data) {
		return File{}, ErrRoots
	}
	f := dataFile(goos, roots, "logs")
	if goos == "windows" {
		f.Path += `\daemon.log`
	} else {
		f.Path = path.Join(f.Path, "daemon.log")
	}
	return f, nil
}

// InstallLog returns the log file of install below roots, or ErrRoots. It
// is logs/install.log in the data root, beside DaemonLog.
func InstallLog(roots Roots) (File, error) { return installLog(runtime.GOOS, roots) }

func installLog(goos string, roots Roots) (File, error) {
	f, err := daemonLog(goos, roots)
	if err != nil {
		return File{}, err
	}
	if goos == "windows" {
		f.Path = strings.TrimSuffix(f.Path, `daemon.log`) + `install.log`
	} else {
		f.Path = path.Join(path.Dir(f.Path), "install.log")
	}
	return f, nil
}

const (
	// LogMaxSize is the most bytes that daemon.log and install.log grow to
	// before they are rotated.
	LogMaxSize = 10_000_000
	// LogBackups is how many rotated files are kept beside each of them.
	LogBackups = 2
)

// RotatedLog returns the n-th rotated file of a log, 1 being the latest: the
// log's own name with ".1", ".2" and so on. For 0 it is the log itself.
func RotatedLog(log File, n int) File {
	if n > 0 {
		log.Path += "." + strconv.Itoa(n)
	}
	return log
}

// ServiceLabel is the name the daemon is registered under with the system
// service manager: the label of the LaunchDaemon on macOS.
const ServiceLabel = "com.github.blue126.remotecc"

// ErrNoCurrent reports an operating system whose service does not run the
// program through the current link: on Windows the service points at a
// version directly (AD-8).
var ErrNoCurrent = errors.New("paths: the service of this operating system does not run current")

// ServiceExecutable returns the program the service runs: remotecc in the
// current link of the program root, which an update swaps (AD-8). It returns
// ErrRoots for roots that are not absolute and ErrNoCurrent on Windows.
func ServiceExecutable(roots Roots) (string, error) { return serviceExecutable(runtime.GOOS, roots) }

func serviceExecutable(goos string, roots Roots) (string, error) {
	if !isAbs(goos, roots.Program) || !isAbs(goos, roots.Data) {
		return "", ErrRoots
	}
	if goos == "windows" {
		return "", ErrNoCurrent
	}
	return path.Join(roots.Program, "current", "remotecc"), nil
}

// dataFile is the private file name directly in the data root. The roots
// have been checked.
func dataFile(goos string, roots Roots, name string) File {
	if goos == "windows" {
		return File{Path: strings.TrimRight(roots.Data, `\/`) + `\` + name, Mode: privateMode}
	}
	return File{Path: path.Join(roots.Data, name), Mode: privateMode}
}

func isAbs(goos, p string) bool {
	if goos == "windows" {
		return IsWindowsAbs(p)
	}
	return strings.HasPrefix(p, "/")
}

// IsWindowsAbs reports whether p is an absolute Windows path: one that
// starts with a drive and a separator, or a UNC path of a server and a share.
// Device paths such as \\?\ and \\.\ are neither. The answer is the same on
// every operating system.
func IsWindowsAbs(p string) bool {
	isSep := func(c byte) bool { return c == '\\' || c == '/' }
	if len(p) < 3 {
		return false
	}
	if c := p[0] | 0x20; 'a' <= c && c <= 'z' {
		return p[1] == ':' && isSep(p[2])
	}
	if !isSep(p[0]) || !isSep(p[1]) {
		return false
	}
	i := strings.IndexAny(p[2:], `\/`)
	if i < 0 {
		return false
	}
	server, share := p[2:2+i], p[2+i+1:]
	return server != "" && server != "." && server != "?" && share != "" && !isSep(share[0])
}
