package paths

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
	"runtime"
	"strings"

	"github.com/blue126/remotecc-client/internal/port"
)

// ErrInstallUnsafe reports an installation that CheckInstall does not accept.
// It maps to the result code INSTALL_PATH_UNSAFE.
var ErrInstallUnsafe = errors.New("paths: the install directory is unsafe")

// Kind is the type of an entry of the install directory.
type Kind int

// The kinds of entries.
const (
	KindDir Kind = iota + 1
	KindFile
	KindSymlink
	// KindSocket is a Unix socket, the control endpoint. Only
	// UninstallEntries uses it.
	KindSocket
)

func (k Kind) String() string {
	switch k {
	case KindDir:
		return "directory"
	case KindFile:
		return "regular file"
	case KindSymlink:
		return "symbolic link"
	case KindSocket:
		return "socket"
	}
	return "unknown"
}

// Is reports whether m, the mode of an entry as Lstat gives it, is of kind
// k: a directory, a regular file, a symbolic link or a socket.
func (k Kind) Is(m fs.FileMode) bool {
	switch k {
	case KindDir:
		return m.IsDir()
	case KindFile:
		return m.IsRegular()
	case KindSymlink:
		return m&fs.ModeSymlink != 0
	case KindSocket:
		return m&fs.ModeSocket != 0
	}
	return false
}

// InstallEntry is one entry of the file table of the install directory
// (AD-14). Every entry is owned by root.
type InstallEntry struct {
	Path string
	Kind Kind
	// Mode is the widest mode the entry may have; when Exact is set, the
	// only one. It does not apply to a symbolic link.
	Mode  fs.FileMode
	Exact bool
}

// Modes of the file table.
const (
	// programDirMode lets every account run the program.
	programDirMode fs.FileMode = 0o755
	// EndpointDirMode is the mode of the directory of the control endpoint:
	// the employee has to pass through it to connect.
	EndpointDirMode fs.FileMode = 0o755
)

// InstallTable returns the file table of the install directory below roots
// (AD-14): what the program root and the data root hold, with its kind and
// mode. It returns ErrRoots for roots that are not absolute and ErrNoCurrent
// on Windows, whose service does not run current and whose directories are
// protected by security descriptors instead of modes.
func InstallTable(roots Roots) ([]InstallEntry, error) { return installTable(runtime.GOOS, roots) }

func installTable(goos string, roots Roots) ([]InstallEntry, error) {
	files, err := stateFiles(goos, roots)
	if err != nil {
		return nil, err
	}
	if goos == "windows" {
		return nil, ErrNoCurrent
	}
	logs, _ := daemonLog(goos, roots)
	prog := func(name string) string { return path.Join(roots.Program, name) }
	table := []InstallEntry{
		{Path: prog("versions"), Kind: KindDir, Mode: programDirMode},
		{Path: prog("current"), Kind: KindSymlink},
		{Path: prog(stagedDirName), Kind: KindDir, Mode: programDirMode},
		{Path: path.Dir(logs.Path), Kind: KindDir, Mode: LogDirMode},
	}
	// The directory of the control endpoint, where it is in the install
	// directory: on macOS run/. The Linux one is made at boot instead.
	if ep := path.Dir(controlEndpoint(goos)); within(ep, roots.Data) || within(ep, roots.Program) {
		table = append(table, InstallEntry{Path: ep, Kind: KindDir, Mode: EndpointDirMode})
	}
	for _, f := range []File{files.State, files.AntiRollback, files.Device, files.WGKey} {
		table = append(table, InstallEntry{Path: f.Path, Kind: KindFile, Mode: f.Mode, Exact: true})
	}
	return table, nil
}

// within reports whether the clean absolute path p is below dir.
func within(p, dir string) bool {
	dir = path.Clean(dir)
	return p != dir && strings.HasPrefix(p, strings.TrimSuffix(dir, "/")+"/")
}

// InstallError is an error of CheckInstall: the path and the rule it
// breaks. It matches ErrInstallUnsafe, and the cause when there is one.
type InstallError struct {
	Path string
	// Rule says what is wrong, without the content of any file.
	Rule string
	Err  error
}

func (e *InstallError) Error() string {
	s := "paths: install path unsafe: " + e.Path + ": " + e.Rule
	if e.Err != nil {
		s += ": " + e.Err.Error()
	}
	return s
}

// Unwrap returns ErrInstallUnsafe and the cause.
func (e *InstallError) Unwrap() []error {
	if e.Err == nil {
		return []error{ErrInstallUnsafe}
	}
	return []error{ErrInstallUnsafe, e.Err}
}

// specialBits are the mode bits besides the permissions that make an entry
// wider than its table mode.
const specialBits = fs.ModeSetuid | fs.ModeSetgid | fs.ModeSticky

// CheckInstall checks the install directory below roots through fsys, which
// must not follow a final symbolic link for Lstat and Owner (AD-14). It
// returns nil or an *InstallError, which matches ErrInstallUnsafe:
//
//   - The program root and the data root, and each of their ancestors up to
//     "/", must be directories owned by root that are not symbolic links and
//     that neither the group nor others may write.
//   - An entry of InstallTable that exists must be of its kind, owned by
//     root, and have no mode bit beyond the table mode (exactly that mode for
//     the state files and wg.key).
//   - current, if it exists, must be a symbolic link to a directory directly
//     in versions/ that passes the same rules as versions/.
//
// What does not exist yet passes: install creates it. A directory that is
// missing ends the walk below it. A failure to describe an entry counts as
// unsafe. Nothing is written. On Windows it checks nothing and returns nil:
// its directories are protected by security descriptors, which this check
// does not read.
func CheckInstall(fsys port.PrivFS, roots Roots) error {
	return checkInstall(runtime.GOOS, fsys, roots)
}

func checkInstall(goos string, fsys port.PrivFS, roots Roots) error {
	if goos == "windows" {
		if _, err := stateFiles(goos, roots); err != nil {
			return err
		}
		return nil
	}
	table, err := installTable(goos, roots)
	if err != nil {
		return err
	}
	c := checker{fs: fsys}
	missing := map[string]bool{}
	rootDirs := []string{path.Clean(roots.Program)}
	if d := path.Clean(roots.Data); d != rootDirs[0] {
		rootDirs = append(rootDirs, d)
	}
	for _, root := range rootDirs {
		gone, err := c.ancestors(root)
		if err != nil {
			return err
		}
		if gone != "" {
			missing[gone] = true
		}
	}
	under := func(p string) bool {
		for m := range missing {
			if p == m || within(p, m) {
				return true
			}
		}
		return false
	}
	for _, e := range table {
		if under(e.Path) {
			continue
		}
		info, ok, err := c.lstat(e.Path)
		if err != nil {
			return err
		}
		if !ok {
			continue // install makes it
		}
		if err := c.entry(e, info); err != nil {
			return err
		}
		if e.Kind == KindSymlink {
			if err := c.current(e.Path, path.Join(roots.Program, "versions")); err != nil {
				return err
			}
		}
	}
	return nil
}

// checker runs the rules of CheckInstall.
type checker struct{ fs port.PrivFS }

func unsafe(p, rule string, err error) error { return &InstallError{Path: p, Rule: rule, Err: err} }

// lstat describes p; ok is false when p does not exist.
func (c checker) lstat(p string) (fs.FileInfo, bool, error) {
	info, err := c.fs.Lstat(p)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, false, nil
	case err != nil:
		return nil, false, unsafe(p, "cannot be described", err)
	}
	return info, true, nil
}

// rootOwned checks that p is owned by root.
func (c checker) rootOwned(p string) error {
	uid, _, err := c.fs.Owner(p)
	switch {
	case err != nil:
		return unsafe(p, "cannot read its owner", err)
	case uid != 0:
		return unsafe(p, fmt.Sprintf("owned by uid %d, not root", uid), nil)
	}
	return nil
}

// ancestors checks dir and every directory above it, from "/" down. It
// returns the first one that does not exist, or "".
func (c checker) ancestors(dir string) (string, error) {
	var chain []string
	for d := dir; ; d = path.Dir(d) {
		chain = append(chain, d)
		if d == "/" {
			break
		}
	}
	for i := len(chain) - 1; i >= 0; i-- {
		d := chain[i]
		info, ok, err := c.lstat(d)
		if err != nil {
			return "", err
		}
		if !ok {
			return d, nil
		}
		switch {
		case info.Mode()&fs.ModeSymlink != 0:
			return "", unsafe(d, "is a symbolic link", nil)
		case !info.IsDir():
			return "", unsafe(d, "is not a directory", nil)
		case info.Mode().Perm()&0o022 != 0:
			return "", unsafe(d, fmt.Sprintf("mode %#o is writable by the group or others", info.Mode().Perm()), nil)
		}
		if err := c.rootOwned(d); err != nil {
			return "", err
		}
	}
	return "", nil
}

// entry checks the entry e of the table, which exists and is described by
// info.
func (c checker) entry(e InstallEntry, info fs.FileInfo) error {
	m := info.Mode()
	if !e.Kind.Is(m) {
		return unsafe(e.Path, "is not a "+e.Kind.String(), nil)
	}
	if err := c.rootOwned(e.Path); err != nil {
		return err
	}
	if e.Kind == KindSymlink {
		return nil
	}
	bits := m & (fs.ModePerm | specialBits)
	switch {
	case e.Exact && bits != e.Mode:
		return unsafe(e.Path, fmt.Sprintf("mode %#o is not %#o", bits, e.Mode), nil)
	case bits&^e.Mode != 0:
		return unsafe(e.Path, fmt.Sprintf("mode %#o is wider than %#o", bits, e.Mode), nil)
	}
	return nil
}

// current checks that the link at p points to a directory directly in
// versions, and that directory itself.
func (c checker) current(p, versions string) error {
	target, err := c.fs.Readlink(p)
	if err != nil {
		return unsafe(p, "cannot read the link", err)
	}
	resolved := target
	if !strings.HasPrefix(resolved, "/") {
		resolved = path.Join(path.Dir(p), resolved)
	}
	resolved = path.Clean(resolved)
	if path.Dir(resolved) != versions || path.Base(resolved) == ".." || resolved == versions {
		return unsafe(p, "does not point to a directory directly in "+versions, nil)
	}
	info, ok, err := c.lstat(resolved)
	if err != nil {
		return err
	}
	if !ok {
		return unsafe(p, "points to a version that does not exist", nil)
	}
	if err := c.entry(InstallEntry{Path: resolved, Kind: KindDir, Mode: programDirMode}, info); err != nil {
		return err
	}
	// The binary the service runs as root: root-owned and writable only by
	// root, like the directory that holds it.
	bin := path.Join(resolved, "remotecc")
	info, ok, err = c.lstat(bin)
	if err != nil || !ok {
		return err
	}
	return c.entry(InstallEntry{Path: bin, Kind: KindFile, Mode: programDirMode}, info)
}
