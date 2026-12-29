package paths

import (
	"io/fs"
	"path"
	"runtime"
)

// UninstallEntry is an entry of the install directory that uninstall
// removes, with what it may hold. Uninstall checks the kind of the entry
// and of everything it removes inside it, and never follows a symbolic
// link.
type UninstallEntry struct {
	Path string
	Kind Kind
	// Contents is what a directory may hold, removed before the directory
	// itself; uninstall descends no further than Contents describe. A
	// directory that holds anything else stays, with that.
	Contents []UninstallContent
}

// UninstallContent is what may be inside a directory of an UninstallEntry.
type UninstallContent struct {
	// Name is the name of the entry, or "" for any name.
	Name string
	Kind Kind
	// Contents is what a directory may hold, as for UninstallEntry.
	Contents []UninstallContent
}

// Matches reports whether an entry called name, of the mode m as Lstat
// gives it, is c.
func (c UninstallContent) Matches(name string, m fs.FileMode) bool {
	return (c.Name == "" || c.Name == name) && c.Kind.Is(m)
}

// UninstallEntries returns, in the order uninstall removes them, the entries
// of the install directory below roots that uninstall removes (AD-5, AD-14,
// AD-15): current, versions/ with each version directory, its binary and the
// release manifest and signature beside that, staged/ and the files in it, logs/ and the files in it, the directory of
// the control endpoint with the endpoint where it is in the install
// directory (run/ on macOS), wg.key, and last state.json and then
// device.json. antirollback.json, the lock files of install and of the
// daemon and the roots themselves are not in it: uninstall keeps them. The
// LaunchDaemon plist is removed by the service manager. It returns ErrRoots
// for roots that are not absolute and ErrNoCurrent on Windows, as
// InstallTable does.
func UninstallEntries(roots Roots) ([]UninstallEntry, error) {
	return uninstallEntries(runtime.GOOS, roots)
}

func uninstallEntries(goos string, roots Roots) ([]UninstallEntry, error) {
	files, err := stateFiles(goos, roots)
	if err != nil {
		return nil, err
	}
	if goos == "windows" {
		return nil, ErrNoCurrent
	}
	logs, _ := daemonLog(goos, roots)
	prog := func(name string) string { return path.Join(roots.Program, name) }
	anyFile := []UninstallContent{{Kind: KindFile}}
	out := []UninstallEntry{
		// current goes before versions/: a run cut short in between then
		// leaves no link to a missing version, which CheckInstall refuses
		// and which would stop the next uninstall and install alike.
		{Path: prog("current"), Kind: KindSymlink},
		{Path: prog(versionsDirName), Kind: KindDir, Contents: []UninstallContent{
			{Kind: KindDir, Contents: []UninstallContent{
				{Name: programName(goos), Kind: KindFile},
				{Name: manifestName, Kind: KindFile},
				{Name: signatureName, Kind: KindFile},
			}},
		}},
		{Path: prog(stagedDirName), Kind: KindDir, Contents: anyFile},
		{Path: path.Dir(logs.Path), Kind: KindDir, Contents: anyFile},
	}
	if endpoint := controlEndpoint(goos); endpoint != "" {
		if ep := path.Dir(endpoint); within(ep, roots.Data) || within(ep, roots.Program) {
			out = append(out, UninstallEntry{Path: ep, Kind: KindDir, Contents: []UninstallContent{
				{Name: path.Base(endpoint), Kind: KindSocket},
			}})
		}
	}
	for _, f := range []File{files.WGKey, files.State, files.Device} {
		out = append(out, UninstallEntry{Path: f.Path, Kind: KindFile})
	}
	return out, nil
}

// KeptFiles returns the files of the data root that uninstall keeps:
// antirollback.json, the lock of install and the lock of the daemon, which
// an InstanceLock never removes. It returns ErrRoots.
func KeptFiles(roots Roots) ([]string, error) { return keptFiles(runtime.GOOS, roots) }

func keptFiles(goos string, roots Roots) ([]string, error) {
	files, err := stateFiles(goos, roots)
	if err != nil {
		return nil, err
	}
	install, _ := installLockFile(goos, roots)
	daemon, _ := lockFile(goos, roots)
	return []string{files.AntiRollback.Path, install.Path, daemon.Path}, nil
}
