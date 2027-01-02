package paths

import (
	"errors"
	"io/fs"
	"path"
	"runtime"
	"strings"
	"time"
)

// ErrName reports a version, device ID or account directory that cannot be
// a single path component: empty, "." or "..", or holding a separator or a
// NUL byte.
var ErrName = errors.New("paths: not a single path component")

// versionsDirName is the directory of the program root that holds one
// directory per installed version (AD-8).
const versionsDirName = "versions"

// ProgramDirMode is the mode of versions/ and of each version directory in
// it: every account may run the program, only root may change it.
const ProgramDirMode = programDirMode

// ProgramMode is the mode of the binary in a version directory.
const ProgramMode = programDirMode

// VersionsDir returns versions/ in the program root, or ErrRoots.
func VersionsDir(roots Roots) (string, error) { return versionsDir(runtime.GOOS, roots) }

func versionsDir(goos string, roots Roots) (string, error) {
	if !isAbs(goos, roots.Program) || !isAbs(goos, roots.Data) {
		return "", ErrRoots
	}
	return join(goos, roots.Program, versionsDirName), nil
}

// VersionDir returns the directory of version in versions/. It returns
// ErrRoots for roots that are not absolute and ErrName for a version that is
// not a single path component; the caller has checked that it is a semver.
func VersionDir(roots Roots, version string) (string, error) {
	return versionDir(runtime.GOOS, roots, version)
}

func versionDir(goos string, roots Roots, version string) (string, error) {
	dir, err := versionsDir(goos, roots)
	if err != nil {
		return "", err
	}
	if !component(version) {
		return "", ErrName
	}
	return join(goos, dir, version), nil
}

// VersionBinary returns the program in the directory of version, the file
// current/remotecc resolves to when current points at that version.
func VersionBinary(roots Roots, version string) (string, error) {
	return versionBinary(runtime.GOOS, roots, version)
}

func versionBinary(goos string, roots Roots, version string) (string, error) {
	dir, err := versionDir(goos, roots, version)
	if err != nil {
		return "", err
	}
	return join(goos, dir, programName(goos)), nil
}

// Names of the release manifest and its signature, wherever a program has
// them beside it. core/update has the same names for the release assets.
const (
	manifestName  = "remotecc-release.json"
	signatureName = manifestName + ".minisig"
)

// releaseFileMode is the mode of both, which are public.
const releaseFileMode fs.FileMode = 0o644

// ReleaseFiles returns where the release manifest of the program at the path
// program and its signature are: beside it, whether that is a version
// directory, staged/ or the directory install.sh puts it in.
func ReleaseFiles(program string) (manifest, signature File) {
	return releaseFiles(runtime.GOOS, program)
}

func releaseFiles(goos, program string) (manifest, signature File) {
	seps := "/"
	if goos == "windows" {
		seps = `\/`
	}
	dir := program[:strings.LastIndexAny(program, seps)+1]
	return File{Path: dir + manifestName, Mode: releaseFileMode}, File{Path: dir + signatureName, Mode: releaseFileMode}
}

// programName is the file name of the program.
func programName(goos string) string {
	if goos == "windows" {
		return "remotecc.exe"
	}
	return "remotecc"
}

// stagedDirName is the directory of the program root that holds the update
// that waits to be installed (AD-8).
const stagedDirName = "staged"

// StagedDirMode is the mode of staged/.
const StagedDirMode = programDirMode

// StagedSet is staged/ and the three files in it: the program of an update,
// and its release manifest with the signature, as they were downloaded. It
// holds nothing else.
type StagedSet struct {
	Dir string
	// Program is the program, with the name that it has once installed.
	Program File
	// Manifest is remotecc-release.json.
	Manifest File
	// Signature is remotecc-release.json.minisig.
	Signature File
}

// Staged returns staged/ in the program root and its files, or ErrRoots.
func Staged(roots Roots) (StagedSet, error) { return staged(runtime.GOOS, roots) }

func staged(goos string, roots Roots) (StagedSet, error) {
	if !isAbs(goos, roots.Program) || !isAbs(goos, roots.Data) {
		return StagedSet{}, ErrRoots
	}
	dir := join(goos, roots.Program, stagedDirName)
	program := File{Path: join(goos, dir, programName(goos)), Mode: ProgramMode}
	manifest, signature := releaseFiles(goos, program.Path)
	return StagedSet{Dir: dir, Program: program, Manifest: manifest, Signature: signature}, nil
}

// Entry returns the path of the entry of staged/ called name, one of those
// that reading the directory gave.
func (s StagedSet) Entry(name string) string { return EntryOf(s.Dir, name) }

// EntryOf returns the path of the entry of dir called name, one of those that
// reading the directory gave.
func EntryOf(dir, name string) string { return join(runtime.GOOS, dir, name) }

// The names of the temporary files that port.PrivFS writes before it renames
// them, in the directory of the file: .<name>.tmp-<16 lower-case hex digits>.
// A crash leaves them behind.
const (
	tempInfix  = ".tmp-"
	tempDigits = 16
)

// IsTemp reports whether name is that of such a temporary file.
func IsTemp(name string) bool {
	rest, hidden := strings.CutPrefix(name, ".")
	i := len(rest) - tempDigits - len(tempInfix)
	return hidden && i > 0 && strings.HasPrefix(rest[i:], tempInfix) &&
		strings.Trim(rest[i+len(tempInfix):], "0123456789abcdef") == ""
}

// CurrentLink returns the current symbolic link of the program root and the
// target it gets for version: relative to the program root, so that the link
// stays valid wherever the root is mounted. It returns ErrRoots, ErrName, or
// ErrNoCurrent on Windows, whose service points at a version directly.
func CurrentLink(roots Roots, version string) (link, target string, err error) {
	return currentLink(runtime.GOOS, roots, version)
}

func currentLink(goos string, roots Roots, version string) (string, string, error) {
	if _, err := versionDir(goos, roots, version); err != nil {
		return "", "", err
	}
	if goos == "windows" {
		return "", "", ErrNoCurrent
	}
	return path.Join(roots.Program, "current"), versionsDirName + "/" + version, nil
}

// LinkVersion returns the version a target of current names, as Readlink
// gives it, and whether it names a directory directly in versions/ at all.
func LinkVersion(roots Roots, target string) (string, bool) {
	resolved := target
	if !strings.HasPrefix(resolved, "/") {
		resolved = path.Join(roots.Program, resolved)
	}
	resolved = path.Clean(resolved)
	versions := path.Join(roots.Program, versionsDirName)
	if path.Dir(resolved) != versions || !component(path.Base(resolved)) {
		return "", false
	}
	return path.Base(resolved), true
}

// InstallLockFile returns the lock that install and uninstall hold on the
// data root while they change it, so that they exclude each other, or
// ErrRoots. Its content is never read.
func InstallLockFile(roots Roots) (File, error) { return installLockFile(runtime.GOOS, roots) }

func installLockFile(goos string, roots Roots) (File, error) {
	if !isAbs(goos, roots.Program) || !isAbs(goos, roots.Data) {
		return File{}, ErrRoots
	}
	return dataFile(goos, roots, "install.lock"), nil
}

// The places of the employee state directory below the home directory.
const (
	// stateParentDirName holds the employee state directories.
	stateParentDirName = ".remotecc"
	// workspaceDirName and earlierAppDirName held them before: the
	// directory of the bootstrap script, and the client's own in it.
	workspaceDirName  = "EmployeeWorkspace"
	earlierAppDirName = "remotecc"
	downloadsDirName  = "Downloads"
)

// EmployeeStateDir returns the employee state directory of a device below
// the home directory of the registered employee: <home>/.remotecc/<deviceID>.
// install computes it once and records it in state.json (AD-6); every other
// role reads that record. It returns ErrRoots for a home that is not
// absolute and ErrName for a device ID that is not a single path component.
func EmployeeStateDir(home, deviceID string) (string, error) {
	return employeeStateDir(runtime.GOOS, home, deviceID)
}

func employeeStateDir(goos, home, deviceID string) (string, error) {
	return deviceDirBelow(goos, home, deviceID, stateParentDirName)
}

// EarlierEmployeeStateDir returns where earlier versions of the client had
// the employee state directory of a device:
// <home>/EmployeeWorkspace/remotecc/<deviceID>. A device installed then
// keeps it, as state.json records it, until install runs again and moves it
// to EmployeeStateDir; install and uninstall look for it. It is not the
// legacy state directory of the bootstrap script (see LegacyDeviceDir). It
// returns ErrRoots or ErrName.
func EarlierEmployeeStateDir(home, deviceID string) (string, error) {
	return earlierEmployeeStateDir(runtime.GOOS, home, deviceID)
}

func earlierEmployeeStateDir(goos, home, deviceID string) (string, error) {
	return deviceDirBelow(goos, home, deviceID, workspaceDirName, earlierAppDirName)
}

// deviceDirBelow returns <home>/<names...>/<deviceID>.
func deviceDirBelow(goos, home, deviceID string, names ...string) (string, error) {
	if !isAbs(goos, home) {
		return "", ErrRoots
	}
	if !component(deviceID) {
		return "", ErrName
	}
	return join(goos, join(goos, home, names...), deviceID), nil
}

// EmployeeStateParents returns the directories from the home directory down
// to the parent of the employee state directory of a device, in that order:
// <home>, <home>/.remotecc.
func EmployeeStateParents(home string) ([]string, error) {
	return employeeStateParents(runtime.GOOS, home)
}

func employeeStateParents(goos, home string) ([]string, error) {
	return chainBelow(goos, home, stateParentDirName)
}

// EarlierEmployeeStateParents is EmployeeStateParents for
// EarlierEmployeeStateDir: <home>, <home>/EmployeeWorkspace,
// <home>/EmployeeWorkspace/remotecc.
func EarlierEmployeeStateParents(home string) ([]string, error) {
	return earlierEmployeeStateParents(runtime.GOOS, home)
}

func earlierEmployeeStateParents(goos, home string) ([]string, error) {
	return chainBelow(goos, home, workspaceDirName, earlierAppDirName)
}

// chainBelow returns home and each directory from it down to
// <home>/<names...>.
func chainBelow(goos, home string, names ...string) ([]string, error) {
	if !isAbs(goos, home) {
		return nil, ErrRoots
	}
	dirs := []string{clean(goos, home)}
	for _, n := range names {
		dirs = append(dirs, join(goos, dirs[len(dirs)-1], n))
	}
	return dirs, nil
}

// The legacy state directory of the bootstrap script, below the home
// directory: <home>/EmployeeWorkspace/devices/oci-hub/<deviceID>, with the
// marker of the script in the root above the device directories. Only the
// default root is known; a root the employee chose then is not.
const (
	legacyDevicesDirName = "devices"
	legacyProfileDirName = "oci-hub"
	legacyMarkerName     = ".workspace-onboarding"
	legacyManifestName   = "manifest.json"
	legacyArchiveDirName = ".archive"
	// legacyArchiveTime is the time in the name of an archive, as the
	// bootstrap script writes it with date +%Y%m%d-%H%M%S.
	legacyArchiveTime = "20060102-150405"
)

// LegacyStateRoot returns the root of the legacy state directories of the
// bootstrap script: <home>/EmployeeWorkspace/devices/oci-hub. It is read
// only, as the employee, to confirm that a running legacy tunnel is this
// device's (AD-6). It returns ErrRoots for a home that is not absolute.
func LegacyStateRoot(home string) (string, error) { return legacyStateRoot(runtime.GOOS, home) }

func legacyStateRoot(goos, home string) (string, error) {
	if !isAbs(goos, home) {
		return "", ErrRoots
	}
	return join(goos, home, workspaceDirName, legacyDevicesDirName, legacyProfileDirName), nil
}

// LegacyMarker returns the marker the bootstrap script left in the legacy
// state root: <root>/.workspace-onboarding.
func LegacyMarker(home string) (string, error) { return legacyMarker(runtime.GOOS, home) }

func legacyMarker(goos, home string) (string, error) {
	root, err := legacyStateRoot(goos, home)
	if err != nil {
		return "", err
	}
	return join(goos, root, legacyMarkerName), nil
}

// LegacyDeviceDir returns the legacy state directory of a device:
// <root>/<deviceID>. It returns ErrRoots or ErrName.
func LegacyDeviceDir(home, deviceID string) (string, error) {
	return legacyDeviceDir(runtime.GOOS, home, deviceID)
}

func legacyDeviceDir(goos, home, deviceID string) (string, error) {
	root, err := legacyStateRoot(goos, home)
	if err != nil {
		return "", err
	}
	if !component(deviceID) {
		return "", ErrName
	}
	return join(goos, root, deviceID), nil
}

// LegacyManifest returns the manifest.json of the bundle the bootstrap
// script installed for a device: <root>/<deviceID>/manifest.json. It
// returns ErrRoots or ErrName.
func LegacyManifest(home, deviceID string) (string, error) {
	return legacyManifest(runtime.GOOS, home, deviceID)
}

func legacyManifest(goos, home, deviceID string) (string, error) {
	dir, err := legacyDeviceDir(goos, home, deviceID)
	if err != nil {
		return "", err
	}
	return join(goos, dir, legacyManifestName), nil
}

// LegacyConf returns the wg-quick configuration that the bootstrap script
// kept for a device: <root>/<deviceID>/<tunnelName>.conf. It is read only,
// as the employee, to restore the legacy tunnel when a migration fails. It
// returns ErrRoots, or ErrName for a device ID or a tunnel name that is not
// a single path component.
func LegacyConf(home, deviceID, tunnelName string) (string, error) {
	return legacyConf(runtime.GOOS, home, deviceID, tunnelName)
}

func legacyConf(goos, home, deviceID, tunnelName string) (string, error) {
	dir, err := legacyDeviceDir(goos, home, deviceID)
	if err != nil {
		return "", err
	}
	if !component(tunnelName) || !component(tunnelName+".conf") {
		return "", ErrName
	}
	return join(goos, dir, tunnelName+".conf"), nil
}

// LegacyArchiveDir returns the directory the bootstrap script, and install
// after a migration, move the legacy state directories of earlier bundles
// to: <root>/.archive. It returns ErrRoots.
func LegacyArchiveDir(home string) (string, error) { return legacyArchiveDir(runtime.GOOS, home) }

func legacyArchiveDir(goos, home string) (string, error) {
	root, err := legacyStateRoot(goos, home)
	if err != nil {
		return "", err
	}
	return join(goos, root, legacyArchiveDirName), nil
}

// LegacyArchiveTarget returns where the legacy state directory of a device
// is archived at t: <root>/.archive/<deviceID>-<YYYYMMDD-HHMMSS>, the time
// in UTC. It returns ErrRoots or ErrName.
func LegacyArchiveTarget(home, deviceID string, t time.Time) (string, error) {
	return legacyArchiveTarget(runtime.GOOS, home, deviceID, t)
}

func legacyArchiveTarget(goos, home, deviceID string, t time.Time) (string, error) {
	dir, err := legacyArchiveDir(goos, home)
	if err != nil {
		return "", err
	}
	if !component(deviceID) {
		return "", ErrName
	}
	return join(goos, dir, deviceID+"-"+t.UTC().Format(legacyArchiveTime)), nil
}

// IsLegacyArchiveOf reports whether name, an entry of the archive
// directory, is an archive of deviceID: exactly <deviceID>-<8 digits>-<6
// digits>, so that the archives of "alice" do not take in those of
// "alice-mac". The time is not checked further: the bootstrap script wrote
// local time.
func IsLegacyArchiveOf(name, deviceID string) bool {
	if !component(deviceID) {
		return false
	}
	rest, ok := strings.CutPrefix(name, deviceID+"-")
	if !ok || len(rest) != len(legacyArchiveTime) {
		return false
	}
	for i, r := range rest {
		if i == 8 {
			if r != '-' {
				return false
			}
		} else if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// Modes of the files of the employee.
const (
	// EmployeeStateDirMode is the mode of the employee state directory.
	EmployeeStateDirMode fs.FileMode = 0o700
	// EmployeeFileMode is the mode of each file in it and of a new
	// ~/.ssh/config.
	EmployeeFileMode fs.FileMode = 0o600
	// SSHDirMode is the mode of ~/.ssh when install creates it.
	SSHDirMode fs.FileMode = 0o700
)

// EmployeeFileSet is the files of the employee state directory.
type EmployeeFileSet struct {
	// ClientKey is the ssh private key, client-key of the device bundle.
	ClientKey string
	// KnownHosts is known_hosts of the device bundle.
	KnownHosts string
	// SSHConfig is the ssh_config of the device, which ~/.ssh/config
	// includes.
	SSHConfig string
}

// EmployeeFiles returns the files in the employee state directory
// stateDir, or ErrRoots when stateDir is not absolute.
func EmployeeFiles(stateDir string) (EmployeeFileSet, error) {
	return employeeFiles(runtime.GOOS, stateDir)
}

func employeeFiles(goos, stateDir string) (EmployeeFileSet, error) {
	if !isAbs(goos, stateDir) {
		return EmployeeFileSet{}, ErrRoots
	}
	d := clean(goos, stateDir)
	return EmployeeFileSet{
		ClientKey:  join(goos, d, "client-key"),
		KnownHosts: join(goos, d, "known_hosts"),
		SSHConfig:  join(goos, d, "ssh_config"),
	}, nil
}

// SSHConfig returns ~/.ssh/config of the home directory, or ErrRoots for a
// home that is not absolute.
func SSHConfig(home string) (string, error) { return sshConfig(runtime.GOOS, home) }

func sshConfig(goos, home string) (string, error) {
	if !isAbs(goos, home) {
		return "", ErrRoots
	}
	return join(goos, clean(goos, home), ".ssh", "config"), nil
}

// DownloadsDir returns the downloads directory below the home directory,
// where install looks for the device bundle when it is given no path, or
// ErrRoots for a home that is not absolute.
func DownloadsDir(home string) (string, error) { return downloadsDir(runtime.GOOS, home) }

func downloadsDir(goos, home string) (string, error) {
	if !isAbs(goos, home) {
		return "", ErrRoots
	}
	return join(goos, home, downloadsDirName), nil
}

// component reports whether s is one path component on every system.
func component(s string) bool {
	return s != "" && s != "." && s != ".." && !strings.ContainsAny(s, "/\\\x00")
}

// clean is path.Clean, or for Windows the path without trailing separators.
func clean(goos, p string) string {
	if goos == "windows" {
		if t := strings.TrimRight(p, `\/`); len(t) > 2 {
			return t
		}
		return p
	}
	return path.Clean(p)
}

// join joins an absolute base with names in the form of goos.
func join(goos, base string, names ...string) string {
	if goos == "windows" {
		return strings.TrimRight(base, `\/`) + `\` + strings.Join(names, `\`)
	}
	return path.Join(append([]string{base}, names...)...)
}

// employeeArchiveDirName is the directory beside the employee state
// directories where install and uninstall archive them.
const employeeArchiveDirName = ".archive"

// EmployeeArchiveDir returns where the employee state directory stateDir is
// archived: .archive beside it, so that each location has its own. It
// returns ErrRoots for a stateDir that is not absolute and ErrName for one
// without a name, such as /.
func EmployeeArchiveDir(stateDir string) (string, error) {
	return employeeArchiveDir(runtime.GOOS, stateDir)
}

func employeeArchiveDir(goos, stateDir string) (string, error) {
	parent, _, err := splitDir(goos, stateDir)
	if err != nil {
		return "", err
	}
	return join(goos, parent, employeeArchiveDirName), nil
}

// EmployeeArchiveTarget returns where the employee state directory stateDir,
// named by its device, is archived at t:
// <archive dir>/<deviceID>-<YYYYMMDD-HHMMSS>, the time in UTC. It returns
// ErrRoots or ErrName.
func EmployeeArchiveTarget(stateDir string, t time.Time) (string, error) {
	return employeeArchiveTarget(runtime.GOOS, stateDir, t)
}

func employeeArchiveTarget(goos, stateDir string, t time.Time) (string, error) {
	parent, deviceID, err := splitDir(goos, stateDir)
	if err != nil {
		return "", err
	}
	return join(goos, parent, employeeArchiveDirName, deviceID+"-"+t.UTC().Format(legacyArchiveTime)), nil
}

// splitDir splits the absolute path dir into its parent and its name.
func splitDir(goos, dir string) (parent, name string, err error) {
	if !isAbs(goos, dir) {
		return "", "", ErrRoots
	}
	d := clean(goos, dir)
	seps := "/"
	if goos == "windows" {
		seps = `\/`
	}
	i := strings.LastIndexAny(d, seps)
	if parent, name = d[:i+1], d[i+1:]; !component(name) {
		return "", "", ErrName
	}
	return parent, name, nil
}
