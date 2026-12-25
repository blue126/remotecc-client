package cli

import (
	"os"
	"path"
	"strings"

	"github.com/blue126/remotecc-client/internal/buildinfo"
	"github.com/blue126/remotecc-client/internal/core/paths"
	"github.com/blue126/remotecc-client/internal/core/update"
)

// HandOver replaces this process with the installed program, the one that
// current points at, when this one is an older copy of it, such as the one
// on PATH after an update (AD-2). The installed program gets args (the
// arguments without the program name) and the environment as they are, and
// the standard streams; its exit code is that of the process. HandOver does
// not return then.
//
// It returns, having changed and written nothing, when this program is to
// run itself:
//
//   - the system has no Exec, or this is a development build;
//   - this program is in the install directory, by its path without symbolic
//     links. The installed program is, so it never hands over again, whatever
//     versions the two report;
//   - the install directory does not pass CheckInstall, whoever runs this, or
//     holds no current or no program there: sudo remotecc install can still
//     repair it;
//   - the installed version is not newer;
//   - the installed program cannot be executed.
func HandOver(args []string, deps Deps) {
	program, ok := newerInstalled(deps)
	if !ok {
		return
	}
	// os.Environ and not nil, which would be an empty environment: install
	// knows the employee by the SUDO_UID of sudo.
	_ = deps.Exec(program, append([]string{program}, args...), os.Environ())
}

// newerInstalled returns the installed program that HandOver executes, and
// whether there is one.
func newerInstalled(deps Deps) (string, bool) {
	// The version of a development build is lower than any release.
	if deps.Exec == nil || deps.PrivFS == nil || deps.Executable == nil || deps.Version == buildinfo.DevVersion {
		return "", false
	}
	self, err := deps.Executable()
	if err != nil || strings.HasPrefix(self, path.Clean(deps.Roots.Program)+"/") {
		return "", false
	}
	if err := paths.CheckInstall(deps.PrivFS, deps.Roots); err != nil {
		return "", false
	}
	// The name of the link does not depend on the version.
	link, _, err := paths.CurrentLink(deps.Roots, deps.Version)
	if err != nil {
		return "", false
	}
	target, err := deps.PrivFS.Readlink(link)
	if err != nil {
		return "", false
	}
	installed, ok := paths.LinkVersion(deps.Roots, target)
	if !ok {
		return "", false
	}
	if c, err := update.CompareVersions(deps.Version, installed); err != nil || c >= 0 {
		return "", false
	}
	program, err := paths.VersionBinary(deps.Roots, installed)
	if err != nil {
		return "", false
	}
	// CheckInstall passes a version directory without a program.
	if _, err := deps.PrivFS.Lstat(program); err != nil {
		return "", false
	}
	return program, true
}
