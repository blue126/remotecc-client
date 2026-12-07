package install

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
	"strings"

	"github.com/blue126/remotecc-client/internal/core/codes"
)

// unsafeProgram returns why another account could change the running
// program between its start and the moment prepare reads it to copy it into
// the install directory, or "" when it and every directory above it belong
// to root and only root can write them.
//
// prepare reads the program by path, so a program run from a place another
// account controls could be swapped before the copy, and the LaunchDaemon
// would then run that account's bytes as root. Until a release build checks
// its own signature before the copy (Story 4.6), the location is the guard.
func unsafeProgram(deps Deps) string {
	exe := path.Clean(deps.Executable)
	if !strings.HasPrefix(exe, "/") {
		return exe + " is not an absolute path"
	}
	walked := "/"
	for _, part := range append([]string{""}, strings.Split(strings.TrimPrefix(exe, "/"), "/")...) {
		walked = path.Join(walked, part)
		info, err := deps.PrivFS.Lstat(walked)
		if errors.Is(err, fs.ErrNotExist) {
			return "" // nothing to swap: prepare reports that it cannot read it
		}
		if err != nil {
			return fmt.Sprintf("%s cannot be described: %v", walked, err)
		}
		if info.Mode()&fs.ModeSymlink != 0 {
			return walked + " is a symbolic link"
		}
		uid, _, err := deps.PrivFS.Owner(walked)
		if err != nil {
			return fmt.Sprintf("%s cannot be described: %v", walked, err)
		}
		if uid != 0 {
			return fmt.Sprintf("%s is owned by uid %d, not by root", walked, uid)
		}
		// A sticky directory still lets others add entries, but not replace
		// what root owns in it.
		if perm := info.Mode().Perm(); perm&0o022 != 0 && info.Mode()&fs.ModeSticky == 0 {
			return fmt.Sprintf("%s can be written by other accounts (mode %v)", walked, perm)
		}
	}
	return ""
}

// checkProgram applies unsafeProgram: a release build refuses, a development
// build, which is never for real use, only warns.
func checkProgram(deps Deps, p *plan) *Result {
	why := unsafeProgram(deps)
	if why == "" {
		return nil
	}
	if p.devBuild {
		p.warnings = append(p.warnings, warning{
			note: "警告：这个开发构建从其他账号可以改动的位置运行，复制前无法确认它未被替换。",
			log:  "warning: this development build runs from a place other accounts can change (" + why + "); it cannot be checked before it is copied",
		})
		return nil
	}
	return p.fail(codes.BinarySignatureInvalid, "install cannot yet check its own signature (Story 4.6), so it runs only from a place that root alone can change: "+why+"; copy remotecc to a root-owned directory such as /usr/local/libexec and run it from there")
}
