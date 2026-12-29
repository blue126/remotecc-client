package install

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
	"strings"

	"github.com/blue126/remotecc-client/internal/core/codes"
	"github.com/blue126/remotecc-client/internal/core/paths"
	"github.com/blue126/remotecc-client/internal/core/update"
)

// refusedNextStep is the next step of a release build that did not pass the
// check. That of the result code says to delete the program; but the one that
// runs may be the installed one, which an older copy handed over to and which
// the daemon runs.
const refusedNextStep = "Run the install command of step 1 of the README again; it downloads the program and its release manifest anew. " +
	"Do not delete anything in the install directory. If it fails again, give the output to your administrator."

// maxDevProgram is the most that is read of a development build, about ten
// times what one has.
const maxDevProgram = 128 << 20

// ownFiles are the bytes of the running program that prepare writes into the
// install directory. They were read once: what happens to the files
// afterwards does not matter.
type ownFiles struct {
	program []byte
	// manifest and signature are the release manifest that the program was
	// checked against. A development build has none.
	manifest, signature []byte
}

// readProgram is step 3b. A release build is checked against the release
// manifest beside it, whose signature has to be by the release key that is
// built in: see verifyOwn. A development build has nothing to be checked
// against; it gets a warning when unsafeProgram has a reason for one.
func (p *plan) readProgram(deps Deps) *Result {
	if !p.devBuild {
		own, err := verifyOwn(deps)
		if err != nil {
			res := p.fail(codes.BinarySignatureInvalid, "the program did not pass the release signature check: "+err.Error())
			res.NextStep = refusedNextStep
			return res
		}
		p.own = own
		return nil
	}
	if why := unsafeProgram(deps); why != "" {
		p.warnings = append(p.warnings, "Warning: this development build runs from a place other accounts can change ("+why+"); it cannot be checked before it is copied.")
	}
	program, err := deps.PrivFS.ReadRegular(deps.Executable, maxDevProgram)
	if err != nil {
		return p.fail(codes.InternalError, "cannot read the running program: "+err.Error())
	}
	p.own = ownFiles{program: program}
	return nil
}

// verifyOwn reads the release manifest and the signature beside the running
// program, and the program, each once, and returns them when everything
// matches (see update.VerifyProgram): the version has to be the one built
// into this program, so that an older pair of program and manifest, both
// signed, cannot take their places. The expiry of the manifest does not
// matter here.
//
// The files may be where the employee can change them. So nothing but a
// regular file is read, and no more of it than the limits allow.
//
// The program that runs does the check. It finds files that are damaged, do
// not belong together or were swapped after the start; a program that was
// replaced as a whole does not check anything.
func verifyOwn(deps Deps) (ownFiles, error) {
	manifestFile, signatureFile := paths.ReleaseFiles(deps.Executable)
	read := func(what, path string, limit int64) ([]byte, error) {
		data, err := deps.PrivFS.ReadRegular(path, limit)
		if errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("%s is missing: %s", what, path)
		}
		if err != nil {
			return nil, fmt.Errorf("%s cannot be used: %w", what, err)
		}
		return data, nil
	}
	manifest, err := read("the release manifest", manifestFile.Path, update.MaxManifestSize)
	if err != nil {
		return ownFiles{}, err
	}
	signature, err := read("the signature of the release manifest", signatureFile.Path, update.MaxSignatureSize)
	if err != nil {
		return ownFiles{}, err
	}
	program, err := update.VerifyProgram(deps.UpdateKeys, manifest, signature, deps.Version, deps.OS, deps.Arch,
		func(limit int64) ([]byte, error) { return read("the program", deps.Executable, limit) })
	if err != nil {
		return ownFiles{}, err
	}
	return ownFiles{program: program, manifest: manifest, signature: signature}, nil
}

// unsafeProgram returns why another account could change the program of a
// development build between its start and the moment readProgram reads it, or
// "" when it and every directory above it belong to root and only root can
// write them.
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
			return "" // nothing to swap: readProgram reports that it cannot read it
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
