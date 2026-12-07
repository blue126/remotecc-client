package install

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"strings"

	"github.com/blue126/remotecc-client/internal/core/bundle"
	"github.com/blue126/remotecc-client/internal/core/codes"
	"github.com/blue126/remotecc-client/internal/core/paths"
	"github.com/blue126/remotecc-client/internal/port"
)

// bundleName matches the name of a device bundle as it is delivered, and as
// a browser renames a second download of it: device-bundle.zip,
// device-bundle (1).zip. The digest has the same stem with .sha256.
var bundleName = regexp.MustCompile(`^device-bundle( \([0-9]+\))?\.zip$`)

const (
	zipSuffix    = ".zip"
	digestSuffix = ".sha256"
	// maxDigestSize bounds what is read of the digest file: the contract
	// fixes it at 65 bytes, and a longer one fails anyway.
	maxDigestSize = 4096
)

// located is the device bundle that install found, read once into memory.
type located struct {
	// name is the file name of the zip, without its directory.
	name string
	zip  []byte
	// digest is the content of the .sha256 file.
	digest []byte
}

// digestPath returns the digest file that belongs to the zip at p: the same
// stem with .sha256, or p with .sha256 when it does not end in .zip.
func digestPath(p string) string { return strings.TrimSuffix(p, zipSuffix) + digestSuffix }

// locate finds the device bundle and reads it and its digest through ufs,
// which acts as the employee. With an explicit path only that path is used;
// otherwise the downloads directory of home must hold exactly one bundle.
// A failure is a result with the code of step 4 of the validation; the
// candidates found are in its field "candidates".
// systemLinks are the symbolic links macOS keeps at the root for
// directories in /private. UserFS refuses every link in a path, so a bundle
// under /tmp would fail as "passes through a symbolic link".
var systemLinks = []string{"/tmp", "/var", "/etc"}

// systemLinksResolved rewrites a path under one of systemLinks to its
// /private target. Only these fixed, root-owned links are resolved: any
// other link stays and UserFS refuses it, since following a link the
// employee controls as root is what UserFS exists to prevent.
func systemLinksResolved(p string) string {
	for _, l := range systemLinks {
		if p == l || strings.HasPrefix(p, l+"/") {
			return "/private" + p
		}
	}
	return p
}

func locate(ufs port.UserFS, home, explicit string) (*located, *Result) {
	zipPath := systemLinksResolved(explicit)
	if zipPath == "" {
		dir, err := paths.DownloadsDir(home)
		if err != nil {
			return nil, &Result{Code: codes.RegisteredUserUnknown, Detail: "the home directory of the registered employee is not an absolute path"}
		}
		var found *Result
		zipPath, found = findInDownloads(ufs, dir)
		if found != nil {
			return nil, found
		}
	}
	return readBundle(ufs, zipPath, explicit != "")
}

// findInDownloads returns the one bundle in dir.
func findInDownloads(ufs port.UserFS, dir string) (string, *Result) {
	entries, err := ufs.ReadDir(dir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return "", &Result{Code: codes.BundleNotFound, Fields: map[string]any{"candidates": []string{}},
			Detail: fmt.Sprintf("the downloads directory %s cannot be listed: %v", dir, err)}
	}
	candidates := []string{}
	for _, e := range entries {
		if bundleName.MatchString(e.Name()) && !e.IsDir() {
			candidates = append(candidates, e.Name())
		}
	}
	switch len(candidates) {
	case 0:
		return "", &Result{Code: codes.BundleNotFound, Fields: map[string]any{"candidates": candidates},
			Detail: "no device-bundle.zip in " + dir}
	case 1:
		return path.Join(dir, candidates[0]), nil
	}
	return "", &Result{Code: codes.BundleAmbiguous, Fields: map[string]any{"candidates": candidates},
		Detail: fmt.Sprintf("%d device bundles in %s: %s", len(candidates), dir, strings.Join(candidates, ", "))}
}

// readBundle reads the zip at zipPath and its digest, each once, after
// checking that each is a regular file within its limit.
func readBundle(ufs port.UserFS, zipPath string, explicit bool) (*located, *Result) {
	name := path.Base(zipPath)
	zipData, res := readLimited(ufs, zipPath, bundle.MaxZipSize, "device bundle")
	if res != nil {
		if explicit && res.Code == codes.BundleNotFound {
			res.Detail = "no device bundle at " + zipPath
		}
		return nil, res
	}
	digest, res := readLimited(ufs, digestPath(zipPath), maxDigestSize, "digest file")
	if res != nil {
		// Without its digest the outer layer of the bundle fails.
		res.Code = codes.BundleInvalid
		return nil, res
	}
	return &located{name: name, zip: zipData, digest: digest}, nil
}

// readLimited reads the regular file at p of at most limit bytes. A missing
// file is BUNDLE_NOT_FOUND, anything else that is wrong BUNDLE_INVALID.
func readLimited(ufs port.UserFS, p string, limit int, what string) ([]byte, *Result) {
	invalid := func(why string) *Result {
		return &Result{Code: codes.BundleInvalid, Detail: fmt.Sprintf("the %s %s %s", what, p, why)}
	}
	info, err := ufs.Lstat(p)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, &Result{Code: codes.BundleNotFound, Detail: fmt.Sprintf("the %s %s does not exist", what, p)}
	case errors.Is(err, port.ErrSymlink):
		return nil, invalid("is or passes through a symbolic link")
	case err != nil:
		return nil, invalid(fmt.Sprintf("cannot be read: %v", err))
	case !info.Mode().IsRegular():
		return nil, invalid("is not a regular file")
	case info.Size() > int64(limit):
		return nil, invalid(fmt.Sprintf("is larger than %d bytes", limit))
	}
	data, err := ufs.ReadFile(p)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, &Result{Code: codes.BundleNotFound, Detail: fmt.Sprintf("the %s %s does not exist", what, p)}
	case err != nil:
		return nil, invalid(fmt.Sprintf("cannot be read: %v", err))
	case len(data) > limit:
		// Replaced by a larger file since Lstat.
		return nil, invalid(fmt.Sprintf("is larger than %d bytes", limit))
	}
	return data, nil
}
