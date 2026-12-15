package install

import (
	"bytes"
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

// deliveryName matches the delivery archive the personal page saves
// (remotecc-device-bundle.zip) and, without .zip, the folder Safari unpacks
// it into, as a later copy is renamed: " (1)" by Chrome, "-1" by Safari,
// " 2" by Archive Utility.
var deliveryName = regexp.MustCompile(`^remotecc-device-bundle( \([0-9]+\)| [0-9]+|-[0-9]+)?(\.zip)?$`)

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

// locate finds the device bundle and reads it and its digest through ufs,
// which acts as the employee. With an explicit path only that path is used
// (a folder means the device-bundle.zip in it); otherwise the downloads
// directory of home must hold exactly one bundle (see findInDownloads).
// A failure is a result with the code of step 4 of the validation; the
// candidates found are in its field "candidates".
func locate(ufs port.UserFS, home, explicit string) (*located, *Result) {
	if explicit != "" {
		p := systemLinksResolved(explicit)
		if info, err := ufs.Lstat(p); err == nil && info.IsDir() {
			// An unpacked delivery archive: the bundle is in it.
			p = path.Join(p, bundle.OuterZipName)
		}
		return read(ufs, candidate{name: path.Base(p), path: p, archive: isArchive(path.Base(p))}, true)
	}
	dir, err := paths.DownloadsDir(home)
	if err != nil {
		return nil, &Result{Code: codes.RegisteredUserUnknown, Detail: "the home directory of the registered employee is not an absolute path"}
	}
	found, res := findInDownloads(ufs, dir)
	if res != nil {
		return nil, res
	}
	if len(found) == 1 {
		return read(ufs, found[0], false)
	}
	// Safari unpacks the archive next to itself: the archive and its folder
	// are one download when they hold the same bundle.
	folder, archive := found[0], found[1]
	if archive.folder {
		folder, archive = archive, folder
	}
	fromFolder, res := read(ufs, folder, false)
	if res != nil {
		return nil, res
	}
	fromArchive, res := read(ufs, archive, false)
	if res != nil {
		return nil, res
	}
	if !bytes.Equal(fromFolder.zip, fromArchive.zip) || !bytes.Equal(fromFolder.digest, fromArchive.digest) {
		names := []string{found[0].name, found[1].name}
		return nil, &Result{Code: codes.BundleAmbiguous, Fields: map[string]any{"candidates": names},
			Detail: fmt.Sprintf("2 different device bundles in %s: %s", dir, strings.Join(names, ", "))}
	}
	clear(fromArchive.zip)
	return fromFolder, nil
}

// candidate is one device bundle found: a zip with its digest beside it, or
// a delivery archive holding both.
type candidate struct {
	// name is what is shown: the path relative to the downloads directory.
	name    string
	path    string
	archive bool
	// folder is set for the bundle in a folder Safari unpacked; stem is
	// that folder's name.
	folder bool
	stem   string
}

// isArchive reports whether a file name is that of a delivery archive.
func isArchive(name string) bool {
	m := deliveryName.FindStringSubmatch(name)
	return m != nil && m[2] != ""
}

// read reads the bundle of c: the zip and its digest, or both out of the
// delivery archive.
func read(ufs port.UserFS, c candidate, explicit bool) (*located, *Result) {
	if !c.archive {
		found, res := readBundle(ufs, c.path, explicit)
		if found != nil {
			found.name = c.name
		}
		return found, res
	}
	data, res := readLimited(ufs, c.path, bundle.MaxDeliverySize, "delivery archive")
	if res != nil {
		if explicit && res.Code == codes.BundleNotFound {
			res.Detail = "no device bundle at " + c.path
		}
		return nil, res
	}
	zipData, digest, err := bundle.OpenDelivery(data)
	if err != nil {
		code := codes.BundleInvalid
		if be := (*bundle.Error)(nil); errors.As(err, &be) {
			code = be.Code
		}
		return nil, &Result{Code: code, Detail: fmt.Sprintf("the delivery archive %s: %v", c.path, err)}
	}
	return &located{name: c.name, zip: zipData, digest: digest}, nil
}

// findInDownloads returns the bundles in dir: zips with a bundle name,
// delivery archives, and the bundle in each folder unpacked from one. More
// than one is BUNDLE_AMBIGUOUS, except a delivery archive and the folder of
// the same stem, which locate compares.
func findInDownloads(ufs port.UserFS, dir string) ([]candidate, *Result) {
	entries, err := ufs.ReadDir(dir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, &Result{Code: codes.BundleNotFound, Fields: map[string]any{"candidates": []string{}},
			Detail: fmt.Sprintf("the downloads directory %s cannot be listed: %v", dir, err)}
	}
	found := []candidate{}
	for _, e := range entries {
		n := e.Name()
		switch {
		case bundleName.MatchString(n) && !e.IsDir():
			found = append(found, candidate{name: n, path: path.Join(dir, n)})
		case isArchive(n) && !e.IsDir():
			found = append(found, candidate{name: n, path: path.Join(dir, n), archive: true, stem: strings.TrimSuffix(n, zipSuffix)})
		case deliveryName.MatchString(n) && e.IsDir():
			// Only a folder that holds a bundle counts.
			p := path.Join(dir, n, bundle.OuterZipName)
			if _, err := ufs.Lstat(p); errors.Is(err, fs.ErrNotExist) {
				continue
			}
			found = append(found, candidate{name: n + "/" + bundle.OuterZipName, path: p, folder: true, stem: n})
		}
	}
	names := make([]string, len(found))
	for i, c := range found {
		names[i] = c.name
	}
	switch {
	case len(found) == 0:
		return nil, &Result{Code: codes.BundleNotFound, Fields: map[string]any{"candidates": names},
			Detail: "no device bundle (" + bundle.DeliveryArchiveName + " or " + bundle.OuterZipName + ") in " + dir}
	case len(found) == 1:
		return found, nil
	case len(found) == 2 && found[0].stem != "" && found[0].stem == found[1].stem && found[0].folder != found[1].folder:
		return found, nil
	}
	return nil, &Result{Code: codes.BundleAmbiguous, Fields: map[string]any{"candidates": names},
		Detail: fmt.Sprintf("%d device bundles in %s: %s", len(found), dir, strings.Join(names, ", "))}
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
