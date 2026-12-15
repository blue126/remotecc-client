package bundle

import (
	"archive/zip"
	"bytes"
	"io"
)

// The delivery archive is what the personal page saves: one zip holding the
// two outer files and a README, so that a browser makes one download. Safari
// unpacks it into a folder of the same stem; the client reads either.
const (
	DeliveryArchiveName = "remotecc-device-bundle.zip"
	DeliveryReadmeName  = "README.md"
	// MaxDeliverySize bounds the archive: the bundle zip, its digest and a
	// short README, with room for the archive's own headers.
	MaxDeliverySize = MaxZipSize + 32<<10
	// maxDeliveryDigest bounds what is read of the digest entry; layer 1
	// then requires exactly 65 bytes.
	maxDeliveryDigest = 4096
)

// OpenDelivery takes the contents of device-bundle.zip and
// device-bundle.sha256 out of a delivery archive. The archive holds each of
// the two once, may hold README.md (which is not read), and nothing else;
// every entry is a plain file, stored or deflated, read only up to its
// limit. Whatever is wrong is an *Error with BUNDLE_INVALID at the outer
// layer; the two files returned still go through every layer of Open.
func OpenDelivery(archive []byte) (zipData, digest []byte, err error) {
	bad := func(where, reason string) ([]byte, []byte, error) {
		return nil, nil, invalidBundle(LayerOuterDigest, where, reason)
	}
	if len(archive) > MaxDeliverySize {
		return bad(DeliveryArchiveName, "larger than the limit")
	}
	zr, zerr := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
	if zerr != nil {
		return bad(DeliveryArchiveName, "not a readable zip")
	}
	limits := map[string]int{OuterZipName: MaxZipSize, OuterDigestName: maxDeliveryDigest}
	entries := map[string]*zip.File{}
	for _, f := range zr.File {
		if _, wanted := limits[f.Name]; !wanted && f.Name != DeliveryReadmeName {
			return bad(DeliveryArchiveName, "an entry that is not a delivered file")
		}
		if entries[f.Name] != nil {
			return bad(f.Name, "more than one entry")
		}
		entries[f.Name] = f
		if reason := checkEntry(&f.FileHeader); reason != "" {
			return bad(f.Name, reason)
		}
	}
	open := func(f *zip.File) (io.ReadCloser, error) { return f.Open() }
	out := map[string][]byte{}
	for _, name := range []string{OuterZipName, OuterDigestName} {
		f := entries[name]
		if f == nil {
			return bad(name, "missing")
		}
		data, reason := readEntry(f, limits[name], open)
		if reason != "" {
			return bad(name, reason)
		}
		out[name] = data
	}
	return out[OuterZipName], out[OuterDigestName], nil
}
