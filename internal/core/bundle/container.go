package bundle

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"hash/crc32"
	"io"
	"slices"
)

// Facts of the zip format that archive/zip does not export.
const (
	flagsEncrypted = 1<<0 | 1<<6 | 1<<13 // encryption, strong encryption, masked headers

	creatorUnix  = 3
	creatorMacOS = 19
	unixTypeMask = 0o170000
	unixTypeFile = 0o100000
	dosDirectory = 0x10
)

// checkOuter is layer 1: the digest file and the zip size.
func checkOuter(zipData, digest []byte) *Error {
	if len(zipData) > MaxZipSize {
		return invalidBundle(LayerOuterDigest, OuterZipName, "larger than the limit")
	}
	sum := sha256.Sum256(zipData)
	if !bytes.Equal(digest, []byte(hex.EncodeToString(sum[:])+"\n")) {
		return invalidBundle(LayerOuterDigest, OuterDigestName, "not the sha256 of the zip")
	}
	return nil
}

// readContainer is layer 2. It returns the inner files by name; their bytes
// are not shared with zipData. The central directory alone decides what the
// members are. open returns the decompressed content of a member.
func readContainer(zipData []byte, open func(*zip.File) (io.ReadCloser, error)) (map[string][]byte, *Error) {
	zr, err := zip.NewReader(bytes.NewReader(zipData), int64(len(zipData)))
	if err != nil {
		return nil, invalidBundle(LayerZip, OuterZipName, "not a readable zip")
	}
	names := InnerFileNames()
	seen := map[string]bool{}
	for _, f := range zr.File {
		if !slices.Contains(names, f.Name) {
			return nil, invalidBundle(LayerZip, OuterZipName, "an entry that is not an inner file")
		}
		if seen[f.Name] {
			return nil, invalidBundle(LayerZip, f.Name, "more than one entry")
		}
		seen[f.Name] = true
		if reason := checkEntry(&f.FileHeader); reason != "" {
			return nil, invalidBundle(LayerZip, f.Name, reason)
		}
	}
	for _, n := range names {
		if !seen[n] {
			return nil, invalidBundle(LayerZip, n, "missing")
		}
	}

	files := map[string][]byte{}
	remaining := MaxTotalSize
	for _, f := range zr.File {
		data, reason := readEntry(f, min(MaxFileSize, remaining), open)
		if reason != "" {
			return nil, invalidBundle(LayerZip, f.Name, reason)
		}
		remaining -= len(data)
		files[f.Name] = data
	}
	return files, nil
}

// checkEntry returns why an entry is not a plain file in a supported
// encoding, or "".
func checkEntry(h *zip.FileHeader) string {
	if h.Flags&flagsEncrypted != 0 {
		return "encrypted"
	}
	if h.Method != zip.Store && h.Method != zip.Deflate {
		return "unsupported compression method"
	}
	switch h.CreatorVersion >> 8 {
	case creatorUnix, creatorMacOS:
		if t := h.ExternalAttrs >> 16 & unixTypeMask; t != 0 && t != unixTypeFile {
			return "not a regular file"
		}
	default:
		if h.ExternalAttrs&dosDirectory != 0 {
			return "not a regular file"
		}
	}
	return ""
}

// readEntry reads one member to its end. It never asks for more than one
// byte past limit, whatever sizes the headers claim.
func readEntry(f *zip.File, limit int, open func(*zip.File) (io.ReadCloser, error)) (data []byte, reason string) {
	r, err := open(f)
	if err != nil {
		return nil, "cannot be decompressed"
	}
	defer r.Close()
	data, err = io.ReadAll(io.LimitReader(r, int64(limit)+1))
	switch {
	case err != nil:
		return nil, "cannot be decompressed"
	case len(data) > limit:
		return nil, "decompressed size over the limit"
	case crc32.ChecksumIEEE(data) != f.CRC32:
		// archive/zip skips this check when the recorded CRC is 0 and there
		// is no data descriptor.
		return nil, "CRC mismatch"
	}
	return data, ""
}
