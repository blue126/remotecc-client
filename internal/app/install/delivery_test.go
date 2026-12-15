package install

import (
	"archive/zip"
	"bytes"
	"strings"
	"testing"

	"github.com/blue126/remotecc-client/internal/core/codes"
)

// archiveOf builds a delivery archive of the vector, as the personal page
// serves it; extra adds entries after the two delivered files.
func archiveOf(t *testing.T, vector string, drop string, extra map[string]string) []byte {
	t.Helper()
	zipData, digest := readVector(t, vector)
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	put := func(name string, data []byte) {
		f, err := w.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Deflate})
		must(t, err)
		_, err = f.Write(data)
		must(t, err)
	}
	for _, f := range []struct {
		name string
		data []byte
	}{{"device-bundle.zip", zipData}, {"device-bundle.sha256", digest}, {"README.md", []byte("readme\n")}} {
		if f.name != drop {
			put(f.name, f.data)
		}
	}
	for n, d := range extra {
		put(n, []byte(d))
	}
	must(t, w.Close())
	return buf.Bytes()
}

// onlyArchive replaces the default pair in Downloads by a delivery archive.
func onlyArchive(t *testing.T, e *testEnv, name, vector string) {
	t.Helper()
	must(t, e.home.Remove(downloads+"/device-bundle.zip"))
	must(t, e.home.Remove(downloads+"/device-bundle.sha256"))
	must(t, e.home.WriteFileAtomic(downloads+"/"+name, archiveOf(t, vector, "", nil), 0o600))
}

func TestDeliveryArchive(t *testing.T) {
	for _, name := range []string{"remotecc-device-bundle.zip", "remotecc-device-bundle (1).zip", "remotecc-device-bundle-1.zip"} {
		t.Run(name, func(t *testing.T) {
			e := newTestEnv(t)
			onlyArchive(t, e, name, "ok-base")
			res := Run(e.deps, Request{})
			wantCode(t, res, codes.Installed)
			wantFields(t, res, map[string]any{"bundle": name})
			if e.ufs.reads[downloads+"/"+name] != 1 {
				t.Errorf("reads %v", e.ufs.reads)
			}
		})
	}
	for name, archive := range map[string][]byte{
		"no digest":   archiveOf(t, "ok-base", "device-bundle.sha256", nil),
		"no bundle":   archiveOf(t, "ok-base", "device-bundle.zip", nil),
		"extra entry": archiveOf(t, "ok-base", "", map[string]string{"notes.txt": "x"}),
		"two digests": archiveOf(t, "ok-base", "", map[string]string{"device-bundle.sha256": "x"}),
		"not a zip":   []byte("not a zip"),
		"bad digest":  archiveOf(t, "outer-digest-mismatch", "", nil),
		"too large":   make([]byte, 192<<10+1),
	} {
		t.Run(name, func(t *testing.T) {
			e := newTestEnv(t)
			onlyArchive(t, e, "remotecc-device-bundle.zip", "ok-base")
			must(t, e.home.WriteFileAtomic(downloads+"/remotecc-device-bundle.zip", archive, 0o600))
			wantCode(t, e.runFailing(Request{}), codes.BundleInvalid)
		})
	}
	t.Run("signature", func(t *testing.T) {
		e := newTestEnv(t)
		onlyArchive(t, e, "remotecc-device-bundle.zip", "signature-manifest-changed")
		wantCode(t, e.runFailing(Request{}), codes.BundleSignatureInvalid)
	})
}

// Safari unpacks the archive into a folder of the same stem.
func TestUnpackedFolder(t *testing.T) {
	folder := downloads + "/remotecc-device-bundle"
	e := newTestEnv(t)
	must(t, e.home.Remove(downloads+"/device-bundle.zip"))
	must(t, e.home.Remove(downloads+"/device-bundle.sha256"))
	e.putBundle(folder, "device-bundle", "ok-base")
	res := Run(e.deps, Request{})
	wantCode(t, res, codes.Installed)
	wantFields(t, res, map[string]any{"bundle": "remotecc-device-bundle/device-bundle.zip"})

	// The archive left beside its folder is the same download.
	e = newTestEnv(t)
	onlyArchive(t, e, "remotecc-device-bundle.zip", "ok-base")
	e.putBundle(folder, "device-bundle", "ok-base")
	wantCode(t, Run(e.deps, Request{}), codes.Installed)

	// Archive Utility's name for a second unpacked copy.
	e = newTestEnv(t)
	onlyArchive(t, e, "remotecc-device-bundle.zip", "ok-base")
	e.putBundle(downloads+"/remotecc-device-bundle 2", "device-bundle", "ok-base")
	wantCode(t, e.runFailing(Request{}), codes.BundleAmbiguous)

	// The same stem with different bundles is ambiguous.
	e = newTestEnv(t)
	onlyArchive(t, e, "remotecc-device-bundle.zip", "ok-base")
	e.putBundle(folder, "device-bundle", "ok-no-mtu")
	res = e.runFailing(Request{})
	wantCode(t, res, codes.BundleAmbiguous)
	wantFields(t, res, map[string]any{"candidates": []string{"remotecc-device-bundle/device-bundle.zip", "remotecc-device-bundle.zip"}})

	// A folder without a bundle does not count.
	e = newTestEnv(t)
	must(t, e.home.MkdirAll(folder, 0o700))
	wantCode(t, Run(e.deps, Request{}), codes.Installed)

	// An archive and a plain pair are two bundles.
	e = newTestEnv(t)
	must(t, e.home.WriteFileAtomic(downloads+"/remotecc-device-bundle.zip", archiveOf(t, "ok-base", "", nil), 0o600))
	res = e.runFailing(Request{})
	wantCode(t, res, codes.BundleAmbiguous)
	if len(e.ufs.reads) != 0 {
		t.Errorf("read %v of an ambiguous choice", e.ufs.reads)
	}
}

func TestExplicitArchiveAndFolder(t *testing.T) {
	e := newTestEnv(t)
	desk := home + "/Desktop"
	must(t, e.home.MkdirAll(desk, 0o700))
	must(t, e.home.WriteFileAtomic(desk+"/remotecc-device-bundle (2).zip", archiveOf(t, "ok-base", "", nil), 0o600))
	res := Run(e.deps, Request{BundlePath: desk + "/remotecc-device-bundle (2).zip"})
	wantCode(t, res, codes.Installed)
	wantFields(t, res, map[string]any{"bundle": "remotecc-device-bundle (2).zip"})

	e = newTestEnv(t)
	e.putBundle(desk+"/unpacked", "device-bundle", "ok-base")
	res = Run(e.deps, Request{BundlePath: desk + "/unpacked"})
	wantCode(t, res, codes.Installed)
	if !strings.HasSuffix(res.Fields["bundle"].(string), "device-bundle.zip") {
		t.Errorf("bundle %v", res.Fields["bundle"])
	}
}
