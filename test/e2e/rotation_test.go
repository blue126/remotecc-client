package e2e

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/blue126/remotecc-client/internal/app/daemon"
	"github.com/blue126/remotecc-client/internal/core/bundle"
	"github.com/blue126/remotecc-client/internal/core/codes"
	"github.com/blue126/remotecc-client/internal/core/trust"
	"github.com/blue126/remotecc-client/internal/port"
	"github.com/blue126/remotecc-client/internal/port/fake"
	"github.com/blue126/remotecc-client/test/e2e/fakerelease"
)

// TestBundleKeyRotation replaces the device bundle key by two updates: 1.3.0
// trusts the old and the new key, and 1.4.0 the new one alone. The release key
// stays the same all along: it signs both updates, and no device bundle.
func TestBundleKeyRotation(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no current on Windows")
	}
	before, after := fakerelease.NewSigner(11, 11), fakerelease.NewSigner(12, 12)
	// What the program of each version has built in.
	trusted := map[string]trust.BundleKeys{
		"1.2.3": bundleKeys(t, before),
		"1.3.0": bundleKeys(t, before, after),
		"1.4.0": bundleKeys(t, after),
	}

	u := newUpdateMachine(t)
	m := u.machine
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute) // it runs three daemons
	t.Cleanup(cancel)
	m.ctx = ctx
	t.Cleanup(func() {
		m.writes = len(m.fs.Writes()) // the test looks at current
		m.stop()
	})
	// run starts the daemon of version and checks which bundles it accepts.
	run := func(version, next string, old, new codes.Code) {
		t.Helper()
		procs := &fake.ProcRunner{Handler: func(context.Context, port.Cmd) (port.Result, error) {
			return port.Result{Stdout: []byte(`{"trial":1,"version":"` + next + `","code":"OK"}`)}, nil
		}}
		m.start(func(d *daemon.Deps) {
			d.Version, d.Fetcher, d.UpdateKeys, d.Procs = version, u.web, u.keys, procs
		})
		m.want("up", "OK")
		_, s := m.do("status")
		keys, ok := trusted[s.Version]
		if !ok || s.Version != version {
			t.Fatalf("version %q runs", s.Version)
		}
		for name, c := range map[string]struct {
			signer fakerelease.Signer
			want   codes.Code
		}{"old": {before, old}, "new": {after, new}, "release": {u.signer, codes.BundleSignatureInvalid}} {
			if got := openedWith(t, c.signer, keys); got != c.want {
				t.Errorf("%s: a bundle signed by the %s key: %s, want %s", version, name, got, c.want)
			}
		}
	}
	update := func(version string) {
		t.Helper()
		next := u.release
		next.Version, next.Program = version, []byte("the program of "+version)
		u.web.Serve(next.Bodies(u.signer))
		// Busy until the self-check has ended.
		eventually(t, m.ctx, "the update", func() bool { code, _ := m.do("check-update"); return code == "OK" })
		m.settle()
		m.want("apply-update", "OK")
		m.restarts()
	}

	run("1.2.3", "1.3.0", codes.OK, codes.BundleSignatureInvalid)
	update("1.3.0")
	run("1.3.0", "1.4.0", codes.OK, codes.OK)
	update("1.4.0")
	run("1.4.0", "", codes.BundleSignatureInvalid, codes.OK)
}

func bundleKeys(t *testing.T, signers ...fakerelease.Signer) trust.BundleKeys {
	t.Helper()
	var keys []trust.PublicKey
	for _, s := range signers {
		k, err := trust.ParsePublicKey(s.Public())
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, k)
	}
	set, err := trust.NewBundleKeys(keys...)
	if err != nil {
		t.Fatal(err)
	}
	return set
}

// openedWith returns what comes of opening a published test bundle, signed
// again by s, with keys.
func openedWith(t *testing.T, s fakerelease.Signer, keys trust.BundleKeys) codes.Code {
	t.Helper()
	zipped, err := os.ReadFile(filepath.Join("..", "..", "docs", "contracts", "testdata", "bundle-v3", "ok-base", bundle.OuterZipName))
	if err != nil {
		t.Fatal(err)
	}
	r, err := zip.NewReader(bytes.NewReader(zipped), int64(len(zipped)))
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{}
	for _, f := range r.File {
		in, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		if files[f.Name], err = io.ReadAll(in); err != nil {
			t.Fatal(err)
		}
	}
	files[bundle.FileSignature] = s.Sign(files[bundle.FileManifest])

	var out bytes.Buffer
	w := zip.NewWriter(&out)
	for _, f := range r.File {
		h := &zip.FileHeader{Name: f.Name, Method: zip.Deflate}
		h.SetMode(f.Mode())
		e, err := w.CreateHeader(h)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := e.Write(files[f.Name]); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(out.Bytes())
	_, err = bundle.Open(out.Bytes(), []byte(hex.EncodeToString(sum[:])+"\n"), keys)
	var bad *bundle.Error
	switch {
	case err == nil:
		return codes.OK
	case errors.As(err, &bad):
		return bad.Code
	}
	t.Fatal(err)
	return ""
}
