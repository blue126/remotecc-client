package install

import (
	"archive/zip"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/blue126/remotecc-client/internal/buildinfo"
	"github.com/blue126/remotecc-client/internal/core/trust"
)

const (
	module       = "github.com/blue126/remotecc-client"
	injectedEnv  = "REMOTECC_TEST_INJECTED_BUILD"
	releaseShown = "release keys: "
)

func showReleaseKeys() string { return fmt.Sprintf("%s%#v", releaseShown, trust.EmbeddedReleaseKeys()) }

// TestInjectedBundleKeysLeaveReleaseKeys builds this package's tests the way
// "make DEV_BUNDLE_KEYS=..." builds the program and runs the test below in
// that build. The linker is also told to replace the release key itself,
// which it must not be able to do.
func TestInjectedBundleKeysLeaveReleaseKeys(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the package's tests again")
	}
	goroot := runtime.GOROOT()
	if goroot == "" {
		t.Skip("GOROOT unknown (test binary built with -trimpath)")
	}
	exe := "go"
	if runtime.GOOS == "windows" {
		exe += ".exe"
	}
	keys := strings.Join(keyLines(t, "bundle-keyset.pub"), ",")
	ldflags := "-X '" + module + "/internal/buildinfo.DevBundleKeys=" + keys + "'" +
		" -X '" + module + "/internal/core/trust.embeddedReleaseKey=" + keyLines(t, "release-keyset.pub")[0] + "'"
	cmd := exec.Command(filepath.Join(goroot, "bin", exe), "test", "-count=1", "-v", "-run", "^TestInInjectedBuild$", "-ldflags", ldflags, ".")
	cmd.Env = append(os.Environ(), injectedEnv+"=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !strings.Contains(string(out), showReleaseKeys()+"\n") {
		t.Errorf("the release key set of the injected build differs; here it is\n%s\n%s", showReleaseKeys(), out)
	}
}

// TestInInjectedBuild runs only in the build that the test above makes.
func TestInInjectedBuild(t *testing.T) {
	if os.Getenv(injectedEnv) == "" {
		t.Skip("runs in the build of TestInjectedBundleKeysLeaveReleaseKeys")
	}
	if buildinfo.DevBundleKeys == "" {
		t.Fatal("no bundle keys were injected")
	}
	zipData, digest := readVector(t, "ok-base")
	if _, err := VerifyBundle(zipData, digest); err != nil {
		t.Errorf("the bundle key set does not have the injected key: %v", err)
	}
	// Neither the injected bundle key nor the test release key, which signed
	// these manifests, is a release key.
	for _, vector := range []string{"ok-base", "signature-release-key"} {
		zipData, _ := readVector(t, vector)
		manifest, signature := member(t, zipData, "manifest.json"), member(t, zipData, "manifest.json.minisig")
		if err := trust.EmbeddedReleaseKeys().Verify(manifest, signature); !errors.Is(err, trust.ErrSignature) {
			t.Errorf("%s: the release key set accepts the signature: %v", vector, err)
		}
	}
	fmt.Println(showReleaseKeys())
}

func member(t *testing.T, zipData []byte, name string) []byte {
	t.Helper()
	r, err := zip.NewReader(bytes.NewReader(zipData), int64(len(zipData)))
	if err != nil {
		t.Fatal(err)
	}
	f, err := r.Open(name)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	data, err := io.ReadAll(f)
	if err != nil {
		t.Fatal(err)
	}
	return data
}
