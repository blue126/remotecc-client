package archtest

import (
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/blue126/remotecc-client/internal/publicscan"
)

// contractsDir holds the published contracts and the test vectors.
const contractsDir = "docs/contracts"

// repositoryFiles lists the tracked files and, so that a file is scanned
// before it is first committed, the untracked ones that are not ignored.
func repositoryFiles(t *testing.T, root string) []string {
	t.Helper()
	cmd := exec.Command("git", "ls-files", "-z", "--cached", "--others", "--exclude-standard")
	cmd.Dir = root
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("git ls-files: %v (the scan needs a git checkout)", err)
	}
	var files []string
	for _, f := range strings.Split(string(out), "\x00") {
		if f == "" {
			continue
		}
		// A deleted file is still in the index; a link has no content here.
		if st, err := os.Lstat(filepath.Join(root, filepath.FromSlash(f))); err == nil && st.Mode().IsRegular() {
			files = append(files, f)
		}
	}
	return files
}

func readForScan(t *testing.T, root, file string) []byte {
	t.Helper()
	f, err := os.Open(filepath.Join(root, filepath.FromSlash(file)))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, publicscan.Limit+1))
	if err != nil {
		t.Fatal(err)
	}
	if len(data) > publicscan.Limit {
		t.Fatalf("%s is larger than the scan limit", file)
	}
	return data
}

func TestContractsUseReservedAddressesOnly(t *testing.T) {
	root := repoRoot(t)
	scanned := map[string]bool{}
	for _, f := range repositoryFiles(t, root) {
		if !under(f, contractsDir) {
			continue
		}
		scanned[f] = true
		for _, p := range publicscan.ContractAddresses(f, readForScan(t, root, f)) {
			t.Errorf("not a documentation-reserved address: %s", p)
		}
	}
	for _, want := range []string{
		contractsDir + "/bundle-v3.md", contractsDir + "/signing.md", contractsDir + "/bundle-v3.schema.json",
		contractsDir + "/releases.md", contractsDir + "/release-v1.schema.json", contractsDir + "/testdata/release-v1/remotecc-release.json",
		contractsDir + "/testdata/bundle-v3/vectors.json",
		contractsDir + "/testdata/bundle-v3/zip-total-too-large/device-bundle.zip",
	} {
		if !scanned[want] {
			t.Errorf("the scan did not include %s", want)
		}
	}
}

// TestRepositoryIsPublishable scans every file as scripts/publish-mirrors of
// the private repository scans every version before a push.
func TestRepositoryIsPublishable(t *testing.T) {
	root := repoRoot(t)
	files := repositoryFiles(t, root)
	if len(files) < 50 {
		t.Fatalf("git lists only %d files", len(files))
	}
	for _, f := range files {
		for _, p := range publicscan.File(f, readForScan(t, root, f)) {
			t.Errorf("not for a public repository: %s", p)
		}
	}
}
