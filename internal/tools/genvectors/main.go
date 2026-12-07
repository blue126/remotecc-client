// Command genvectors writes the signed test vectors of the device bundle v3
// contract. Every run makes new throwaway keys in memory and replaces the
// whole vector directory; signing keys are never written. It is run by
// "make vectors", not by "go generate", because its output is random.
//
// The signing code here serves the vectors only and is not part of the
// remotecc binary.
package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// vectorDir is slash-separated and relative to the repository root.
const vectorDir = "docs/contracts/testdata/bundle-v3"

const readme = `# Device bundle v3 test vectors

**Test only.** The keys here belong to no real device; all addresses are documentation-reserved addresses.

Generated as a whole set by ` + "`make vectors`" + ` (` + "`internal/tools/genvectors`" + `); do not edit by hand. Every run
generates new signing keys in memory and discards the signing private keys after writing the public keys
and signatures; the ` + "`wg.key`" + ` and ` + "`client-key`" + ` in each zip are test-only device private keys generated
by the same run. The repository holds no signing private key.

- ` + "`vectors.json`" + `: for each vector its name, description, expected result code ` + "`code`" + ` and first failing
  layer ` + "`layer`" + ` (0 means it passes); positive vectors also carry the hex of the global signature input;
  ` + "`params`" + ` is public information that makes the defect observable.
- ` + "`bundle-keyset.pub`" + `: the test device bundle key set, several minisign public key files concatenated.
- ` + "`release-keyset.pub`" + `: the test release key set; it cannot verify device bundles.
- ` + "`<vector name>/`" + `: ` + "`device-bundle.zip`" + ` and ` + "`device-bundle.sha256`" + `.

The validation layers are in [bundle-v3.md](../../bundle-v3.md), the signature format in [signing.md](../../signing.md).
`

// findRoot walks up from dir to the directory holding go.mod.
func findRoot(dir string) (string, error) {
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", errors.New("go.mod not found above the working directory")
		}
		dir = parent
	}
}

// write replaces dir with outs. The new tree is written next to dir first,
// so that a failure while writing leaves the old vectors in place.
func write(dir string, outs []output) error {
	parent := filepath.Dir(dir)
	if err := os.MkdirAll(parent, 0o755); err != nil {
		return err
	}
	tmp, err := os.MkdirTemp(parent, ".genvectors-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	if err := os.Chmod(tmp, 0o755); err != nil {
		return err
	}
	for _, o := range outs {
		p := filepath.Join(tmp, filepath.FromSlash(o.Path))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(p, o.Data, 0o644); err != nil {
			return err
		}
	}
	if err := os.RemoveAll(dir); err != nil {
		return err
	}
	return os.Rename(tmp, dir)
}

func run() error {
	wd, err := os.Getwd()
	if err != nil {
		return err
	}
	root, err := findRoot(wd)
	if err != nil {
		return err
	}
	outs, err := generate()
	if err != nil {
		return err
	}
	return write(filepath.Join(root, filepath.FromSlash(vectorDir)), outs)
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "genvectors:", err)
		os.Exit(1)
	}
}
