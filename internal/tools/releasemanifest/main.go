// Command releasemanifest makes, checks and renews the release manifest
// (docs/contracts/releases.md) for scripts/release-client of the private
// repository.
//
//	releasemanifest make <X.Y.Z> <program>...
//	releasemanifest verify <X.Y.Z> <manifest> <signature> [<program>...]
//	releasemanifest renew <X.Y.Z> <manifest> <signature>
//
// make prints the manifest of the programs, whose file names give their
// platforms. verify accepts what a client of that version accepts, and with
// programs also checks that the manifest lists exactly these. renew prints the
// manifest again with new times; the old one must be signed and may have
// expired. Signatures are checked with the public key built into this source,
// so run the tool of the version in question. It signs nothing.
//
// Exit codes: 0; 1 refused or failed; 2 usage; 3 verify only: everything is
// right but the manifest has expired.
//
// It is not part of the remotecc binary.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"time"

	"github.com/blue126/remotecc-client/internal/core/trust"
	"github.com/blue126/remotecc-client/internal/core/update"
)

// Exit codes.
const (
	exitOK      = 0
	exitRefused = 1
	exitUsage   = 2
	exitExpired = 3
)

// validity is how long a manifest is accepted after it was made.
const validity = 180 * 24 * time.Hour

const usage = `usage: releasemanifest make <X.Y.Z> <program>...
       releasemanifest verify <X.Y.Z> <manifest> <signature> [<program>...]
       releasemanifest renew <X.Y.Z> <manifest> <signature>
`

func main() {
	os.Exit(run(os.Args[1:], trust.EmbeddedReleaseKeys(), time.Now(), os.Stdout, os.Stderr))
}

func run(args []string, keys trust.ReleaseKeys, now time.Time, stdout, stderr io.Writer) int {
	command, n := "", len(args)
	if n > 0 {
		command = args[0]
	}
	var out []byte
	var err error
	switch {
	case command == "make" && n >= 3:
		out, err = makeManifest(args[1], args[2:], now)
	case command == "verify" && n >= 4:
		err = verifyManifest(keys, args[1], args[2], args[3], args[4:], now)
	case command == "renew" && n == 4:
		out, err = renewManifest(keys, args[1], args[2], args[3], now)
	default:
		fmt.Fprint(stderr, usage)
		return exitUsage
	}
	if err == nil {
		_, err = stdout.Write(out)
	}
	if err != nil {
		fmt.Fprintln(stderr, "releasemanifest:", err)
		if errors.Is(err, errExpired) {
			return exitExpired
		}
		return exitRefused
	}
	return exitOK
}

var errExpired = errors.New("the manifest has expired")

// programName is the asset name of a program; the platform is not limited to
// the known ones.
var programName = regexp.MustCompile(`^remotecc_([a-z0-9]+)_([a-z0-9]+)(\.exe)?$`)

// describe returns the manifest entry of the program at path.
func describe(path string) (update.Artifact, error) {
	name := filepath.Base(path)
	m := programName.FindStringSubmatch(name)
	if m == nil || (m[1] == "windows") != (m[3] != "") {
		return update.Artifact{}, fmt.Errorf("%s is not the name of a program", name)
	}
	f, err := os.Open(path)
	if err != nil {
		return update.Artifact{}, err
	}
	defer f.Close()
	h := sha256.New()
	size, err := io.Copy(h, f)
	if err != nil {
		return update.Artifact{}, err
	}
	if size == 0 {
		return update.Artifact{}, fmt.Errorf("%s is empty", name)
	}
	return update.Artifact{OS: m[1], Arch: m[2], SHA256: hex.EncodeToString(h.Sum(nil)), Size: int(size)}, nil
}

func describeAll(programs []string) ([]update.Artifact, error) {
	var list []update.Artifact
	for _, p := range programs {
		a, err := describe(p)
		if err != nil {
			return nil, err
		}
		if slices.ContainsFunc(list, func(b update.Artifact) bool { return a.OS == b.OS && a.Arch == b.Arch }) {
			return nil, fmt.Errorf("two programs for %s/%s", a.OS, a.Arch)
		}
		list = append(list, a)
	}
	return list, nil
}

func makeManifest(version string, programs []string, now time.Time) ([]byte, error) {
	if v, err := update.ParseVersion(version); err != nil || v.Pre != nil || v.Build != "" {
		return nil, fmt.Errorf("%q is not X.Y.Z", version)
	}
	list, err := describeAll(programs)
	if err != nil {
		return nil, err
	}
	return render(version, list, now)
}

// render prints the manifest in the form of the sample in releases.md.
func render(version string, artifacts []update.Artifact, now time.Time) ([]byte, error) {
	now = now.UTC().Truncate(time.Second)
	out, err := json.Marshal(update.ReleaseManifest{
		SchemaVersion: update.ReleaseSchemaVersion,
		Version:       version,
		IssuedAt:      now.Format(time.RFC3339),
		ExpiresAt:     now.Add(validity).Format(time.RFC3339),
		Artifacts:     artifacts,
	}, jsontext.WithIndent("  "))
	return append(out, '\n'), err
}

// open checks the signature, the content and the version of a manifest, not
// whether it has expired.
func open(keys trust.ReleaseKeys, version, manifest, signature string) (*update.Release, error) {
	m, err := os.ReadFile(manifest)
	if err != nil {
		return nil, err
	}
	s, err := os.ReadFile(signature)
	if err != nil {
		return nil, err
	}
	r, err := update.OpenRelease(keys, m, s)
	if err != nil {
		return nil, err
	}
	if r.Version != version {
		return nil, fmt.Errorf("the manifest is that of %s, not of %s", r.Version, version)
	}
	return r, nil
}

func verifyManifest(keys trust.ReleaseKeys, version, manifest, signature string, programs []string, now time.Time) error {
	r, err := open(keys, version, manifest, signature)
	if err != nil {
		return err
	}
	list, err := describeAll(programs)
	if err != nil {
		return err
	}
	for _, a := range list {
		if !slices.Contains(r.Artifacts, a) {
			return fmt.Errorf("the program for %s/%s is not the one in the manifest", a.OS, a.Arch)
		}
	}
	if len(list) > 0 && len(list) != len(r.Artifacts) {
		return fmt.Errorf("the manifest lists %d programs, not %d", len(r.Artifacts), len(list))
	}
	// The version is the same, so this is about the time alone.
	if r.CheckUpdate(now, version, "") != nil {
		return errExpired
	}
	return nil
}

func renewManifest(keys trust.ReleaseKeys, version, manifest, signature string, now time.Time) ([]byte, error) {
	r, err := open(keys, version, manifest, signature)
	if err != nil {
		return nil, err
	}
	return render(r.Version, r.Artifacts, now)
}
