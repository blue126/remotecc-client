package publicscan

import "slices"

// exception lets exact values pass that a rule takes for real ones.
type exception struct {
	reason string
	// files are the only files in which the values pass, "" for every file.
	files  []string
	values []string
}

// commitMessage stands for the name of the file in a message of a commit.
const commitMessage = "the commit message"

// exceptions are all there are. A value belongs here when it is public or
// invented, with the reason and, unless it is common, the files that have it.
// Never add a pattern or a real address of RemoteCC. What only one published
// version of a file holds is exempted by its object ID instead, in
// scripts/mirror-allow-blobs of the private repository.
//
// The history that is not published yet counts as well: an entry stays after
// the last use of its value is gone.
var exceptions = []exception{
	{"no address of a particular computer: any, loopback, broadcast and netmask", []string{""},
		[]string{"0.0.0.0", "127.0.0.1", "255.255.255.255"}},

	{"the public repository, its releases and where GitHub redirects a download to", []string{""},
		[]string{"github.com", "githubusercontent.com"}},
	{"module paths of Go", []string{""},
		[]string{"golang.org", "golang.zx2c4.com", "gvisor.dev"}},
	{"names the dialect of a JSON schema", []string{""},
		[]string{"json-schema.org"}},
	{"the public website of RemoteCC, which the README links to", []string{"README.md", "README.zh-CN.md"},
		[]string{"remotecc.net"}},
	{"the website of Homebrew, which the README links to", []string{"README.md", "README.zh-CN.md"},
		[]string{"brew.sh"}},
	{"the public database of vulnerabilities in Go", []string{"scripts/scan-vulnerabilities"},
		[]string{"vuln.go.dev"}},
	{"the co-author line of a commit that Claude wrote", []string{commitMessage},
		[]string{"anthropic.com", "noreply@anthropic.com"}},

	{"the employee of the published examples and test vectors", []string{""},
		[]string{"oci-hub-demo"}},
	{"invented employees of the tests", []string{""},
		[]string{"oci-hub-alice", "oci-hub-bob", "oci-hub-other", "oci-hub-someone", "oci-hub-vm1", "oci-hub-vm2"}},
	{"employee IDs at the edge of what the format allows", []string{
		"internal/core/bundle/content_test.go", "internal/core/bundle/manifest_test.go",
		"internal/core/control/protocol_test.go", "internal/core/state/read_test.go", "internal/core/state/schema_test.go"},
		[]string{"oci-hub-1", "oci-hub-A", "oci-hub-a", "oci-hub-a-1"}},

	{"the edges of the ranges that a device bundle may use, and documentation addresses with a leading zero", []string{
		"internal/core/bundle/content_test.go", "internal/core/bundle/manifest_test.go",
		"internal/core/state/read_test.go", "internal/core/state/schema_test.go"},
		[]string{"0.0.0.1", "126.255.255.255", "127.255.255.255", "128.0.0.1", "169.253.0.1", "169.254.0.1",
			"169.254.255.255", "223.255.255.255", "224.0.0.1", "239.255.255.255", "240.0.0.1",
			"03.0.113.30", "192.0.2.01", "192.0.2.010", "198.51.100.020", "203.0.113.00", "203.0.113.030"}},
	{"a version with one number too many", []string{"internal/core/update/manifest_test.go", "internal/core/update/semver_test.go"},
		[]string{"1.2.3.4"}},
	{"invented tunnels of the tests that a legacy tunnel is compared with", []string{
		"internal/app/install/archive_test.go", "internal/app/install/legacy_test.go", "internal/core/bundle/legacyconf_test.go",
		"internal/platform/darwin/legacytunnel_darwin_test.go"},
		[]string{"1.1.1.1", "10.0.0.0", "10.0.0.2", "10.1.1.1", "10.9.0.0", "10.9.9.9", "10.77.0.1"}},
	{"the output of ifconfig and netstat in examples and tests", []string{
		"internal/platform/darwin/parse_darwin.go", "internal/platform/darwin/parse_darwin_test.go", "internal/platform/darwin/sim_darwin_test.go"},
		[]string{"10.0.0.1", "10.0.0.2", "10.1.2.3", "127.0.0.0", "169.254.0.0", "192.168.1.5", "192.168.1.255",
			"224.0.0.0", "224.0.0.251", "fe80::1", "fe80::1c:1"}},

	{"hosts that a download may or may not be redirected to", []string{"internal/platform/darwin/fetcher_darwin_test.go"},
		[]string{"a.githubusercontent.com", "b.a.githubusercontent.com", "evilgithub.com", "gist.github.com",
			"release-assets.githubusercontent.com", "user", "x.githubusercontent.com", "p@github.com", "user@github.com"}},
	{"URLs with a host of one letter", []string{"internal/core/update/updater_test.go", "internal/core/verify/verify_test.go"},
		[]string{"u", "x"}},

	// The tests of these rules were in internal/archtest before.
	{"what the tests of these rules look for", []string{"internal/publicscan/publicscan_test.go", "internal/archtest/contracts_test.go"},
		[]string{"10.20.30.40", "192.000.002.001", "198.51.101.1", "example.com.evil.net", "hub", "hub.corp-name.com",
			"hub.other.zone", "notexample.com", "u@hub.other.zone"}},
}

// thisFile is the file of the list, which has every value.
const thisFile = "internal/publicscan/exceptions.go"

// excepted reports whether value may stand in file.
func excepted(file, value string) bool {
	return slices.ContainsFunc(exceptions, func(e exception) bool {
		return slices.Contains(e.values, value) && (e.files[0] == "" || file == thisFile || slices.Contains(e.files, file))
	})
}
