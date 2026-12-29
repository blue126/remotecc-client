// Package publicscan finds what must not be in a public repository: private
// keys, tokens, addresses, mail addresses and employee IDs. The tests of
// internal/archtest scan the files of the checkout with it, and
// internal/tools/publicscan the file versions that a push would make public.
//
// The rules are public themselves, so they cannot name what they look for.
// They go the other way round: an address, a host name, a mail address or an
// employee ID counts as real unless it is reserved for documentation or one of
// the exceptions in exceptions.go. What this cannot find is a name or an
// employee ID that stands alone.
//
// It is not part of the program (internal/archtest).
package publicscan

import (
	"archive/zip"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"go/scanner"
	"go/token"
	"io"
	"net/netip"
	"path"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Limit bounds what is read from one file or zip member. It is unrelated to
// the bundle size limits, so oversize vectors are read whole.
const Limit = 16 << 20

// part is a file, or a member of a zip file, to scan.
type part struct {
	file   string // slash-separated path relative to the repository root
	member string // zip member name, "" for the file itself
	data   []byte
}

func (p part) String() string {
	if p.member == "" {
		return p.file
	}
	return p.file + "(" + p.member + ")"
}

// isZip reports whether a file is a zip, by its name or its content.
func isZip(file string, data []byte) bool {
	return strings.HasSuffix(strings.ToLower(file), ".zip") || bytes.HasPrefix(data, []byte("PK\x03\x04"))
}

// aroundMembers returns the text of a zip that is outside its members, and
// whether it has more there than text: data before or after it, or fields
// other than the time of a member.
func aroundMembers(data []byte) (comments []string, more bool, err error) {
	r, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, false, err
	}
	comments = append(comments, r.Comment)
	for _, f := range r.File {
		comments = append(comments, f.Comment)
		more = more || len(f.Extra) > 0 && !isTime(f.Extra)
	}
	// The last record has 22 bytes and the comment.
	end := len(data) - 22 - len(r.Comment)
	starts := bytes.HasPrefix(data, []byte("PK\x03\x04")) || len(r.File) == 0 && end == 0
	return comments, more || !starts || end < 0 || !bytes.HasPrefix(data[end:], []byte("PK\x05\x06")), nil
}

// isTime reports whether an extra field is the time of a member and nothing
// else: "UT", the length, flags and up to three times.
func isTime(extra []byte) bool {
	return len(extra) >= 9 && len(extra) <= 17 && extra[0] == 'U' && extra[1] == 'T' && int(extra[2]) == len(extra)-4 && extra[3] == 0
}

// expand returns the file itself or, for a zip, every entry decompressed.
func expand(file string, data []byte) ([]part, error) {
	if len(data) > Limit {
		return nil, fmt.Errorf("%s: larger than the scan limit", file)
	}
	if !isZip(file, data) {
		return []part{{file: file, data: data}}, nil
	}
	r, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	var out []part
	for _, f := range r.File {
		rc, err := f.Open()
		if err != nil {
			return nil, fmt.Errorf("%s(%s): %w", file, f.Name, err)
		}
		content, err := io.ReadAll(io.LimitReader(rc, Limit+1))
		rc.Close()
		if err != nil {
			return nil, fmt.Errorf("%s(%s): %w", file, f.Name, err)
		}
		if len(content) > Limit {
			return nil, fmt.Errorf("%s(%s): larger than the scan limit", file, f.Name)
		}
		if isZip(f.Name, content) {
			return nil, fmt.Errorf("%s(%s): nested zip cannot be scanned", file, f.Name)
		}
		out = append(out, part{file, f.Name, content})
	}
	return out, nil
}

// File returns what must not be public in a file, one string each: where it
// is, with the line, and what it is. Keys and tokens are not repeated. A
// binary file that is not a zip is a problem itself, since nothing can be said
// about it. name is relative to the root of the repository, with slashes: some
// exceptions are for one file only.
func File(name string, data []byte) []string {
	parts, err := expand(name, data)
	if err != nil {
		return []string{err.Error()}
	}
	out := PrivateKeys(name, data)
	out = append(out, texts(part{file: name, member: "its path", data: []byte(name)})...)
	if isZip(name, data) {
		comments, more, err := aroundMembers(data)
		if err != nil {
			return []string{fmt.Sprintf("%s: %v", name, err)}
		}
		if more {
			out = append(out, name+": a zip with data outside its members cannot be scanned")
		}
		for _, c := range comments {
			out = append(out, texts(part{file: name, member: "a comment", data: []byte(c)})...)
		}
	}
	for _, p := range parts {
		if p.member != "" {
			out = append(out, texts(part{file: name, member: "the name of a member", data: []byte(p.member)})...)
		}
		out = append(out, texts(p)...)
	}
	return out
}

// CommitMessage returns what must not be public in the message of a commit.
func CommitMessage(message []byte) []string { return File(commitMessage, message) }

// texts applies the rules for text to p.
func texts(p part) []string {
	if isBinary(p.data) {
		return []string{fmt.Sprintf("%s:1: binary content cannot be scanned", p)}
	}
	var out []string
	hosts := strings.Split(hostText(p), "\n")
	for i, line := range strings.Split(string(p.data), "\n") {
		line = spaced(line)
		seen := map[string]bool{}
		report := func(what, value string) {
			if !seen[what+value] && !excepted(p.file, value) {
				seen[what+value] = true
				out = append(out, fmt.Sprintf("%s:%d: %s %s", p, i+1, what, value))
			}
		}
		for _, value := range addresses(line) {
			report("address", value)
		}
		for _, host := range append(urlHosts(line), dottedHosts(spaced(hosts[i]))...) {
			if _, err := netip.ParseAddr(host); err != nil && !reservedHost(host) {
				report("host name", strings.ToLower(host))
			}
		}
		for _, m := range mailAddress.FindAllStringSubmatch(line, -1) {
			if !reservedHost(m[1]) {
				report("mail address", m[0])
			}
		}
		for _, m := range employeeHost.FindAllStringSubmatch(line, -1) {
			report("employee ID in", m[0])
		}
		for _, t := range tokens {
			if t.pattern.MatchString(line) {
				out = append(out, fmt.Sprintf("%s:%d: %s", p, i+1, t.what))
			}
		}
	}
	return out
}

// escapes are the escape sequences of Go and JSON for control characters.
var escapes = regexp.MustCompile(`\\(?:[abfnrtv]|x[01][0-9A-Fa-f]|u00[01][0-9A-Fa-f])`)

// spaced returns text with a space for each escape sequence. Otherwise the n of
// a "\n" would be a part of the word after it, and hide an address or a key.
func spaced(text string) string { return escapes.ReplaceAllString(text, " ") }

func isBinary(data []byte) bool { return !utf8.Valid(data) || bytes.IndexByte(data, 0) >= 0 }

// ---- addresses ----

var (
	reservedNets = []netip.Prefix{
		netip.MustParsePrefix("192.0.2.0/24"),
		netip.MustParsePrefix("198.51.100.0/24"),
		netip.MustParsePrefix("203.0.113.0/24"),
		netip.MustParsePrefix("2001:db8::/32"),
	}
	reservedDomains = []string{"example.com", "example.net", "example.org", "example", "test"}

	dottedToken = regexp.MustCompile(`[0-9A-Za-z_]+(?:\.[0-9A-Za-z_]+)+`)
	colonToken  = regexp.MustCompile(`[0-9A-Za-z_:.]*:[0-9A-Za-z_:.]*`)
	urlHost     = regexp.MustCompile(`[A-Za-z][A-Za-z0-9+.-]*://(?:[^\s/@"'<>]*@)?([A-Za-z0-9._-]+)`)
	hostToken   = regexp.MustCompile(`[0-9A-Za-z_-]+(?:\.[0-9A-Za-z_-]+)+`)

	// hostTLDs make a dotted word in running text a host name. Other dotted
	// words are file names, versions or identifiers.
	hostTLDs = regexp.MustCompile(`(?i)\.(com|net|org|io|cn|dev|app|cloud|co|info|biz|me|us|uk|eu|de|jp|sg|hk|tw|ai|xyz|tech|site|online|top|vip|edu|gov|internal|local|lan|corp|home|arpa)$`)

	mailAddress = regexp.MustCompile(`[A-Za-z0-9][A-Za-z0-9._%+-]*@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,})\b`)

	// employeeHost is the name of the VM of an employee, or the ssh alias of a
	// device.
	employeeHost = regexp.MustCompile(`oci-hub-[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?`)
)

// reservedHost reports whether host is an address or a domain that is reserved
// for documentation. Domains are compared by whole labels.
func reservedHost(host string) bool {
	if a, err := netip.ParseAddr(host); err == nil {
		for _, n := range reservedNets {
			if n.Contains(a) {
				return true
			}
		}
		return false
	}
	host = strings.ToLower(strings.TrimRight(host, "."))
	for _, d := range reservedDomains {
		if host == d || strings.HasSuffix(host, "."+d) {
			return true
		}
	}
	return false
}

// isIPv4Shaped reports whether tok is four decimal numbers up to 255.
func isIPv4Shaped(tok string) bool {
	parts := strings.Split(tok, ".")
	if len(parts) != 4 {
		return false
	}
	for _, p := range parts {
		if n, err := strconv.Atoi(p); err != nil || n < 0 || n > 255 {
			return false
		}
	}
	return true
}

// addresses returns the IP addresses in text that are not reserved.
func addresses(text string) []string {
	var out []string
	for _, tok := range dottedToken.FindAllString(text, -1) {
		if isIPv4Shaped(tok) && !reservedHost(tok) {
			out = append(out, tok)
		}
	}
	for _, tok := range colonToken.FindAllString(text, -1) {
		a, err := netip.ParseAddr(strings.TrimRight(tok, "."))
		// The IPv4 address at the end of an IPv6 one was found above.
		if err == nil && !a.IsUnspecified() && !a.IsLoopback() && !a.Is4In6() && !reservedHost(a.String()) {
			out = append(out, a.String())
		}
	}
	return out
}

// urlHosts returns the hosts of the URLs in text.
func urlHosts(text string) []string {
	var out []string
	for _, m := range urlHost.FindAllStringSubmatch(text, -1) {
		out = append(out, strings.TrimRight(m[1], "."))
	}
	return out
}

// dottedHosts returns the words in text that look like host names.
func dottedHosts(text string) []string {
	var out []string
	for _, tok := range hostToken.FindAllString(text, -1) {
		if hostTLDs.MatchString(tok) {
			out = append(out, tok)
		}
	}
	return out
}

// hostText returns the text of p in which a dotted word can be a host name,
// with as many lines as p. That is all of it, but for Go source only the
// string literals and the comments: elsewhere it is a selector.
func hostText(p part) string {
	if !strings.HasSuffix(p.file, ".go") || p.member != "" {
		return string(p.data)
	}
	var s scanner.Scanner
	fset := token.NewFileSet()
	file := fset.AddFile("", -1, len(p.data))
	s.Init(file, p.data, nil, scanner.ScanComments)
	kept := bytes.Repeat([]byte(" "), len(p.data))
	for i, c := range p.data {
		if c == '\n' {
			kept[i] = c
		}
	}
	for {
		pos, tok, _ := s.Scan()
		if tok == token.EOF {
			break
		}
		if tok != token.STRING && tok != token.COMMENT {
			continue
		}
		// The literal that Scan returns lacks the carriage returns.
		at := file.Offset(pos)
		end := at + literalLength(p.data[at:], tok)
		copy(kept[at:end], p.data[at:end])
	}
	if s.ErrorCount > 0 {
		return string(p.data)
	}
	return string(kept)
}

// literalLength returns the length of the string literal or comment that
// src, which package scanner has accepted, starts with.
func literalLength(src []byte, tok token.Token) int {
	until := func(end string) int {
		if i := bytes.Index(src[1:], []byte(end)); i >= 0 {
			return 1 + i + len(end)
		}
		return len(src)
	}
	switch {
	case tok == token.COMMENT && src[1] == '*':
		return until("*/")
	case tok == token.COMMENT:
		return until("\n")
	case src[0] == '`':
		return until("`")
	}
	for i := 1; i < len(src); i++ {
		switch src[i] {
		case '\\':
			i++
		case '"':
			return i + 1
		}
	}
	return len(src)
}

// ---- addresses in the contracts ----

var (
	// metadataURIs identify a schema dialect and are not addresses.
	metadataURIs = []string{"https://json-schema.org/draft/2020-12/schema"}

	// releasesURL is where the release assets are (docs/contracts/releases.md).
	// Only this exact prefix is exempt; what follows it is still scanned.
	releasesURL = "https://github.com/blue126/remotecc-client/releases/"

	// redirectText are the hosts that releases.md lets a download be
	// redirected to, in exactly its words.
	redirectText = "`github.com` or a subdomain of `githubusercontent.com`"

	hostField = regexp.MustCompile(`"(?:host|hostname|server|gateway|ssh_gateway|endpoint|wireguard_endpoint)"\s*:\s*("(?:[^"\\]|\\.)*")`)
	portEnd   = regexp.MustCompile(`:\d+$`)
)

// ContractAddresses returns the addresses and host names in a file of
// docs/contracts that are not reserved for documentation. It is stricter than
// File: it has no exceptions but the three above, and the value of a host
// field and the host of a known_hosts line count whatever they look like.
func ContractAddresses(name string, data []byte) []string {
	parts, err := expand(name, data)
	if err != nil {
		return []string{err.Error()}
	}
	var out []string
	for _, p := range parts {
		out = append(out, contractAddresses(p)...)
	}
	return out
}

func contractAddresses(p part) []string {
	if isBinary(p.data) {
		return []string{fmt.Sprintf("%s:1: binary content cannot be scanned", p)}
	}
	var out []string
	knownHosts := path.Base(p.member) == "known_hosts"
	for i, line := range strings.Split(string(p.data), "\n") {
		seen := map[string]bool{}
		report := func(host string) {
			if host != "" && !seen[host] && !reservedHost(host) {
				seen[host] = true
				out = append(out, fmt.Sprintf("%s:%d: %s", p, i+1, host))
			}
		}
		text := spaced(line)
		for _, uri := range metadataURIs {
			text = strings.ReplaceAll(text, `"`+uri+`"`, `""`)
		}
		text = strings.ReplaceAll(text, releasesURL, " ")
		text = strings.ReplaceAll(text, redirectText, " ")
		for _, hosts := range [][]string{addresses(text), urlHosts(text), dottedHosts(text)} {
			for _, host := range hosts {
				report(host)
			}
		}
		for _, m := range hostField.FindAllStringSubmatch(text, -1) {
			var host string
			if json.Unmarshal([]byte(m[1]), &host) != nil {
				host = m[1]
			}
			report(portEnd.ReplaceAllString(host, ""))
		}
		if fields := strings.Fields(text); knownHosts && len(fields) > 0 {
			report(fields[0])
		}
	}
	return out
}

// ---- keys and tokens ----

var (
	pemPrivateHeader = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`)
	// minisignSecret is the base64 of a minisign secret key: "Ed", a key
	// derivation ("Sc" or two zero bytes), "B2" and at least 100 more bytes.
	minisignSecret = regexp.MustCompile(`RW(?:RTY0Iy|QAAEIy)[A-Za-z0-9+/]{130,}`)
	// minisignSecretComment is the first line of a minisign secret key file.
	minisignSecretComment = regexp.MustCompile(`(?m)^untrusted comment: (?:minisign|rsign) (?:encrypted |unencrypted )?secret key`)
	// wireGuardPrivate is the private key in a wg-quick configuration.
	wireGuardPrivate = regexp.MustCompile(`(?i)\bPrivateKey\s*=\s*([A-Za-z0-9+/]{43}=)`)

	vectorZip = regexp.MustCompile(`^docs/contracts/testdata/bundle-v3/[a-z0-9-]+/device-bundle\.zip$`)

	// tokens are the forms of access tokens that can be told by their
	// beginning: those of the services that RemoteCC uses, and common ones.
	tokens = []struct {
		what    string
		pattern *regexp.Regexp
	}{
		{"GitHub token", regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})`)},
		{"Bitwarden access token", regexp.MustCompile(`\b0\.[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\.[A-Za-z0-9]{20,}`)},
		{"Cloudflare token", regexp.MustCompile(`\bcf(?:k|ut|at)_[A-Za-z0-9]{30,}`)},
		{"Proxmox token", regexp.MustCompile(`PVEAPIToken=\S+![^\s=]+=[0-9a-f]{8}-`)},
		{"OpenAI or Anthropic key", regexp.MustCompile(`\bsk-[A-Za-z0-9_-]{20,}`)},
		{"AWS access key", regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)},
		{"Google API key", regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}`)},
		{"Slack token", regexp.MustCompile(`\bxox[abeoprs]-[A-Za-z0-9-]{10,}`)},
		{"JSON web token", regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}`)},
		{"bearer token", regexp.MustCompile(`(?i)\bauthorization["']?\s*[:=]\s*["']?(?:bearer|basic|token)\s+[A-Za-z0-9+/._~-]{16,}`)},
	}
)

// allowedDeviceKey reports whether p is the throwaway ssh key of a test
// vector: the vector path, the member name and the encoding must all match.
// The only other private member, wg.key, is bare base64 without any header.
func allowedDeviceKey(p part) bool {
	if !vectorZip.MatchString(p.file) || p.member != "client-key" {
		return false
	}
	// pem.Decode skips a malformed block, so count the headers as well.
	const kind = "OPENSSH PRIVATE KEY"
	if len(pemPrivateHeader.FindAll(p.data, -1)) != 1 || !bytes.HasPrefix(p.data, []byte("-----BEGIN "+kind+"-----\n")) {
		return false
	}
	block, rest := pem.Decode(p.data)
	return block != nil && block.Type == kind && len(block.Headers) == 0 &&
		bytes.HasPrefix(block.Bytes, []byte("openssh-key-v1\x00")) &&
		len(bytes.Trim(rest, "\n")) == 0
}

func privateKeyProblems(p part) []string {
	var out []string
	allowed := allowedDeviceKey(p)
	for i, line := range strings.Split(spaced(string(p.data)), "\n") {
		report := func(what string) { out = append(out, fmt.Sprintf("%s:%d: %s", p, i+1, what)) }
		if minisignSecret.MatchString(line) || minisignSecretComment.MatchString(line) {
			report("minisign secret key")
		}
		if pemPrivateHeader.MatchString(line) && !allowed {
			report("PEM private key")
		}
		for _, m := range wireGuardPrivate.FindAllStringSubmatch(line, -1) {
			if !excepted(p.file, m[1]) {
				report("WireGuard private key")
				break
			}
		}
	}
	if path.Base(p.file) == "wg.key" || path.Base(p.member) == "wg.key" && !vectorZip.MatchString(p.file) {
		if key, err := base64.StdEncoding.DecodeString(string(bytes.TrimSpace(p.data))); err == nil && len(key) == 32 {
			out = append(out, fmt.Sprintf("%s:1: WireGuard private key", p))
		}
	}
	return out
}

// PrivateKeys returns the private keys in a file, which it does not repeat.
func PrivateKeys(name string, data []byte) []string {
	parts, err := expand(name, data)
	if err != nil {
		return []string{err.Error()}
	}
	var out []string
	if isZip(name, data) {
		// A zip can also hold a key in comments, entry names and around its
		// entries. Compressed members do not show here.
		out = privateKeyProblems(part{file: name, data: data})
	}
	for _, p := range parts {
		out = append(out, privateKeyProblems(p)...)
	}
	return out
}
