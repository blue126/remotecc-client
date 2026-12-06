package bundle

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/blue126/remotecc-client/internal/core/codes"
)

// file returns an edit that replaces an inner file; files_sha256 follows.
func file(name string, f func(text string) string) func(*draft) {
	return func(d *draft) { d.files[name] = []byte(f(string(d.files[name]))) }
}

func TestFileDigests(t *testing.T) {
	edits := func(name string) func(*draft) {
		return func(d *draft) {
			// Another well-formed file under the original digest.
			d.m.FilesSHA256 = FilesSHA256{sha(d.files[FileClientKey]), sha(d.files[FileKnownHosts]), sha(d.files[FileWGKey])}
			d.keepDigests = true
			switch name {
			case FileClientKey:
				d.files[name] = sshKeyFile(t, ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, 32)), "")
			case FileKnownHosts:
				d.files[name] = []byte(testGateway + " ssh-ed25519 " + b64(hostKeyBlob("ssh-ed25519", make([]byte, 32))) + "\n")
			case FileWGKey:
				d.files[name] = []byte(b64(bytes.Repeat([]byte{0x50}, 32)) + "\n")
			}
		}
	}
	for _, name := range []string{FileClientKey, FileKnownHosts, FileWGKey} {
		runCasesAt(t, name, []ruleCase{{name, LayerContent, codes.BundleInvalid, edits(name)}})
	}
	runCasesAt(t, FileClientKey, []ruleCase{
		{"swapped digests", LayerContent, codes.BundleInvalid, func(d *draft) {
			d.keepDigests = true
			d.m.FilesSHA256 = FilesSHA256{sha(d.files[FileKnownHosts]), sha(d.files[FileClientKey]), sha(d.files[FileWGKey])}
		}},
	})
}

func TestKnownHostsRules(t *testing.T) {
	const bad, layer = codes.BundleInvalid, LayerContent
	kh := func(f func(string) string) func(*draft) { return file(FileKnownHosts, f) }
	blob := func(b []byte) func(*draft) {
		return kh(func(string) string { return testGateway + " ssh-ed25519 " + b64(b) + "\n" })
	}
	good := hostKeyBlob("ssh-ed25519", make([]byte, 32))
	inside := func(at int, v byte) []byte { b := bytes.Clone(good); b[at] = v; return b }
	runCasesAt(t, FileKnownHosts, []ruleCase{
		{"as issued", 0, codes.OK, func(*draft) {}},
		{"other key", 0, codes.OK, blob(good)},
		{"empty", layer, bad, kh(func(string) string { return "" })},
		{"LF only", layer, bad, kh(func(string) string { return "\n" })},
		{"no LF", layer, bad, kh(func(s string) string { return strings.TrimSuffix(s, "\n") })},
		{"CRLF", layer, bad, kh(func(s string) string { return strings.TrimSuffix(s, "\n") + "\r\n" })},
		{"blank second line", layer, bad, kh(func(s string) string { return s + "\n" })},
		{"same line twice", layer, bad, kh(func(s string) string { return s + s })},
		{"second host line", layer, bad, kh(func(s string) string { return s + knownHostsLine("192.0.2.11") })},
		{"comment line first", layer, bad, kh(func(s string) string { return "# " + marker + "\n" + s })},
		{"comment at the end", layer, bad, kh(func(s string) string { return strings.TrimSuffix(s, "\n") + " " + marker + "\n" })},
		{"other host", layer, bad, kh(func(string) string { return knownHostsLine("192.0.2.11") })},
		{"host prefix", layer, bad, kh(func(string) string { return knownHostsLine(testGateway + "0") })},
		{"host list", layer, bad, kh(func(string) string { return knownHostsLine(testGateway + ",192.0.2.11") })},
		{"host in brackets", layer, bad, kh(func(string) string { return knownHostsLine("[" + testGateway + "]:22") })},
		{"host pattern", layer, bad, kh(func(string) string { return knownHostsLine("*") })},
		{"hashed host", layer, bad, kh(func(string) string { return knownHostsLine("|1|AAAA|AAAA") })},
		{"marker", layer, bad, kh(func(s string) string { return "@cert-authority " + s })},
		{"leading space", layer, bad, kh(func(s string) string { return " " + s })},
		{"two spaces", layer, bad, kh(func(s string) string { return strings.Replace(s, " ", "  ", 1) })},
		{"two spaces before the key", layer, bad, kh(func(s string) string { return strings.Replace(s, "ed25519 ", "ed25519  ", 1) })},
		{"tab", layer, bad, kh(func(s string) string { return strings.Replace(s, " ", "\t", 1) })},
		{"trailing space", layer, bad, kh(func(s string) string { return strings.TrimSuffix(s, "\n") + " \n" })},
		{"other key type", layer, bad, kh(func(s string) string { return strings.Replace(s, "ssh-ed25519", "ssh-rsa", 1) })},
		{"no key", layer, bad, kh(func(string) string { return testGateway + " ssh-ed25519\n" })},
		{"empty key", layer, bad, blob(nil)},
		{"not base64", layer, bad, kh(func(string) string { return testGateway + " ssh-ed25519 " + strings.Repeat("!", 68) + "\n" })},
		{"no canonical base64", layer, bad, kh(func(s string) string { return strings.TrimSuffix(s, "\n")[:len(s)-9] + "\n" + s[len(s)-9:] })},
		{"CR in base64", layer, bad, kh(func(s string) string { return s[:len(s)-9] + "\r" + s[len(s)-9:] })},
		{"short key", layer, bad, blob(good[:50])},
		{"long key", layer, bad, blob(append(bytes.Clone(good), 0))},
		{"31-byte key", layer, bad, blob(hostKeyBlob("ssh-ed25519", make([]byte, 31)))},
		{"blob of another type", layer, bad, blob(hostKeyBlob("ssh-ed25518", make([]byte, 32)))},
		{"blob type length", layer, bad, blob(inside(3, 10))},
		{"blob key length", layer, bad, blob(inside(18, 31))},
	})
}

func TestWGKeyRules(t *testing.T) {
	const layer = LayerContent
	wg := func(f func(string) string) func(*draft) { return file(FileWGKey, f) }
	key := func(raw []byte) func(*draft) {
		return func(d *draft) {
			d.files[FileWGKey] = []byte(b64(raw) + "\n")
			d.m.ClientWireGuardPublicKey = wgPublicOf(t, raw)
		}
	}
	unclamped := bytes.Repeat([]byte{0xFF}, 32)
	runCasesAt(t, FileWGKey, []ruleCase{
		{"as issued", 0, codes.OK, func(*draft) {}},
		{"not clamped", 0, codes.OK, key(unclamped)},
		{"empty", layer, codes.BundleInvalid, wg(func(string) string { return "" })},
		{"LF only", layer, codes.BundleInvalid, wg(func(string) string { return "\n" })},
		{"no LF", layer, codes.BundleInvalid, wg(func(s string) string { return strings.TrimSuffix(s, "\n") })},
		{"CRLF", layer, codes.BundleInvalid, wg(func(s string) string { return strings.TrimSuffix(s, "\n") + "\r\n" })},
		{"two LF", layer, codes.BundleInvalid, wg(func(s string) string { return s + "\n" })},
		{"LF inside", layer, codes.BundleInvalid, wg(func(s string) string { return s[:20] + "\n" + s[20:] })},
		{"leading space", layer, codes.BundleInvalid, wg(func(s string) string { return " " + s })},
		{"no padding", layer, codes.BundleInvalid, wg(func(s string) string { return strings.Replace(s, "=", "", 1) })},
		{"unused bits", layer, codes.BundleInvalid, wg(func(s string) string { return strings.Replace(s, "g=", "h=", 1) })},
		{"31 bytes", layer, codes.BundleInvalid, wg(func(string) string { return b64(make([]byte, 31)) + "\n" })},
		{"33 bytes", layer, codes.BundleInvalid, wg(func(string) string { return b64(make([]byte, 33)) + "\n" })},
		{"not base64", layer, codes.BundleInvalid, wg(func(string) string { return strings.Repeat("!", 44) + "\n" })},
		{"hex", layer, codes.BundleInvalid, wg(func(string) string { return strings.Repeat("0a", 32) + "\n" })},
	})
	runCasesAt(t, "client_wireguard_public_key", []ruleCase{
		{"of another device", layer, codes.ManifestInvalid, wg(func(string) string { return b64(unclamped) + "\n" })},
	})
}

// opensshKey builds an OpenSSH private key by hand, field by field as
// ssh-keygen writes them.
type opensshKey struct {
	cipher, kdf, kdfOptions string
	count                   uint32
	outerPub, innerPub      []byte
	private                 []byte
	check2                  uint32
	comment                 string
	padding                 []byte // nil is the right one
	kind                    string
}

func newOpenSSHKey() opensshKey {
	pub := baseSSH.Public().(ed25519.PublicKey)
	return opensshKey{
		cipher: "none", kdf: "none", count: 1, outerPub: pub, innerPub: pub, private: baseSSH,
		check2: 1, comment: "user@host", kind: "ssh-ed25519",
	}
}

func (k opensshKey) blob() []byte {
	str := func(b []byte, s []byte) []byte { return append(binary.BigEndian.AppendUint32(b, uint32(len(s))), s...) }
	in := binary.BigEndian.AppendUint32(nil, 1)
	in = binary.BigEndian.AppendUint32(in, k.check2)
	in = str(in, []byte(k.kind))
	in = str(in, k.innerPub)
	in = str(in, k.private)
	in = str(in, []byte(k.comment))
	if k.padding != nil {
		in = append(in, k.padding...)
	} else {
		for i := byte(1); len(in)%8 != 0; i++ {
			in = append(in, i)
		}
	}
	out := []byte("openssh-key-v1\x00")
	out = str(out, []byte(k.cipher))
	out = str(out, []byte(k.kdf))
	out = str(out, []byte(k.kdfOptions))
	out = binary.BigEndian.AppendUint32(out, k.count)
	out = str(out, hostKeyBlob("ssh-ed25519", k.outerPub))
	return str(out, in)
}

func pemOf(kind string, data []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: data})
}

func TestClientKeyRules(t *testing.T) {
	const bad, layer = codes.BundleInvalid, LayerContent
	const openssh = "OPENSSH PRIVATE" + " KEY"
	set := func(data []byte) func(*draft) { return func(d *draft) { d.files[FileClientKey] = data } }
	text := func(f func(string) string) func(*draft) { return file(FileClientKey, f) }
	built := func(f func(k *opensshKey)) func(*draft) {
		k := newOpenSSHKey()
		f(&k)
		return set(pemOf(openssh, k.blob()))
	}
	rsaLike, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(baseSSH)
	if err != nil {
		t.Fatal(err)
	}
	const begin, end = "-----BEGIN " + openssh + "-----\n", "-----END " + openssh + "-----\n"
	wrap := func(width int) string {
		body := base64.StdEncoding.EncodeToString(newOpenSSHKey().blob())
		var b strings.Builder
		b.WriteString(begin)
		for len(body) > width {
			b.WriteString(body[:width] + "\n")
			body = body[width:]
		}
		return b.String() + body + "\n" + end
	}
	otherHalf := bytes.Clone(baseSSH)
	copy(otherHalf[32:], ed25519.NewKeyFromSeed(make([]byte, 32))[32:])
	commentLength := func(n uint32) func(*draft) {
		blob := newOpenSSHKey().blob()
		at := bytes.LastIndex(blob, []byte("user@host")) - 4
		if at+4 != 229 {
			t.Fatalf("comment at %d", at+4)
		}
		binary.BigEndian.PutUint32(blob[at:], n)
		return set(pemOf(openssh, blob))
	}

	runCasesAt(t, FileClientKey, []ruleCase{
		{"as issued", 0, codes.OK, func(*draft) {}},
		{"built by hand", 0, codes.OK, built(func(*opensshKey) {})},
		{"ssh-keygen line width", 0, codes.OK, set([]byte(wrap(70)))},

		{"empty", layer, bad, set(nil)},
		{"not PEM", layer, bad, set([]byte(marker))},
		{"empty body", layer, bad, set([]byte(begin + end))},
		{"no final LF", layer, bad, text(func(s string) string { return strings.TrimSuffix(s, "\n") })},
		{"two final LF", layer, bad, text(func(s string) string { return s + "\n" })},
		{"CRLF", layer, bad, text(func(s string) string { return strings.ReplaceAll(s, "\n", "\r\n") })},
		{"final CRLF", layer, bad, text(func(s string) string { return strings.TrimSuffix(s, "\n") + "\r\n" })},
		{"one CR", layer, bad, text(func(s string) string { return strings.Replace(s, "\n", "\r\n", 1) })},
		{"CR in the body", layer, bad, text(func(s string) string { return s[:80] + "\r" + s[80:] })},
		{"blank line first", layer, bad, text(func(s string) string { return "\n" + s })},
		{"space first", layer, bad, text(func(s string) string { return " " + s })},
		{"text first", layer, bad, text(func(s string) string { return marker + "\n" + s })},
		{"BOM first", layer, bad, text(func(s string) string { return "\ufeff" + s })},
		{"text after", layer, bad, text(func(s string) string { return s + marker + "\n" })},
		{"space after BEGIN", layer, bad, text(func(s string) string { return strings.Replace(s, "-----\n", "----- \n", 1) })},
		{"space after END", layer, bad, text(func(s string) string { return strings.TrimSuffix(s, "\n") + " \n" })},
		{"END line twice", layer, bad, text(func(s string) string { return s + end })},
		{"BEGIN line twice", layer, bad, text(func(s string) string { return begin + s })},
		{"two keys", layer, bad, text(func(s string) string { return s + s })},
		{"malformed key first", layer, bad, text(func(s string) string { return begin + "!\n" + end + s })},
		{"malformed key after", layer, bad, text(func(s string) string { return s + begin + "!\n" + end })},
		{"PEM header", layer, bad, text(func(s string) string { return strings.Replace(s, begin, begin+"Comment: x\n\n", 1) })},
		{"END of another type", layer, bad, text(func(s string) string { return strings.Replace(s, end, "-----END X-----\n", 1) })},
		{"other PEM type", layer, bad, set(pemOf("PRIVATE"+" KEY", newOpenSSHKey().blob()))},
		{"PKCS8 ed25519", layer, bad, set(pemOf("PRIVATE"+" KEY", pkcs8))},
		{"PKCS8 in an OpenSSH frame", layer, bad, set(pemOf(openssh, pkcs8))},
		{"not base64", layer, bad, set([]byte(begin + "!!!!\n" + end))},
		{"unused bits set", layer, bad, func(d *draft) {
			// The blob is 242 bytes, so the body ends in one "=" and its
			// last character carries 2 unused bits, which must be zero.
			const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
			body := []byte(base64.StdEncoding.EncodeToString(newOpenSSHKey().blob()))
			if !bytes.HasSuffix(body, []byte("=")) || bytes.HasSuffix(body, []byte("==")) {
				t.Fatalf("body does not end in one =: %q", body[len(body)-4:])
			}
			last := len(body) - 2
			body[last] = alphabet[strings.IndexByte(alphabet, body[last])|1]
			d.files[FileClientKey] = []byte(begin + string(body) + "\n" + end)
		}},

		{"with passphrase", layer, bad, set(sshKeyFile(t, baseSSH, "passphrase"))},
		{"ECDSA", layer, bad, set(sshKeyFile(t, rsaLike, ""))},
		{"cipher without passphrase data", layer, bad, built(func(k *opensshKey) { k.cipher = "aes256-ctr" })},
		{"kdf without cipher", layer, bad, built(func(k *opensshKey) { k.kdf = "bcrypt" })},
		{"kdf options", layer, bad, built(func(k *opensshKey) { k.kdfOptions = "x" })},
		{"no keys", layer, bad, built(func(k *opensshKey) { k.count = 0 })},
		{"two keys inside", layer, bad, built(func(k *opensshKey) { k.count = 2 })},
		{"check numbers differ", layer, bad, built(func(k *opensshKey) { k.check2 = 2 })},
		{"wrong padding", layer, bad, built(func(k *opensshKey) { k.padding = []byte{1, 2, 3, 5} })},
		{"no padding", layer, bad, built(func(k *opensshKey) { k.padding = []byte{} })},
		{"unaligned padding", layer, bad, built(func(k *opensshKey) { k.padding = []byte{1, 2, 3} })},
		{"over-long padding", layer, bad, built(func(k *opensshKey) { k.padding = []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12} })},
		{"padding of an aligned section", layer, bad, built(func(k *opensshKey) { k.comment, k.padding = "12345", []byte{1, 2, 3, 4, 5, 6, 7, 8} })},
		{"bytes after the padding", layer, bad, built(func(k *opensshKey) { k.padding = []byte{1, 2, 3, 4, 0, 0, 0, 0, 0, 0, 0, 0} })},
		{"byte after the blob", layer, bad, set(pemOf(openssh, append(newOpenSSHKey().blob(), 0)))},
		{"second blob", layer, bad, set(pemOf(openssh, append(newOpenSSHKey().blob(), newOpenSSHKey().blob()...)))},
		{"outer public key of another key", layer, bad, built(func(k *opensshKey) { k.outerPub = otherHalf[32:] })},
		{"outer public key short", layer, bad, built(func(k *opensshKey) { k.outerPub = k.outerPub[:31] })},
		{"inner public key of another key", layer, bad, built(func(k *opensshKey) { k.innerPub = otherHalf[32:] })},
		{"inner public key short", layer, bad, built(func(k *opensshKey) { k.innerPub = k.innerPub[:31] })},
		{"inner public key empty", layer, bad, built(func(k *opensshKey) { k.innerPub = nil })},
		{"comment length one past the end", layer, bad, commentLength(uint32(len(newOpenSSHKey().blob()) - 229 + 1))},
		{"comment length one short", layer, bad, commentLength(uint32(len("user@host") - 1))},
		{"comment length huge", layer, bad, commentLength(1 << 31)},
		{"comment length maximal", layer, bad, commentLength(1<<32 - 1)},
		{"comment length zero", layer, bad, commentLength(0)},
		{"unknown kind", layer, bad, built(func(k *opensshKey) { k.kind = "ssh-ed448" })},
		{"seed only", layer, bad, built(func(k *opensshKey) { k.private = baseSSH[:32] })},
		{"empty private key", layer, bad, built(func(k *opensshKey) { k.private = nil })},
		{"public suffix of another key", layer, bad, built(func(k *opensshKey) { k.private = otherHalf })},
		{"cut blob", layer, bad, set(pemOf(openssh, newOpenSSHKey().blob()[:100]))},
		{"magic only", layer, bad, set(pemOf(openssh, []byte("openssh-key-v1\x00")))},
	})
}

func TestClientKeyComments(t *testing.T) {
	const openssh = "OPENSSH PRIVATE" + " KEY"
	for _, comment := range []string{"", "1", "12", "123", "1234", "12345", "123456", "1234567", "12345678", "员工 键", "a\x00b", strings.Repeat("c", 1000)} {
		block, err := ssh.MarshalPrivateKey(baseSSH, comment)
		if err != nil {
			t.Fatal(err)
		}
		if !validClientKey(pem.EncodeToMemory(block)) {
			t.Errorf("x/crypto/ssh key with comment %q rejected", comment)
		}
		k := newOpenSSHKey()
		k.comment = comment
		if !validClientKey(pemOf(openssh, k.blob())) {
			t.Errorf("hand-built key with comment %q rejected", comment)
		}
	}
	// Any cut is rejected, without a panic.
	blob := newOpenSSHKey().blob()
	for n := range blob {
		if validClientKey(pemOf(openssh, blob[:n])) {
			t.Errorf("blob cut to %d bytes accepted", n)
		}
	}
	// So is any single changed byte outside the comment: the seed has to fit
	// the public keys, and each check integer the other one.
	for n := range blob {
		changed := bytes.Clone(blob)
		changed[n] ^= 1
		inComment := n >= 229 && n < 229+len("user@host")
		if validClientKey(pemOf(openssh, changed)) != inComment {
			t.Errorf("changed byte %d: accepted = %v", n, !inComment)
		}
	}
}

func TestIssuedAtRules(t *testing.T) {
	for layer, list := range map[Layer][]string{
		0: {
			"2026-11-20T08:00:00Z", "0001-01-01T00:00:00Z", "9999-12-31T23:59:59Z", "2024-02-29T00:00:00Z", "2000-02-29T00:00:00Z",
		},
		LayerContent: {
			"0000-01-01T00:00:00Z", "2026-00-01T00:00:00Z", "2026-13-01T00:00:00Z", "2026-01-00T00:00:00Z", "2026-01-32T00:00:00Z",
			"2026-02-29T00:00:00Z", "2026-02-30T00:00:00Z", "2100-02-29T00:00:00Z", "2026-04-31T00:00:00Z",
			"2026-01-01T24:00:00Z", "2026-01-01T00:60:00Z", "2026-01-01T00:00:60Z", "2026-12-31T23:59:60Z",
		},
		LayerSchema: {
			"2026-11-20T08:00:00.5Z", "2026-11-20T08:00:00,5Z", "2026-11-20T08:00:00+00:00", "2026-11-20t08:00:00z", "2026-11-20", "",
		},
	} {
		for _, v := range list {
			runCasesAt(t, "issued_at", []ruleCase{{v, layer, codes.ManifestInvalid, func(d *draft) { d.m.IssuedAt = v }}})
		}
	}
}

func TestEndpointNameRules(t *testing.T) {
	name := func(v string) func(*draft) { return func(d *draft) { d.m.Endpoints[1].Name = v } }
	cases := []ruleCase{
		{"one code point", 0, codes.OK, name("线")},
		{"32 code points", 0, codes.OK, name(strings.Repeat("线", 32))},
		{"32 code points outside the BMP", 0, codes.OK, name(strings.Repeat("\U0001F600", 32))},
		{"punctuation", 0, codes.OK, name("a-b_c.d/é！")},
		{"format character", 0, codes.OK, name("a\u200bb")}, // neither White_Space nor Cc
		{"same letter, other form", 0, codes.OK, func(d *draft) { d.m.Endpoints[0].Name, d.m.Endpoints[1].Name = "\u00e9", "e\u0301" }},
		{"other case", 0, codes.OK, func(d *draft) { d.m.Endpoints[0].Name, d.m.Endpoints[1].Name = "a", "A" }},
		{"empty", LayerContent, codes.ManifestInvalid, name("")},
		{"33 code points", LayerContent, codes.ManifestInvalid, name(strings.Repeat("线", 33))},
		{"33 letters", LayerContent, codes.ManifestInvalid, name(strings.Repeat("a", 33))},
		{"duplicate", LayerContent, codes.ManifestInvalid, name("主线路")},
		{"duplicate after unescaping", LayerContent, codes.ManifestInvalid, func(d *draft) {
			d.editRaw = replace(t, `"备用线路"`, `"\u4e3b\u7ebf\u8def"`)
		}},
		{"duplicate of the third", LayerContent, codes.ManifestInvalid, func(d *draft) {
			d.m.Endpoints = append(d.m.Endpoints, Endpoint{"备用线路", "c.test"})
		}},
		{"duplicate of the first in the third", LayerContent, codes.ManifestInvalid, func(d *draft) {
			d.m.Endpoints = append(d.m.Endpoints, Endpoint{"主线路", "c.test"})
		}},
		{"same host", 0, codes.OK, func(d *draft) { d.m.Endpoints[1].Host = d.m.Endpoints[0].Host }},
		{"first name", LayerContent, codes.ManifestInvalid, func(d *draft) { d.m.Endpoints[0].Name = "a b" }},
	}
	// White_Space and Cc.
	for _, r := range []rune{
		'\t', '\n', '\v', '\f', '\r', ' ', 0x85, 0xA0, 0x1680, 0x2000, 0x2003, 0x200A, 0x2028, 0x2029, 0x202F, 0x205F, 0x3000,
		0x00, 0x01, 0x1B, 0x1F, 0x7F, 0x80, 0x9F,
	} {
		for _, v := range []string{string(r), "a" + string(r) + "b", "a" + string(r)} {
			cases = append(cases, ruleCase{fmt.Sprintf("%+q", v), LayerContent, codes.ManifestInvalid, name(v)})
		}
	}
	runCasesAt(t, "endpoints.name", cases)
}

func TestHostRules(t *testing.T) {
	label63 := strings.Repeat("a", 63)
	long := strings.Repeat(label63+".", 3) + strings.Repeat("a", 56) + ".test" // 253
	for layer, list := range map[Layer][]string{
		0: {
			"hub.example.com", "a.b", "1.a", "1.2.3.4.a", "x--y.test", "a.1b", "a.0x1", "203.0.113.30", "0.0.0.0", "255.255.255.255",
			label63 + ".test", long, "xn--a.test",
		},
		LayerContent: { // the pattern lets these through
			"203.0.113.030", "203.0.113.00", "203.0.113.256", "203.0.113", "203.0.113.1.1", "1.2", "a.1", "hub.example.123", "03.0.113.30",
			"a.203.0.113.30", "1.2.3.4a.5", "203.0.113.99999999999999999999",
		},
		LayerSchema: {
			"", "hub", "hub.example.com.", ".hub.example.com", "hub..com", "-a.test", "a-.test", "a.test-", "Hub.example.com", "a_b.test",
			"hub.example.com:51824", "203.0.113.30:51824", "203.0.113.30/32", "[2001:db8::1]", "2001:db8::1", " a.test", "a.test ", "a.test\n",
			"线路.test", label63 + "a.test", "a" + long, "123",
		},
	} {
		for _, v := range list {
			for _, at := range []int{0, 1} {
				runCasesAt(t, "endpoints.host", []ruleCase{{fmt.Sprintf("%d %q", at, v), layer, codes.ManifestInvalid, func(d *draft) { d.m.Endpoints[at].Host = v }}})
			}
		}
	}
}

func TestDerivedValues(t *testing.T) {
	const bad, layer = codes.ManifestInvalid, LayerContent
	address := func(v string) func(*draft) { return func(d *draft) { d.m.WireGuardAddress = v } }
	runCases(t, []ruleCase{
		{"other device", 0, codes.OK, func(d *draft) {
			d.m.DeviceID, d.m.SSHAlias, d.m.TunnelName = "a-1", "oci-hub-a-1", TunnelName("a-1")
		}},
		{"other gateway", 0, codes.OK, func(d *draft) {
			d.m.SSHGateway, d.m.DesktopURL = "192.0.2.99", "https://192.0.2.99:8443/"
			d.files[FileKnownHosts] = []byte(knownHostsLine("192.0.2.99"))
		}},
	})
	runCasesAt(t, "ssh_alias", []ruleCase{
		{"ssh_alias of another device", layer, bad, func(d *draft) { d.m.SSHAlias = "oci-hub-other" }},
		{"ssh_alias longer", layer, bad, func(d *draft) { d.m.SSHAlias += "x" }},
	})
	runCasesAt(t, "tunnel_name", []ruleCase{
		{"tunnel_name of another device", layer, bad, func(d *draft) { d.m.TunnelName = TunnelName("other") }},
	})
	runCasesAt(t, "desktop_url", []ruleCase{
		{"desktop_url elsewhere", layer, bad, func(d *draft) { d.m.DesktopURL = "https://192.0.2.11:8443/" }},
		{"desktop_url with gateway as prefix", layer, bad, func(d *draft) { d.m.DesktopURL = "https://192.0.2.100:8443/" }},
	})
	runCasesAt(t, "client_wireguard_public_key", []ruleCase{
		{"public key of another device", layer, bad, func(d *draft) { d.m.ClientWireGuardPublicKey = d.m.WireGuardPublicKey }},
	})
	runCasesAt(t, "wireguard_address", []ruleCase{
		{"address", 0, codes.OK, address("203.0.113.1/32")},
		{"address after 127", 0, codes.OK, address("128.0.0.1/32")},
		{"address before 127", 0, codes.OK, address("126.255.255.255/32")},
		{"address near link-local", 0, codes.OK, address("169.253.0.1/32")},
		{"address before multicast", 0, codes.OK, address("223.255.255.255/32")},
		{"address after multicast", 0, codes.OK, address("240.0.0.1/32")},
		{"address near unspecified", 0, codes.OK, address("0.0.0.1/32")},
		{"gateway", layer, bad, address(testGateway + "/32")},
		{"loopback", layer, bad, address("127.0.0.1/32")},
		{"loopback end", layer, bad, address("127.255.255.255/32")},
		{"link-local", layer, bad, address("169.254.0.1/32")},
		{"link-local end", layer, bad, address("169.254.255.255/32")},
		{"multicast", layer, bad, address("224.0.0.1/32")},
		{"multicast end", layer, bad, address("239.255.255.255/32")},
		{"unspecified", layer, bad, address("0.0.0.0/32")},
		{"wider prefix", LayerSchema, bad, address("198.51.100.20/24")},
		{"no prefix", LayerSchema, bad, address("198.51.100.20")},
		{"leading zero", LayerSchema, bad, address("198.51.100.020/32")},
	})
}

func FuzzInnerFiles(f *testing.F) {
	base := newDraft(f).files
	f.Add(base[FileClientKey], base[FileKnownHosts], base[FileWGKey])
	f.Add(sshKeyFile(f, baseSSH, "passphrase"), []byte("x"), []byte("\n"))
	f.Fuzz(func(t *testing.T, client, known, wg []byte) {
		if validClientKey(client) && (bytes.Count(client, []byte("-----")) != 4 || bytes.IndexByte(client, '\r') >= 0) {
			t.Errorf("client-key accepted: %q", client)
		}
		if validKnownHosts(known, testGateway) && (bytes.Count(known, []byte("\n")) != 1 || len(known) != len(base[FileKnownHosts])) {
			t.Errorf("known_hosts accepted: %q", known)
		}
		if pub, ok := wgPublicKey(wg); ok && (len(wg) != 45 || len(pub) != 32) {
			t.Errorf("wg.key accepted: %q", wg)
		}
	})
}
