package trust

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/blake2b"
)

const officialDir = "../../../docs/contracts/testdata/minisign"

func official(t testing.TB, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(officialDir, name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// testKey signs in tests. Its key is derived from a fixed seed.
type testKey struct {
	id   KeyID
	priv ed25519.PrivateKey
}

func newTestKey(n byte) testKey {
	return testKey{
		id:   KeyID{n, 2, 3, 4, 5, 6, 7, 8},
		priv: ed25519.NewKeyFromSeed(bytes.Repeat([]byte{n}, ed25519.SeedSize)),
	}
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func (k testKey) file() []byte {
	raw := append([]byte("Ed"), k.id[:]...)
	return []byte(untrustedPrefix + "x\n" + b64(append(raw, k.priv.Public().(ed25519.PublicKey)...)) + "\n")
}

func (k testKey) public(t testing.TB) PublicKey {
	t.Helper()
	p, err := ParsePublicKey(k.file())
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// sign writes a signature that names key id.
func (k testKey) sign(message []byte, alg string, id KeyID, trusted string) []byte {
	signed := message
	if alg == "ED" {
		sum := blake2b.Sum512(message)
		signed = sum[:]
	}
	sig := ed25519.Sign(k.priv, signed)
	global := ed25519.Sign(k.priv, append(bytes.Clone(sig), trusted...))
	line := append(append([]byte(alg), id[:]...), sig...)
	return []byte(untrustedPrefix + "y\n" + b64(line) + "\n" + trustedPrefix + trusted + "\n" + b64(global) + "\n")
}

func setOf(t testing.TB, keys ...testKey) BundleKeys {
	t.Helper()
	var list []PublicKey
	for _, k := range keys {
		list = append(list, k.public(t))
	}
	set, err := NewBundleKeys(list...)
	if err != nil {
		t.Fatal(err)
	}
	return set
}

func TestOfficialMinisignVectors(t *testing.T) {
	pub, err := ParsePublicKey(official(t, "minisign.pub"))
	if err != nil {
		t.Fatal(err)
	}
	// The tool writes the id it displays into the comment.
	if !strings.Contains(string(official(t, "minisign.pub")), " "+pub.ID().String()+"\n") {
		t.Errorf("key id = %s, not the one in the key file's comment", pub.ID())
	}
	set, err := NewBundleKeys(pub)
	if err != nil {
		t.Fatal(err)
	}
	message := official(t, "message")
	if len(message) != 20 {
		t.Fatalf("message has %d bytes", len(message))
	}
	for name, want := range map[string]error{
		"message.minisig":        nil,
		"message.custom.minisig": nil,
		"message.legacy.minisig": ErrSignature,
	} {
		sig := official(t, name)
		if err := set.Verify(message, sig); err != want {
			t.Errorf("%s: %v, want %v", name, err, want)
		}
		if err := set.Verify(append(bytes.Clone(message), '\n'), sig); err != ErrSignature {
			t.Errorf("%s over another message: %v", name, err)
		}
	}

	// The legacy vector is rejected for its algorithm alone: its signature
	// is valid for the raw message.
	lines, _ := splitLines(official(t, "message.legacy.minisig"), 4)
	raw, ok := decodeBase64(lines[1], signatureLineSize)
	if !ok || string(raw[:2]) != "Ed" || !ed25519.Verify(pub.key, message, raw[10:]) {
		t.Error("the legacy vector is not a valid legacy signature")
	}
}

func TestSigningSample(t *testing.T) {
	// The sample in signing.md, whose key id is displayed as below.
	doc, err := os.ReadFile("../../../docs/contracts/signing.md")
	if err != nil {
		t.Fatal(err)
	}
	block := func(name string) string {
		_, rest, ok := strings.Cut(string(doc), "<!-- sample:"+name+" -->\n```text\n")
		text, _, end := strings.Cut(rest, "```")
		if !ok || !end {
			t.Fatalf("no sample %s", name)
		}
		return text
	}
	pub, err := ParsePublicKey([]byte(block("public-key")))
	if err != nil {
		t.Fatal(err)
	}
	if pub.ID().String() != "0123456789ABCDEF" || pub.ID() != (KeyID{0xEF, 0xCD, 0xAB, 0x89, 0x67, 0x45, 0x23, 0x01}) {
		t.Errorf("key id = %s", pub.ID())
	}
	set, err := NewBundleKeys(pub)
	if err != nil {
		t.Fatal(err)
	}
	if err := set.Verify([]byte(strings.TrimSuffix(block("message"), "\n")), []byte(block("signature"))); err != nil {
		t.Error(err)
	}
}

func TestParsePublicKey(t *testing.T) {
	k := newTestKey(1)
	good := string(k.file())
	comment, line, _ := strings.Cut(good, "\n")
	line = strings.TrimSuffix(line, "\n")
	raw, _ := base64.StdEncoding.DecodeString(line)
	build := func(b []byte) string { return comment + "\n" + b64(b) + "\n" }
	algorithm := bytes.Clone(raw)
	algorithm[1] = 'D'

	for name, text := range map[string]string{
		"as written":    good,
		"empty comment": untrustedPrefix + "\n" + line + "\n",
	} {
		p, err := ParsePublicKey([]byte(text))
		if err != nil || p.ID() != k.id || !bytes.Equal(p.key, k.priv.Public().(ed25519.PublicKey)) {
			t.Errorf("%s: %v, %v", name, p.ID(), err)
		}
	}
	for name, text := range map[string]string{
		"empty":             "",
		"no comment":        line + "\n",
		"wrong prefix":      "Untrusted comment: x\n" + line + "\n",
		"no final LF":       strings.TrimSuffix(good, "\n"),
		"CRLF":              strings.ReplaceAll(good, "\n", "\r\n"),
		"third line":        good + "\n",
		"two keys":          good + good,
		"space before":      comment + "\n " + line + "\n",
		"space after":       comment + "\n" + line + " \n",
		"CR inside base64":  comment + "\n" + line[:8] + "\r" + line[8:] + "\n",
		"LF inside base64":  comment + "\n" + line[:8] + "\n" + line[8:] + "\n",
		"not base64":        comment + "\n" + "!" + line[1:] + "\n",
		"url alphabet":      comment + "\n" + strings.Repeat("_", len(line)) + "\n",
		"short":             build(raw[:41]),
		"long":              build(append(bytes.Clone(raw), 0)),
		"prehash algorithm": build(algorithm),
	} {
		if p, err := ParsePublicKey([]byte(text)); err != ErrPublicKey || p.key != nil {
			t.Errorf("%s: error %v, want ErrPublicKey", name, err)
		}
	}
}

// TestCanonicalBase64 covers lengths whose last character has unused bits;
// the 42 bytes of a key line have none.
func TestCanonicalBase64(t *testing.T) {
	for size, texts := range map[int][2]string{
		1: {"AA==", "AB=="},
		2: {"AAA=", "AAB="},
	} {
		if _, ok := decodeBase64([]byte(texts[0]), size); !ok {
			t.Errorf("%s rejected", texts[0])
		}
		if _, ok := decodeBase64([]byte(texts[1]), size); ok {
			t.Errorf("%s accepted", texts[1])
		}
	}
	for _, text := range []string{"AAA", "AA\nA=", "AA=A", "A A=", "AAA=\n", "AA=="} {
		if _, ok := decodeBase64([]byte(text), 2); ok {
			t.Errorf("%q accepted as 2 bytes", text)
		}
	}
}

func TestBundleKeys(t *testing.T) {
	a, b := newTestKey(1), newTestKey(2)
	sameID := newTestKey(3)
	sameID.id = a.id
	if _, err := NewBundleKeys(a.public(t), b.public(t), sameID.public(t)); err != ErrDuplicateKeyID {
		t.Errorf("duplicate key id: %v", err)
	}
	if _, err := NewBundleKeys(a.public(t), a.public(t)); err != ErrDuplicateKeyID {
		t.Errorf("same key twice: %v", err)
	}
	if _, err := NewBundleKeys(a.public(t), PublicKey{}); err != ErrPublicKey {
		t.Errorf("zero key: %v", err)
	}

	// The set holds its own copies.
	message := []byte("m")
	file := a.file()
	pub, err := ParsePublicKey(file)
	if err != nil {
		t.Fatal(err)
	}
	list := []PublicKey{pub}
	set, err := NewBundleKeys(list...)
	if err != nil {
		t.Fatal(err)
	}
	clear(file)
	clear(pub.key)
	list[0] = b.public(t)
	if err := set.Verify(message, a.sign(message, "ED", a.id, "c")); err != nil {
		t.Errorf("after changing the inputs: %v", err)
	}
}

func TestKeySetText(t *testing.T) {
	a, b := newTestKey(1), newTestKey(2)
	text := string(a.file()) + string(b.file())
	set, err := parseBundleKeys(text)
	if err != nil || len(set.keys) != 2 {
		t.Errorf("two keys: %d, %v", len(set.keys), err)
	}
	for name, text := range map[string]string{
		"odd lines": text + "untrusted comment: z\n", "no final LF": strings.TrimSuffix(text, "\n"),
		"blank line": string(a.file()) + "\n" + string(b.file()), "duplicate": text + string(a.file()),
	} {
		if set, err := parseBundleKeys(text); err == nil || len(set.keys) != 0 {
			t.Errorf("%s accepted", name)
		}
	}
}

// builtInBundleKeyIDs are the key ids of embeddedBundleKeys, in ascending order.
// Whoever changes the keys changes this line too, so that no key comes in or
// goes unseen.
var builtInBundleKeyIDs = []string{"A02AEA0A9D7907C6"}

func TestEmbeddedBundleKeys(t *testing.T) {
	set, err := parseBundleKeys(embeddedBundleKeys)
	if err != nil {
		t.Fatalf("the embedded key set is malformed: %v", err)
	}
	embedded := EmbeddedBundleKeys()
	if n := len(embedded.keys); n != len(set.keys) {
		t.Errorf("the embedded set has %d keys, the constant %d", n, len(set.keys))
	}
	var ids []string
	for id := range embedded.keys {
		ids = append(ids, id.String())
	}
	slices.Sort(ids)
	if !slices.Equal(ids, builtInBundleKeyIDs) || len(ids) == 0 {
		t.Errorf("embedded key ids = %q, want %q", ids, builtInBundleKeyIDs)
	}
	k := newTestKey(1)
	for name, set := range map[string]BundleKeys{"embedded": EmbeddedBundleKeys(), "zero": {}, "empty": setOf(t)} {
		if err := set.Verify([]byte("m"), k.sign([]byte("m"), "ED", k.id, "c")); err != ErrSignature {
			t.Errorf("%s set: %v", name, err)
		}
	}
}

func TestKeySelection(t *testing.T) {
	a, b, c := newTestKey(1), newTestKey(2), newTestKey(3)
	set := setOf(t, a, b)
	m := []byte("message")
	for name, tc := range map[string]struct {
		sig []byte
		ok  bool
	}{
		"names A, signed by A":            {a.sign(m, "ED", a.id, "c"), true},
		"names B, signed by B":            {b.sign(m, "ED", b.id, "c"), true},
		"names B, signed by A":            {a.sign(m, "ED", b.id, "c"), false},
		"names A, signed by B":            {b.sign(m, "ED", a.id, "c"), false},
		"names unknown, signed by A":      {a.sign(m, "ED", c.id, "c"), false},
		"names unknown, signed by itself": {c.sign(m, "ED", c.id, "c"), false},
	} {
		err := set.Verify(m, tc.sig)
		if tc.ok && err != nil || !tc.ok && err != ErrSignature {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestVerifyFormat(t *testing.T) {
	k := newTestKey(1)
	set := setOf(t, k)
	m := []byte("message")
	good := string(k.sign(m, "ED", k.id, "timestamp:1"))
	l := strings.SplitAfter(good, "\n") // 4 lines and an empty rest
	join := func(parts ...string) string { return strings.Join(parts, "") }
	trim := func(s string) string { return strings.TrimSuffix(s, "\n") }
	signed := func(trusted string) string { return string(k.sign(m, "ED", k.id, trusted)) }

	for name, sig := range map[string]string{
		"as written":              good,
		"other untrusted comment": join("untrusted comment: key 0\n", l[1], l[2], l[3]),
		"empty untrusted comment": join("untrusted comment: \n", l[1], l[2], l[3]),
		"spaces around":           signed("  a b  "),
		"only spaces":             signed("   "),
		"tab around":              signed("\ta\t"),
		"empty trusted comment":   signed(""),
		"no UTF-8":                signed("\xff\xfe"),
		"CR inside":               signed("a\rb"),
	} {
		if err := set.Verify(m, []byte(sig)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}

	for name, sig := range map[string]string{
		"empty":                    "",
		"CRLF":                     strings.ReplaceAll(good, "\n", "\r\n"),
		"CRLF after trusted":       join(l[0], l[1], trim(l[2])+"\r\n", l[3]),
		"CRLF after untrusted":     join(trim(l[0])+"\r\n", l[1], l[2], l[3]),
		"CRLF signed":              signed("a\r"),
		"fifth line":               good + "x\n",
		"blank fifth line":         good + "\n",
		"data after LF":            good + "x",
		"blank first line":         "\n" + good,
		"no final LF":              trim(good),
		"three lines":              join(l[0], l[1], l[2]),
		"two lines":                join(l[0], l[1]),
		"untrusted prefix":         join("untrusted comment:x\n", l[1], l[2], l[3]),
		"trusted prefix":           join(l[0], l[1], "trusted  "+l[2], l[3]),
		"trusted prefix no space":  join(l[0], l[1], "trusted comment:"+l[2][len(trustedPrefix):], l[3]),
		"trusted prefix case":      join(l[0], l[1], "Trusted"+l[2][7:], l[3]),
		"trusted comment trimmed":  strings.Replace(signed(" a "), " a \n", "a\n", 1),
		"trusted comment extended": join(l[0], l[1], trim(l[2])+" \n", l[3]),
		"space before signature":   join(l[0], " "+l[1], l[2], l[3]),
		"space after signature":    join(l[0], trim(l[1])+" \n", l[2], l[3]),
		"space after global":       join(l[0], l[1], l[2], trim(l[3])+" \n"),
		"CR inside global":         join(l[0], l[1], l[2], l[3][:4]+"\r"+l[3][4:]),
		"global cut":               join(l[0], l[1], l[2], l[3][4:]),
		"signature line cut":       join(l[0], l[1][4:], l[2], l[3]),
		"lines swapped":            join(l[0], l[3], l[2], l[1]),
		"legacy":                   string(k.sign(m, "Ed", k.id, "c")),
		"other algorithm":          string(k.sign(m, "eD", k.id, "c")),
	} {
		if err := set.Verify(m, []byte(sig)); err != ErrSignature {
			t.Errorf("%s: %v, want ErrSignature", name, err)
		}
	}

	// The unused bits of the last characters: 74 and 64 bytes leave 2 and 4.
	for at, line := range map[int]string{1: trim(l[1]), 3: trim(l[3])} {
		i := strings.IndexByte(line, '=') - 1
		alphabet := "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
		flipped := alphabet[strings.IndexByte(alphabet, line[i])+1]
		changed := line[:i] + string(flipped) + line[i+1:]
		x, errX := base64.StdEncoding.DecodeString(line)
		y, errY := base64.StdEncoding.DecodeString(changed)
		if errX != nil || errY != nil || !bytes.Equal(x, y) {
			t.Fatalf("line %d: the changed base64 does not decode to the same bytes", at)
		}
		lines := []string{l[0], l[1], l[2], l[3]}
		lines[at] = changed + "\n"
		if err := set.Verify(m, []byte(join(lines...))); err != ErrSignature {
			t.Errorf("line %d with unused bits set: %v", at, err)
		}
	}

	// The algorithm is in no signed input, so relabelling a valid prehashed
	// signature leaves only the label wrong.
	for _, alg := range []string{"Ed", "eD", "ed", "\x00\x00"} {
		raw, _ := decodeBase64([]byte(trim(l[1])), signatureLineSize)
		relabelled := join(l[0], b64(append([]byte(alg), raw[2:]...))+"\n", l[2], l[3])
		if err := set.Verify(m, []byte(relabelled)); err != ErrSignature {
			t.Errorf("relabelled as %q: %v", alg, err)
		}
	}

	// Each half of the signature counts on its own.
	other := k.sign([]byte("other"), "ED", k.id, "timestamp:1")
	ol := strings.SplitAfter(string(other), "\n")
	for name, sig := range map[string]string{
		"signature of another message": string(other),
		"global of another signature":  join(l[0], l[1], l[2], ol[3]),
		"signature line exchanged":     join(l[0], ol[1], l[2], l[3]),
	} {
		if err := set.Verify(m, []byte(sig)); err != ErrSignature {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A valid primary signature with a global one by another known key.
	b := newTestKey(2)
	raw, _ := decodeBase64([]byte(trim(l[1])), signatureLineSize)
	foreign := ed25519.Sign(b.priv, append(bytes.Clone(raw[10:]), "timestamp:1"...))
	if err := setOf(t, k, b).Verify(m, []byte(join(l[0], l[1], l[2], b64(foreign)+"\n"))); err != ErrSignature {
		t.Errorf("global signature by another key: %v", err)
	}
}

func TestErrorsCarryNoInput(t *testing.T) {
	const marker = "zz-marker"
	k := newTestKey(1)
	_, err := ParsePublicKey([]byte(marker))
	for _, e := range []error{err, setOf(t, k).Verify(nil, []byte(marker)), ErrDuplicateKeyID} {
		if strings.Contains(e.Error(), marker) || errors.Unwrap(e) != nil {
			t.Errorf("%v", e)
		}
	}
}

func FuzzVerify(f *testing.F) {
	for _, n := range []string{"message.minisig", "message.custom.minisig", "message.legacy.minisig"} {
		f.Add(official(f, n))
	}
	pub, err := ParsePublicKey(official(f, "minisign.pub"))
	if err != nil {
		f.Fatal(err)
	}
	set, err := NewBundleKeys(pub)
	if err != nil {
		f.Fatal(err)
	}
	accepted := map[string]bool{}
	for _, n := range []string{"message.minisig", "message.custom.minisig"} {
		_, rest, _ := strings.Cut(string(official(f, n)), "\n")
		accepted[rest] = true
	}
	message := official(f, "message")
	f.Fuzz(func(t *testing.T, sig []byte) {
		switch err := set.Verify(message, sig); err {
		case ErrSignature:
		case nil:
			// Only the untrusted comment may differ.
			if _, rest, _ := strings.Cut(string(sig), "\n"); !accepted[rest] {
				t.Errorf("accepted %q", sig)
			}
		default:
			t.Error(err)
		}
	})
}

func FuzzParsePublicKey(f *testing.F) {
	f.Add(official(f, "minisign.pub"))
	f.Add([]byte("untrusted comment: \n\n"))
	f.Fuzz(func(t *testing.T, file []byte) {
		if p, err := ParsePublicKey(file); (err == nil) != (len(p.key) == ed25519.PublicKeySize) {
			t.Errorf("key of %d bytes with error %v", len(p.key), err)
		}
	})
}
