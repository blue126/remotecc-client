package trust

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"math/big"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/blake2b"
)

func blake2bSum(m []byte) []byte {
	sum := blake2b.Sum512(m)
	return sum[:]
}

// The curve arithmetic below is independent of the blacklist in key.go:
// twisted Edwards -x² + y² = 1 + d·x²·y² over p = 2^255-19, in affine
// coordinates with math/big.
var (
	fieldP = new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(19))
	curveD = mulMod(big.NewInt(-121665), invMod(big.NewInt(121666)))
	// sqrtM1 is a square root of -1: 2^((p-1)/4).
	sqrtM1 = new(big.Int).Exp(big.NewInt(2), new(big.Int).Rsh(new(big.Int).Sub(fieldP, big.NewInt(1)), 2), fieldP)
)

func mod(a *big.Int) *big.Int       { return new(big.Int).Mod(a, fieldP) }
func mulMod(a, b *big.Int) *big.Int { return mod(new(big.Int).Mul(a, b)) }
func addMod(a, b *big.Int) *big.Int { return mod(new(big.Int).Add(a, b)) }
func subMod(a, b *big.Int) *big.Int { return mod(new(big.Int).Sub(a, b)) }
func invMod(a *big.Int) *big.Int    { return new(big.Int).ModInverse(mod(a), fieldP) }

// sqrtMod returns a square root of u, or nil when u is not a square.
func sqrtMod(u *big.Int) *big.Int {
	u = mod(u)
	x := new(big.Int).Exp(u, new(big.Int).Rsh(new(big.Int).Add(fieldP, big.NewInt(3)), 3), fieldP)
	if mulMod(x, x).Cmp(u) == 0 {
		return x
	}
	x = mulMod(x, sqrtM1)
	if mulMod(x, x).Cmp(u) == 0 {
		return x
	}
	return nil
}

type point struct{ x, y *big.Int }

func (a point) isIdentity() bool { return a.x.Sign() == 0 && a.y.Cmp(big.NewInt(1)) == 0 }

func (a point) add(b point) point {
	t := mulMod(curveD, mulMod(mulMod(a.x, b.x), mulMod(a.y, b.y)))
	x := mulMod(addMod(mulMod(a.x, b.y), mulMod(a.y, b.x)), invMod(addMod(big.NewInt(1), t)))
	y := mulMod(addMod(mulMod(a.y, b.y), mulMod(a.x, b.x)), invMod(subMod(big.NewInt(1), t)))
	return point{x, y}
}

// decode decodes a 32-byte encoding; ok is false when y ≥ p, no x exists, or
// x is 0 with the sign bit set.
func decode(enc []byte) (point, bool) {
	le := bytes.Clone(enc)
	sign := le[31] >> 7
	le[31] &= 0x7f
	slices.Reverse(le)
	y := new(big.Int).SetBytes(le)
	if y.Cmp(fieldP) >= 0 {
		return point{}, false
	}
	y2 := mulMod(y, y)
	x := sqrtMod(mulMod(subMod(y2, big.NewInt(1)), invMod(addMod(mulMod(curveD, y2), big.NewInt(1)))))
	if x == nil || x.Sign() == 0 && sign == 1 {
		return point{}, false
	}
	if uint(x.Bit(0)) != uint(sign) {
		x = subMod(big.NewInt(0), x)
	}
	return point{x, y}, true
}

// encode returns the 32-byte encoding of y with the given sign bit.
func encode(y *big.Int, sign byte) []byte {
	out := make([]byte, 32)
	y.FillBytes(out)
	slices.Reverse(out)
	out[31] |= sign << 7
	return out
}

// smallOrderEncodings derives every encoding of the points of order 1, 2, 4
// and 8 from the curve equation, with both sign bits, valid or not.
func smallOrderEncodings(t *testing.T) [][]byte {
	t.Helper()
	ys := []*big.Int{big.NewInt(1), subMod(big.NewInt(0), big.NewInt(1)), big.NewInt(0)}
	// Order 8: 2Q has y = 0, which with the curve gives x² = -y² and
	// d·y⁴ + 2y² - 1 = 0, so y² = (-1 ± sqrt(1+d)) / d.
	root := sqrtMod(addMod(big.NewInt(1), curveD))
	if root == nil {
		t.Fatal("1+d is not a square")
	}
	for _, r := range []*big.Int{root, subMod(big.NewInt(0), root)} {
		y2 := mulMod(subMod(r, big.NewInt(1)), invMod(curveD))
		if y := sqrtMod(y2); y != nil {
			ys = append(ys, y, subMod(big.NewInt(0), y))
		}
	}
	if len(ys) != 5 {
		t.Fatalf("found %d values of y, want 5", len(ys))
	}
	var encs [][]byte
	points := 0
	for _, y := range ys {
		for sign := byte(0); sign < 2; sign++ {
			enc := encode(y, sign)
			encs = append(encs, enc)
			p, ok := decode(enc)
			if !ok {
				continue
			}
			points++
			q := p
			for range 3 {
				q = q.add(q)
			}
			if !q.isIdentity() {
				t.Fatalf("8·P is not the identity for %x", enc)
			}
		}
	}
	if points != 8 {
		t.Fatalf("decoded %d small-order points, want 8", points)
	}
	return encs
}

func keyFile(id KeyID, key []byte) []byte {
	return []byte(untrustedPrefix + "x\n" + b64(append(append([]byte("Ed"), id[:]...), key...)) + "\n")
}

func TestSmallOrderKeysRejected(t *testing.T) {
	encs := smallOrderEncodings(t)
	if len(encs) != 10 {
		t.Fatalf("%d encodings", len(encs))
	}
	for _, enc := range encs {
		if _, err := ParsePublicKey(keyFile(KeyID{1}, enc)); err != ErrPublicKey {
			t.Errorf("%x: %v, want ErrPublicKey", enc, err)
		}
		if _, err := NewBundleKeys(PublicKey{id: KeyID{1}, key: enc}); err != ErrPublicKey {
			t.Errorf("NewBundleKeys %x: %v", enc, err)
		}
	}
}

func TestNonCanonicalKeysRejected(t *testing.T) {
	// Every y from p to 2^255-1, with both sign bits.
	for i := int64(0); i < 19; i++ {
		y := new(big.Int).Add(fieldP, big.NewInt(i))
		for sign := byte(0); sign < 2; sign++ {
			enc := encode(y, sign)
			if _, err := ParsePublicKey(keyFile(KeyID{2}, enc)); err != ErrPublicKey {
				t.Errorf("y = p+%d, sign %d: %v", i, sign, err)
			}
			if _, err := NewBundleKeys(PublicKey{id: KeyID{2}, key: enc}); err != ErrPublicKey {
				t.Errorf("NewBundleKeys y = p+%d, sign %d: %v", i, sign, err)
			}
		}
	}
	// p-1 is canonical but of order 2; p-2 is an ordinary value.
	if !acceptablePoint(encode(subMod(big.NewInt(0), big.NewInt(2)), 0)) {
		t.Error("y = p-2 rejected")
	}
}

func TestOrdinaryKeysAccepted(t *testing.T) {
	for i := range 200 {
		pub, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ParsePublicKey(keyFile(KeyID{byte(i)}, pub)); err != nil {
			t.Fatalf("%x: %v", pub, err)
		}
	}
}

// TestForgeryWithSmallOrderKey reproduces the forgery found in review: with
// the identity as public key, R = identity and S = 0 pass the standard
// library for any message. Such a key must not enter a set.
func TestForgeryWithSmallOrderKey(t *testing.T) {
	identity := encode(big.NewInt(1), 0)
	forged := append(bytes.Clone(identity), make([]byte, 32)...)
	m := []byte("any manifest")
	digest := blake2bSum(m)
	if !ed25519.Verify(identity, digest, forged) {
		t.Fatal("the forgery does not work against the standard library; the test proves nothing")
	}
	id := KeyID{9, 9, 9, 9, 9, 9, 9, 9}
	line := append(append([]byte("ED"), id[:]...), forged...)
	sig := []byte(untrustedPrefix + "y\n" + b64(line) + "\n" + trustedPrefix + "c\n" + b64(forged) + "\n")
	// Past the constructors the forgery verifies: the check is what stops it.
	unchecked := BundleKeys{keys: map[KeyID]ed25519.PublicKey{id: identity}}
	if err := unchecked.Verify(m, sig); err != nil {
		t.Fatalf("forgery against an unchecked set: %v", err)
	}
	if _, err := ParsePublicKey(keyFile(id, identity)); err != ErrPublicKey {
		t.Errorf("ParsePublicKey: %v", err)
	}
	if _, err := NewBundleKeys(PublicKey{id: id, key: identity}); err != ErrPublicKey {
		t.Errorf("NewBundleKeys: %v", err)
	}
	if _, err := WithExtraBundleKeys(BundleKeys{}, b64(append(append([]byte("Ed"), id[:]...), identity...))); err != ErrPublicKey {
		t.Errorf("WithExtraBundleKeys: %v", err)
	}
}

func keyLine(k testKey) string {
	_, line, _ := strings.Cut(string(k.file()), "\n")
	return strings.TrimSuffix(line, "\n")
}

func TestWithExtraBundleKeys(t *testing.T) {
	a, b, c := newTestKey(1), newTestKey(2), newTestKey(3)
	base := setOf(t, a)
	m := []byte("m")
	for name, lines := range map[string]string{
		"one":            keyLine(b),
		"comma":          keyLine(b) + "," + keyLine(c),
		"comma and LF":   keyLine(b) + ",\n" + keyLine(c) + "\n",
		"spaces":         " " + keyLine(b) + "  " + keyLine(c) + " ",
		"trailing comma": keyLine(b) + "," + keyLine(c) + ",",
	} {
		set, err := WithExtraBundleKeys(base, lines)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		for _, k := range []testKey{a, b} {
			if err := set.Verify(m, k.sign(m, "ED", k.id, "c")); err != nil {
				t.Errorf("%s: key %v: %v", name, k.id, err)
			}
		}
	}
	// The base set is not changed.
	if _, err := WithExtraBundleKeys(base, keyLine(b)); err != nil {
		t.Fatal(err)
	}
	if err := base.Verify(m, b.sign(m, "ED", b.id, "c")); err != ErrSignature {
		t.Errorf("base changed: %v", err)
	}
	// From the empty set.
	if set, err := WithExtraBundleKeys(BundleKeys{}, keyLine(a)); err != nil || set.Verify(m, a.sign(m, "ED", a.id, "c")) != nil {
		t.Errorf("from the zero set: %v", err)
	}

	sameID := newTestKey(4)
	sameID.id = b.id
	for name, tc := range map[string]struct {
		lines string
		want  error
	}{
		"empty":                 {"", ErrPublicKey},
		"only separators":       {" ,\n, ", ErrPublicKey},
		"not base64":            {"x", ErrPublicKey},
		"whole file":            {string(b.file()), ErrPublicKey},
		"one bad of two":        {keyLine(b) + ",x", ErrPublicKey},
		"semicolon":             {keyLine(b) + ";" + keyLine(c), ErrPublicKey},
		"CR inside":             {keyLine(b)[:8] + "\r" + keyLine(b)[8:], ErrPublicKey},
		"twice":                 {keyLine(b) + "," + keyLine(b), ErrDuplicateKeyID},
		"key id of another":     {keyLine(b) + "," + keyLine(sameID), ErrDuplicateKeyID},
		"key id of the base":    {keyLine(a), ErrDuplicateKeyID},
		"base id, another key":  {keyLine(func() testKey { k := newTestKey(5); k.id = a.id; return k }()), ErrDuplicateKeyID},
		"good then small order": {keyLine(b) + "," + b64(append(append([]byte("Ed"), c.id[:]...), make([]byte, 32)...)), ErrPublicKey},
	} {
		set, err := WithExtraBundleKeys(base, tc.lines)
		if !errors.Is(err, tc.want) || len(set.keys) != 0 {
			t.Errorf("%s: %v (%d keys), want %v", name, err, len(set.keys), tc.want)
		}
	}
}
