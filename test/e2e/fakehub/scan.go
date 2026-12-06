package fakehub

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"slices"
	"strings"
)

// Secrets are the texts in which something secret could show up.
type Secrets []string

// add adds every usual way to write data.
func (s *Secrets) add(data []byte) {
	decimal := strings.Trim(fmt.Sprint(data), "[]")
	quoted, _ := json.Marshal(string(data))
	*s = append(*s, string(data), strings.Trim(fmt.Sprintf("%q", data), `"`), strings.Trim(string(quoted), `"`),
		hex.EncodeToString(data), strings.ToUpper(hex.EncodeToString(data)),
		strings.TrimRight(base64.StdEncoding.EncodeToString(data), "="),
		strings.TrimRight(base64.URLEncoding.EncodeToString(data), "="),
		decimal, strings.ReplaceAll(decimal, " ", ","), strings.ReplaceAll(decimal, " ", ", "),
		strings.TrimSuffix(strings.TrimPrefix(fmt.Sprintf("%#v", data), "[]byte{"), "}"))
}

// AddKey adds a private key, whole and in part, and as it is when clamped.
func (s *Secrets) AddKey(key [32]byte) {
	clamped := key
	clamped[0] &= 248
	clamped[31] = clamped[31]&127 | 64
	for _, k := range [][]byte{key[:], clamped[:], key[:12], key[12:24], key[20:]} {
		s.add(k)
	}
}

// chunk is how much of a file counts as showing it, and a multiple of 3, so
// that the base64 form of a chunk is a part of that of the file.
const chunk = 48

// AddFile adds the content of a file, in parts. The last one ends with the
// file.
func (s *Secrets) AddFile(data []byte) {
	for part := range slices.Chunk(data, chunk) {
		if len(part) == chunk {
			s.add(part)
		}
	}
	s.add(data[max(len(data)-chunk, 0):])
}

// In reports whether text shows anything secret.
func (s Secrets) In(text string) bool {
	for _, secret := range s {
		if strings.Contains(text, secret) {
			return true
		}
	}
	return false
}

// Rendered is v in every way the program could print or log it.
func Rendered(v any) string {
	var b bytes.Buffer
	for _, f := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d"} {
		fmt.Fprintf(&b, f+"\n", v)
	}
	if data, err := json.Marshal(v); err == nil {
		b.Write(data)
	} else {
		fmt.Fprintln(&b, err)
	}
	for _, h := range []slog.Handler{slog.NewTextHandler(&b, nil), slog.NewJSONHandler(&b, nil)} {
		slog.New(h).With("with", v).Info("m", "v", v, slog.Group("g", "v", v))
	}
	return b.String()
}

// Tree is err and everything below it.
func Tree(err error) []error {
	out := []error{err}
	switch e := err.(type) {
	case interface{ Unwrap() error }:
		if u := e.Unwrap(); u != nil {
			out = append(out, Tree(u)...)
		}
	case interface{ Unwrap() []error }:
		for _, u := range e.Unwrap() {
			out = append(out, Tree(u)...)
		}
	}
	return out
}
