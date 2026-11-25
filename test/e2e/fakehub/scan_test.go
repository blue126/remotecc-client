package fakehub

import (
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"testing"
)

const leak = "the leak"

// slogLeak shows itself in slog alone.
type slogLeak struct{}

func (slogLeak) LogValue() slog.Value { return slog.StringValue(leak) }

// jsonLeak shows itself in JSON alone, and not in that of slog.
type jsonLeak struct{}

func (jsonLeak) MarshalJSON() ([]byte, error) { return []byte(`"` + leak + `"`), nil }
func (jsonLeak) LogValue() slog.Value         { return slog.StringValue("") }

func TestScanOfKeys(t *testing.T) {
	var key [32]byte
	for i := range key {
		key[i] = byte(0xff - 5*i)
	}
	key[31] = 0xff
	clamped := key
	clamped[0], clamped[31] = 0xf8, 0x7f
	var s Secrets
	s.AddKey(key)
	// What shows the whole also shows a part of it, so that the list itself
	// has to be looked at.
	for name, k := range map[string][]byte{"key": key[:], "clamped key": clamped[:]} {
		if !slices.Contains(s, hex.EncodeToString(k)) {
			t.Errorf("no %s", name)
		}
	}
	for name, part := range map[string][]byte{"begin": key[:12], "middle": key[12:24], "end": key[20:]} {
		if !s.In("x" + hex.EncodeToString(part) + "x") {
			t.Errorf("%s: not found", name)
		}
	}
	if s.In(hex.EncodeToString(key[4:15])) {
		t.Error("less than a part is found")
	}
}

func TestScanOfFiles(t *testing.T) {
	data := make([]byte, 2*chunk+10)
	for i := range data {
		data[i] = byte(i)
	}
	var s Secrets
	s.AddFile(data)
	for name, part := range map[string][]byte{
		"first": data[:chunk], "second": data[chunk : 2*chunk], "tail": data[len(data)-chunk:],
	} {
		if !s.In("x" + hex.EncodeToString(part) + "x") {
			t.Errorf("%s: not found", name)
		}
	}
	if s.In(hex.EncodeToString(data[1:chunk])) {
		t.Error("less than a part is found")
	}
	var short Secrets
	short.AddFile([]byte("short"))
	if !short.In("a short text") {
		t.Error("short file: not found")
	}
}

func TestRendered(t *testing.T) {
	s := Secrets{leak}
	for name, v := range map[string]any{"text": leak, "slog": slogLeak{}, "JSON": jsonLeak{}} {
		if !s.In(Rendered(v)) {
			t.Errorf("%s: not found", name)
		}
	}
	if s.In(Rendered("nothing")) {
		t.Error("found in nothing")
	}
}

func TestTree(t *testing.T) {
	leaf := errors.New(leak)
	for name, err := range map[string]error{
		"single": fmt.Errorf("a: %w", fmt.Errorf("b: %w", leaf)),
		"joined": errors.Join(errors.New("a"), fmt.Errorf("b: %w", leaf)),
	} {
		if !slices.Contains(Tree(err), leaf) {
			t.Errorf("%s: not found", name)
		}
	}
}
