package port

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

func TestSecret(t *testing.T) {
	data := []byte("PRIVATE-KEY-MATERIAL")
	s := NewSecret(data)
	data[0] = 'X' // a copy is kept
	if got := s.Reveal(); string(got) != "PRIVATE-KEY-MATERIAL" {
		t.Fatalf("Reveal %q", got)
	}
	c := LegacyConf{PrivateKey: s, Endpoint: "203.0.113.5:51824"}
	j, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	var logged bytes.Buffer
	slog.New(slog.NewJSONHandler(&logged, nil)).Info("x", "conf", c, "key", s)
	for _, out := range []string{fmt.Sprintf("%v", c), fmt.Sprintf("%+v", c), fmt.Sprintf("%#v", c), fmt.Sprintf("%s %q %x", s, s, s), string(j), logged.String()} {
		if strings.Contains(out, "PRIVATE") || strings.Contains(out, "50524956") {
			t.Errorf("shows the secret: %s", out)
		}
	}
	// Clear reaches every copy; what Reveal returned before is the
	// caller's.
	before := s.Reveal()
	c.Clear()
	if s.Reveal() != nil || c.PrivateKey.Reveal() != nil {
		t.Error("not cleared")
	}
	if string(before) != "PRIVATE-KEY-MATERIAL" {
		t.Error("a revealed copy changed")
	}
	var zero Secret
	zero.Clear()
	if zero.Reveal() != nil {
		t.Error("zero value reveals something")
	}
}
