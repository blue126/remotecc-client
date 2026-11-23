package bundle

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"encoding/pem"
	"encoding/xml"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// traces are the spellings of secret bytes that no output may hold. They
// are cut from the middle too, so that a partial leak is seen.
func traces(secret []byte) map[string]string {
	out := map[string]string{}
	windows := [][]byte{secret}
	for at := 0; at+12 <= len(secret); at += 12 {
		windows = append(windows, secret[at:at+12])
	}
	for i, w := range windows {
		inner := func(s string) string { return strings.Trim(s, "[]{}") }
		add := func(kind, text string) { out[fmt.Sprintf("%s of window %d", kind, i)] = text }
		add("bytes", string(w))
		add("quoted bytes", inner(strings.Trim(fmt.Sprintf("%q", w), `"`)))
		add("decimal", inner(fmt.Sprintf("%d", w)))
		add("decimal list", strings.ReplaceAll(inner(fmt.Sprintf("%d", w)), " ", ","))
		add("Go syntax", strings.TrimSuffix(strings.TrimPrefix(fmt.Sprintf("%#v", w), "[]byte{"), "}"))
		add("hex", hex.EncodeToString(w))
		add("upper hex", strings.ToUpper(hex.EncodeToString(w)))
		add("spaced hex", fmt.Sprintf("% x", w))
		add("octal", inner(fmt.Sprintf("%o", w)))
		add("binary", inner(fmt.Sprintf("%b", w)))
		add("base64", strings.TrimRight(base64.StdEncoding.EncodeToString(w), "="))
		add("url base64", strings.TrimRight(base64.URLEncoding.EncodeToString(w), "="))
	}
	return out
}

// leaks names the spellings of any secret found in text.
func leaks(text string, secrets ...map[string]string) []string {
	var out []string
	for _, s := range secrets {
		for kind, trace := range s {
			if strings.Contains(text, trace) {
				out = append(out, kind)
			}
		}
	}
	return out
}

// renderings formats, encodes and logs v in every way the program could.
func renderings(t *testing.T, v any) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, flags := range []string{"", "+", "#", " ", "-", "0", "# ", "40", "-40", ".3", "40.3"} {
		for _, verb := range "vTtbcdoOqxXUeEfFgGsp" {
			f := "%" + flags + string(verb)
			out[f] = fmt.Sprintf(f, v)
		}
	}
	out["Sprint"] = fmt.Sprint(v)
	out["Errorf"] = fmt.Errorf("%v %+v %w", v, v, fmt.Errorf("%#v", v)).Error()
	if data, err := json.Marshal(v); err == nil {
		out["json"] = string(data)
	} else {
		out["json error"] = err.Error()
	}
	if data, err := jsonv2.Marshal(v); err == nil {
		out["json v2"] = string(data)
	} else {
		out["json v2 error"] = err.Error()
	}
	if data, err := xml.Marshal(v); err == nil {
		out["xml"] = string(data)
	}
	var b bytes.Buffer
	for name, h := range map[string]slog.Handler{
		"slog text": slog.NewTextHandler(&b, nil), "slog json": slog.NewJSONHandler(&b, nil),
	} {
		b.Reset()
		log := slog.New(h)
		log.Info("m", "v", v, slog.Any("any", v), slog.Group("g", "v", v))
		log.With("v", v).Info("m")
		out[name] = b.String()
	}
	return out
}

func TestSecretNeverShows(t *testing.T) {
	raw := []byte("0123456789abcdefghijklmnopqrstuvwxyz\n\x00\xff secret")
	secret := traces(raw)
	s := NewSecret(raw)

	type hidden struct{ s Secret }
	type hiddenPointer struct{ p *Secret }
	type hiddenSlice struct{ l []Secret }
	type hiddenMap struct{ m map[string]Secret }
	type hiddenAny struct{ a any }
	type shown struct{ S Secret }
	type shownPointer struct{ P *Secret }
	type embedded struct{ Secret }
	type nested struct{ h hidden }
	values := map[string]any{
		"value": s, "pointer": &s, "pointer to pointer": func() **Secret { p := &s; return &p }(),
		"exported field": shown{s}, "exported pointer field": shownPointer{&s}, "pointer to struct": &shown{s},
		"unexported field": hidden{s}, "unexported pointer field": hiddenPointer{&s}, "pointer to unexported field": &hidden{s},
		"unexported slice field": hiddenSlice{[]Secret{s}}, "unexported map field": hiddenMap{map[string]Secret{"k": s}},
		"unexported any field": hiddenAny{s}, "unexported any pointer": hiddenAny{&s},
		"embedded": embedded{s}, "nested": nested{hidden{s}}, "slice of hidden": []hidden{{s}},
		"slice": []Secret{s}, "pointer slice": []*Secret{&s}, "array": [1]Secret{s}, "any slice": []any{s, &s},
		"map": map[string]Secret{"k": s}, "pointer map": map[string]*Secret{"k": &s}, "map of hidden": map[string]hidden{"k": {s}},
	}
	for name, v := range values {
		for how, text := range renderings(t, v) {
			if found := leaks(text, secret); len(found) > 0 {
				t.Errorf("%s, %s: %v in %q", name, how, found, text)
			}
		}
	}
	for _, how := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d", "Sprint", "json", "json v2"} {
		if text := renderings(t, s)[how]; !strings.Contains(text, secretPlaceholder) {
			t.Errorf("%s = %q, want the placeholder", how, text)
		}
	}
	if s.String() != secretPlaceholder || s.GoString() != secretPlaceholder || s.LogValue().String() != secretPlaceholder {
		t.Error("a method does not return the placeholder")
	}
	if text, err := s.MarshalText(); err != nil || string(text) != secretPlaceholder {
		t.Errorf("MarshalText = %q, %v", text, err)
	}
	var zero Secret
	if zero.Reveal() != nil || fmt.Sprint(zero) != secretPlaceholder {
		t.Error("zero value")
	}

	// The holder and the caller do not share bytes.
	if !bytes.Equal(s.Reveal(), raw) {
		t.Fatal("Reveal")
	}
	want := bytes.Clone(raw)
	clear(raw)
	got := s.Reveal()
	if !bytes.Equal(got, want) {
		t.Error("the secret shares the input")
	}
	clear(got)
	if !bytes.Equal(s.Reveal(), want) {
		t.Error("Reveal returns shared bytes")
	}
}

// TestLeakScannerSeesLeaks shows that the scan above can fail, with the
// layouts that do print their bytes.
func TestLeakScannerSeesLeaks(t *testing.T) {
	raw := []byte("0123456789abcdefghijklmnopqrstuvwxyz")
	secret := traces(raw)
	type slice struct{ b []byte }
	type pointer struct{ b *[]byte }
	type Exported struct{ B []byte }
	for name, want := range map[string]struct {
		v   any
		how []string
	}{
		"unexported slice":   {slice{raw}, []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "slog text"}},
		"unexported pointer": {pointer{&raw}, []string{"%s", "%q"}},
		"exported":           {Exported{raw}, []string{"json", "json v2", "slog json"}},
	} {
		texts := renderings(t, want.v)
		for _, how := range want.how {
			if len(leaks(texts[how], secret)) == 0 {
				t.Errorf("%s, %s: no leak seen in %q", name, how, texts[how])
			}
		}
	}
}

func TestVectorsLeakNoSecret(t *testing.T) {
	keys := vectorKeys(t, "bundle-keyset.pub")
	var scanned, withError int
	for _, v := range vectors(t) {
		files := members(t, v.zip)
		var secrets []map[string]string
		for _, name := range []string{FileClientKey, FileWGKey} {
			data, ok := files[name]
			if !ok {
				continue
			}
			// The framing of an OpenSSH key is public: the PEM lines and
			// most of what they encode up to the key itself.
			if block, _ := pem.Decode(data); block != nil {
				parsed, err := ssh.ParseRawPrivateKey(data)
				if err != nil {
					t.Fatal(err)
				}
				secrets = append(secrets, traces(parsed.(*ed25519.PrivateKey).Seed()))
				body := bytes.SplitN(data, []byte("\n"), 2)[1]
				body = body[:bytes.Index(body, []byte("-----"))]
				secrets = append(secrets, traces(bytes.TrimSpace(body)))
				continue
			}
			data = bytes.TrimSpace(data)
			secrets = append(secrets, traces(data))
			if raw, err := base64.StdEncoding.DecodeString(string(data)); err == nil {
				secrets = append(secrets, traces(raw))
			}
		}
		if len(secrets) < 2 {
			t.Fatalf("%s: no secrets to look for", v.Name)
		}

		b, err := Open(v.zip, v.digest, keys)
		values := map[string]any{"error": err}
		if b != nil {
			values = map[string]any{
				"bundle": *b, "pointer": b, "root": b.Root, "employee": b.Employee, "in a struct": struct{ b *Bundle }{b},
				"in an unexported field": struct{ b Bundle }{*b}, "list": []Bundle{*b},
			}
		} else {
			withError++
		}
		for name, value := range values {
			for how, text := range renderings(t, value) {
				if found := leaks(text, secrets...); len(found) > 0 {
					t.Errorf("%s, %s, %s: %v", v.Name, name, how, found)
				}
			}
			scanned++
		}
	}
	if scanned < 38 || withError != 34 {
		t.Errorf("scanned %d values, %d errors", scanned, withError)
	}
}
