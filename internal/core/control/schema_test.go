package control

import (
	"encoding/json"
	"math/rand/v2"
	"regexp"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/blue126/remotecc-client/internal/core/bundle"
	"github.com/blue126/remotecc-client/internal/core/codes"
)

// rule returns the table entry of object.field.
func rule(t *testing.T, object, field string) bundle.Constraint {
	t.Helper()
	for _, c := range Constraints().Fields {
		if c.Object == object && c.Field == field {
			return c
		}
	}
	t.Fatalf("no constraint entry for %s.%s", object, field)
	return bundle.Constraint{}
}

// accepts reports whether the string rules of c accept s, the way a JSON
// Schema validator applies them: maxLength in code points.
func accepts(c bundle.Constraint, s string) bool {
	if c.Pattern != "" && !regexp.MustCompile(c.Pattern).MatchString(s) {
		return false
	}
	if c.MaxLength != 0 && utf8.RuneCountInString(s) > c.MaxLength {
		return false
	}
	if c.Enum != nil && !slices.Contains(c.Enum, s) {
		return false
	}
	if c.Const != nil && c.Const != any(s) {
		return false
	}
	return true
}

// samples returns the boundary values plus random strings over alphabet,
// up to maxRunes code points long. The seed is fixed so that a failure
// repeats.
func samples(boundary []string, alphabet []rune, maxRunes int) []string {
	r := rand.New(rand.NewPCG(1, 2))
	out := slices.Clone(boundary)
	for range 20000 {
		b := make([]rune, r.IntN(maxRunes+1))
		for i := range b {
			b[i] = alphabet[r.IntN(len(alphabet))]
		}
		out = append(out, string(b))
	}
	return out
}

// mixed is an alphabet of every kind of character the checks treat apart.
var mixed = []rune{
	0, '\t', '\n', '\r', 0x1f, ' ', '!', '"', '-', '.', '/', '0', '1', '9', ':', 'A', 'Z', '_', 'a', 'z', '~', 0x7f,
	0x80, 0x85, 0x9f, 0xa0, 0x2028, 0x3000, 0xfeff, '线', '路', 0x1f600,
}

// assertWider fails for every sample the check accepts and the rule does not.
func assertWider(t *testing.T, name string, c bundle.Constraint, values []string, check func(string) bool) (accepted int) {
	t.Helper()
	for _, v := range values {
		if !check(v) {
			continue
		}
		accepted++
		if !accepts(c, v) {
			t.Errorf("%s: the code accepts %q, the schema rule does not", name, v)
		}
	}
	if accepted == 0 {
		t.Errorf("%s: no sample is accepted; the test proves nothing", name)
	}
	return accepted
}

func TestRequestIDRule(t *testing.T) {
	c := rule(t, "Request", "id")
	boundary := []string{"", "1", strings.Repeat("!", maxID), strings.Repeat("~", maxID+1), "a b", "a\x7f", "a\tb", "a\x00", "é", "-"}
	values := samples(boundary, mixed, maxID+3)
	assertWider(t, "id", c, values, validID)
	// The rule is exact.
	for _, v := range values {
		if accepts(c, v) && !validID(v) {
			t.Errorf("id: the schema accepts %q, the code does not", v)
		}
	}
	if resp := rule(t, "Response", "id"); resp.Pattern != c.Pattern {
		t.Errorf("a response repeats the request id, but its pattern is %q", resp.Pattern)
	}
}

func TestHelloRule(t *testing.T) {
	c := rule(t, "Hello", "v")
	boundary := []string{Version, "1.10", "1.01", "01.0", "1", "1.", ".1", "2.0", "1.0.0", "1.99999999999999999999", " 1.0", "1.0\n", "１.0", "-1.0", "+1.0"}
	values := samples(boundary, []rune("0123456789.-+ a\n"), 7)
	hello := func(v string) bool {
		line, err := json.Marshal(map[string]string{"v": v})
		if err != nil {
			t.Fatal(err)
		}
		return parseHello(line)
	}
	assertWider(t, "v", c, values, hello)
	// Only the shape: another major version passes the schema.
	if !accepts(c, "2.0") || hello("2.0") {
		t.Error("the version rule is expected to accept another major version, which the code refuses")
	}
}

func TestRouteNameRule(t *testing.T) {
	c := rule(t, "RouteArgs", "name")
	limit := bundle.MaxEndpointNameRunes
	boundary := []string{
		"", "主线路", strings.Repeat("线", limit), strings.Repeat("线", limit+1), strings.Repeat("\U0001f600", limit),
		strings.Repeat("\U0001f600", limit+1), "a b", "a\u3000b", "a\u0085", "a\u00a0", "\x7f", "a\tb", "/etc/hosts", "203.0.113.30:51824",
	}
	values := samples(boundary, mixed, limit+3)
	assertWider(t, "name", c, values, validRouteName)
	assertWider(t, "route args", c, values, func(v string) bool { _, ok := routeArgs(members{"name": v}); return ok })
	for _, v := range []string{strings.Repeat("线", limit+1), "a b", "a\tb", ""} {
		if accepts(c, v) {
			t.Errorf("name: the schema accepts %q", v)
		}
	}
}

func TestCursorRule(t *testing.T) {
	c := rule(t, "LogsArgs", "cursor")
	boundary := []string{"", "a", strings.Repeat("Z", maxCursor), strings.Repeat("_", maxCursor+1), "a-b_C9", "a.b", "a b", "é"}
	values := samples(boundary, mixed, maxCursor+3)
	assertWider(t, "cursor", c, values, validCursor)
	assertWider(t, "logs args", c, values, func(v string) bool { _, ok := logsArgs(members{"cursor": v}); return ok })
	for _, v := range values {
		if accepts(c, v) && !validCursor(v) {
			t.Errorf("cursor: the schema accepts %q, the code does not", v)
		}
	}
}

func TestAutoCheckRule(t *testing.T) {
	c := rule(t, "AutoCheckArgs", "state")
	values := []string{"on", "off", "ON", "Off", "", " on", "on\n", "true", "1"}
	assertWider(t, "state", c, values, func(v string) bool { _, ok := autoCheckArgs(members{"state": v}); return ok })
	for _, v := range values[2:] {
		if accepts(c, v) {
			t.Errorf("state: the schema accepts %q", v)
		}
	}
}

func TestEveryCodeMatchesTheCodeRule(t *testing.T) {
	c := rule(t, "Response", "code")
	for _, e := range codes.All() {
		if !accepts(c, string(e.Code)) {
			t.Errorf("result code %s does not match %s", e.Code, c.Pattern)
		}
	}
}

func TestEveryCommandHasOneConstraintEntry(t *testing.T) {
	var names []string
	for _, c := range Constraints().Commands {
		if c.Description == "" {
			t.Errorf("%s has no description", c.Name)
		}
		names = append(names, c.Name)
	}
	var want []string
	for _, c := range Commands() {
		want = append(want, c.Name)
	}
	if !slices.Equal(names, want) {
		t.Errorf("command entries = %v, want %v", names, want)
	}
}

// TestExamplesAreAccepted proves the schema examples are lines the code
// takes: hellos and requests are parsed as the server parses them, and
// responses are what it writes.
func TestExamplesAreAccepted(t *testing.T) {
	var hellos, requests, responses int
	for _, e := range Examples() {
		if len(e)+1 > MaxLine {
			t.Errorf("example longer than a line: %s", e)
		}
		m, ok := object(e)
		if !ok {
			t.Fatalf("example is not an object: %s", e)
		}
		switch {
		case m["v"] != nil:
			hellos++
			if !parseHello(e) {
				t.Errorf("hello refused: %s", e)
			}
		case m["cmd"] != nil:
			requests++
			req, _, ok := parseRequest(e)
			c, known := lookup(req.Cmd)
			if !ok || !known {
				t.Errorf("request refused: %s", e)
				continue
			}
			if _, ok := c.parseArgs(req.Args); !ok {
				t.Errorf("arguments refused: %s", e)
			}
		default:
			responses++
			var r Response
			if err := json.Unmarshal(e, &r); err != nil {
				t.Errorf("response does not decode: %s: %v", e, err)
			} else if _, ok := codes.Lookup(r.Code); !ok {
				t.Errorf("response has an unknown code: %s", e)
			}
		}
	}
	if hellos == 0 || requests == 0 || responses == 0 {
		t.Errorf("examples: %d hellos, %d requests, %d responses; want each", hellos, requests, responses)
	}
}
