package control

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/blue126/remotecc-client/internal/core/codes"
)

// call is one call of a handler.
type call struct {
	cmd  string
	args any
}

// calls records the calls of the handlers it makes.
type calls struct {
	mu   sync.Mutex
	made []call
}

// take returns the calls since the last time.
func (c *calls) take() []call {
	c.mu.Lock()
	defer c.mu.Unlock()
	made := c.made
	c.made = nil
	return made
}

func recording[A Args](c *calls, cmd string) Handler {
	return Handle(func(_ context.Context, args A) (Result, error) {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.made = append(c.made, call{cmd, args})
		return Result{Code: codes.OK}, nil
	})
}

// handlers returns a handler for every command.
func (c *calls) handlers() map[string]Handler {
	return map[string]Handler{
		"status":         recording[NoArgs](c, "status"),
		"up":             recording[NoArgs](c, "up"),
		"down":           recording[NoArgs](c, "down"),
		"route":          recording[RouteArgs](c, "route"),
		"check-update":   recording[NoArgs](c, "check-update"),
		"apply-update":   recording[NoArgs](c, "apply-update"),
		"set-auto-check": recording[AutoCheckArgs](c, "set-auto-check"),
		"logs":           recording[LogsArgs](c, "logs"),
	}
}

func TestCommands(t *testing.T) {
	type field struct{ name, tag string }
	want := map[string][]field{
		"status": nil, "up": nil, "down": nil, "check-update": nil, "apply-update": nil,
		"route":          {{"Name", `json:"name"`}},
		"set-auto-check": {{"State", `json:"state"`}},
		"logs":           {{"Cursor", `json:"cursor,omitempty"`}},
	}
	got := Commands()
	if len(got) != 8 {
		t.Errorf("%d commands", len(got))
	}
	for _, c := range got {
		fields, ok := want[c.Name]
		if !ok {
			t.Errorf("unexpected or repeated command %q", c.Name)
			continue
		}
		delete(want, c.Name)
		var have []field
		typ := reflect.TypeOf(c.Args)
		for i := range typ.NumField() {
			f := typ.Field(i)
			have = append(have, field{f.Name, string(f.Tag)})
			if f.Type.Kind() != reflect.String {
				t.Errorf("%s: %s is a %s", c.Name, f.Name, f.Type)
			}
		}
		if !slices.Equal(have, fields) {
			t.Errorf("%s: arguments %v, want %v", c.Name, have, fields)
		}
	}
	for name := range want {
		t.Errorf("no command %q", name)
	}

	// The list is a copy.
	got[0].Name = "dial"
	if Commands()[0].Name == "dial" {
		t.Error("the table can be changed")
	}
}

func TestNewServerChecksHandlers(t *testing.T) {
	config := func(name string, h Handler) Config {
		return Config{Employee: employee, Handlers: map[string]Handler{name: h}}
	}
	c := &calls{}
	for name, cfg := range map[string]Config{
		"dial":           config("dial", recording[NoArgs](c, "")),
		"exec":           config("exec", recording[RouteArgs](c, "")),
		"Status":         config("Status", recording[NoArgs](c, "")),
		"empty":          config("", recording[NoArgs](c, "")),
		"no handler":     config("dial", Handler{}),
		"route: none":    config(CmdRoute, recording[NoArgs](c, "")),
		"up: route":      config(CmdUp, recording[RouteArgs](c, "")),
		"logs: switch":   config(CmdLogs, recording[AutoCheckArgs](c, "")),
		"switch: cursor": config(CmdSetAutoCheck, recording[LogsArgs](c, "")),
	} {
		if s, err := NewServer(cfg); s != nil || !errors.Is(err, ErrHandler) {
			t.Errorf("%s: %v, %v", name, s, err)
		}
	}
	all := c.handlers()
	if _, err := NewServer(Config{Employee: employee, Handlers: all}); err != nil {
		t.Error(err)
	}
	for name := range all {
		if _, err := NewServer(config(name, Handler{})); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := NewServer(config(CmdLogs, Handle[LogsArgs](nil))); err != nil {
		t.Error(err)
	}

	// What was checked is what is used.
	handlers := map[string]Handler{}
	s, err := NewServer(Config{Employee: employee, Handlers: handlers})
	if err != nil {
		t.Fatal(err)
	}
	handlers["dial"] = recording[NoArgs](c, "")
	if len(s.cfg.Handlers) != 0 {
		t.Error("the handlers of a server can be changed")
	}
}

// validArgs are arguments that are handled, and what the handler gets.
var validArgs = []struct {
	cmd, args string
	want      any
}{
	{"status", `{}`, NoArgs{}},
	{"up", `{}`, NoArgs{}},
	{"up", ` { } `, NoArgs{}},
	{"up", `null`, NoArgs{}},
	{"down", `{}`, NoArgs{}},
	{"check-update", `{}`, NoArgs{}},
	{"apply-update", `{}`, NoArgs{}},
	{"set-auto-check", `{"state":"on"}`, AutoCheckArgs{SwitchOn}},
	{"set-auto-check", `{"state":"off"}`, AutoCheckArgs{SwitchOff}},
	{"set-auto-check", `{"st\u0061te":"\u006fn"}`, AutoCheckArgs{SwitchOn}},
	{"route", `{"name":"a"}`, RouteArgs{"a"}},
	{"route", `{"name":"主线路"}`, RouteArgs{"主线路"}},
	{"route", `{"name":"` + strings.Repeat("线", 32) + `"}`, RouteArgs{strings.Repeat("线", 32)}},
	{"route", `{"name":"` + strings.Repeat("\U0001F600", 32) + `"}`, RouteArgs{strings.Repeat("\U0001F600", 32)}},
	{"route", `{"name":"\ud83d\ude00"}`, RouteArgs{"\U0001F600"}},
	// Verbatim: no folding, no normalization, nothing replaced.
	{"route", `{"name":"Route-A"}`, RouteArgs{"Route-A"}},
	{"route", `{"name":"a\u200bb"}`, RouteArgs{"a\u200bb"}},
	{"route", "{\"name\":\"a\u200bb\"}", RouteArgs{"a\u200bb"}},
	{"route", "{\"name\":\"e\u0301\"}", RouteArgs{"e\u0301"}},
	{"route", "{\"name\":\"a\ufffdb\"}", RouteArgs{"a\ufffdb"}},
	{"route", `{"name":"a\"b\\c"}`, RouteArgs{`a"b\c`}},
	// Names of routes, not paths or addresses.
	{"route", `{"name":"/etc/x"}`, RouteArgs{"/etc/x"}},
	{"route", `{"name":"../x"}`, RouteArgs{"../x"}},
	{"route", `{"name":"192.0.2.1:51824"}`, RouteArgs{"192.0.2.1:51824"}},
	{"route", `{"name":"https://example.com/"}`, RouteArgs{"https://example.com/"}},
	{"logs", `{}`, LogsArgs{}},
	{"logs", `null`, LogsArgs{}},
	{"logs", `{"cursor":"a"}`, LogsArgs{"a"}},
	{"logs", `{"cursor":"azAZ09_-"}`, LogsArgs{"azAZ09_-"}},
	{"logs", `{"cursor":"` + strings.Repeat("c", 64) + `"}`, LogsArgs{strings.Repeat("c", 64)}},
}

// invalidArgs returns the arguments that a command refuses.
func invalidArgs(cmd string) []string {
	// Not an object, or not only with strings.
	list := []string{
		`[]`, `""`, `"{}"`, `0`, `true`, `[{}]`,
		`{"":""}`, `{"x":"y"}`, `{"args":"{}"}`, `{"path":"/etc/x"}`, `{"url":"https://example.com/"}`,
		`{"addr":"192.0.2.1:51824"}`, `{"cmd":"ls -l"}`, `{"host":"example.com"}`,
		`{"\ud800":""}`, `{"x":` + strings.Repeat("[", 1500) + strings.Repeat("]", 1500) + `}`,
		`{"x":` + strings.Repeat(`{"x":`, 500) + `""` + strings.Repeat("}", 500) + `}`, `{"x":1e999999}`,
	}
	// key has the value ok and refuses bad.
	members := func(key, ok string, bad ...string) {
		k, upper := `"`+key+`"`, strings.ToUpper(key)
		for _, v := range append(bad, `null`, `1`, `1e999`, `true`, `[]`, `{}`, `["on"]`, `{"a":"b"}`,
			strings.Repeat("[", 1500)+strings.Repeat("]", 1500), `"\ud800"`, `"a\udc00"`, `"\udc00\ud800"`, `"on\ud800"`) {
			list = append(list, `{`+k+`:`+v+`}`)
		}
		escaped := `"\u00` + hex(key[0]) + key[1:] + `"`
		list = append(list,
			`{`+k+`:`+ok+`,`+k+`:`+ok+`}`,
			`{`+k+`:`+ok+`,`+escaped+`:`+ok+`}`,
			`{`+escaped+`:`+ok+`,`+k+`:`+ok+`}`,
			`{`+k+`:1,`+k+`:`+ok+`}`,
			`{`+k+`:`+ok+`,"x":"y"}`,
			`{"x":"y",`+k+`:`+ok+`}`,
			`{`+k+`:`+ok+`,"x":null}`,
			`{`+k+`:`+ok+`,"":""}`,
			`{`+k+`:`+ok+`,"`+upper+`":`+ok+`}`,
			`{"`+upper+`":`+ok+`}`,
			`{"`+upper[:1]+key[1:]+`":`+ok+`}`,
			`{"`+key+` ":`+ok+`}`,
			`{"`+key+`\u0000":`+ok+`}`,
			`{"`+key+`\ud800":`+ok+`}`,
			`{`+k+`:`+ok+`,"\udfff":""}`,
		)
	}
	switch cmd {
	case "route":
		list = append(list, `{}`, `null`)
		for _, r := range "\v\f\r\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u2029\u202f\u205f" {
			list = append(list, fmt.Sprintf(`{"name":"a\u%04xb"}`, r))
		}
		members("name", `"a"`, `""`, `"`+strings.Repeat("a", 33)+`"`, `"`+strings.Repeat("线", 33)+`"`,
			`" "`, `"a b"`, `" a"`, `"a "`, `"a\tb"`, `"a\nb"`, `"a\u0000"`, `"\u007f"`, `"\u0085"`, `"\u00a0"`, `"\u3000"`, `"\u2028"`, `"ls -l"`)
	case "set-auto-check":
		list = append(list, `{}`, `null`)
		members("state", `"on"`, `""`, `"ON"`, `"On"`, `"OFF"`, `"maybe"`, `"true"`, `"on "`, `" on"`, `"on\u0000"`, `"1"`)
	case "logs":
		members("cursor", `"a"`, `""`, `"`+strings.Repeat("c", 65)+`"`, `"../x"`, `"a/b"`, `"."`, `"a b"`, `"a\n"`, `"a\u0000"`,
			`"é"`, `"a="`, `"a+b"`, `"192.0.2.1:1"`, `"\uff41"`)
	default:
		members("name", `"a"`)
	}
	return list
}

func hex(b byte) string {
	const digits = "0123456789abcdef"
	return string([]byte{digits[b>>4], digits[b&15]})
}

func TestArguments(t *testing.T) {
	made := &calls{}
	h := start(t, options{handlers: made.handlers()})
	c, other := h.connect(), h.connect()
	const rejection = `{"id":"1","code":"COMMAND_REJECTED","data":null,"next":null}`

	tested := map[string]bool{}
	for _, tc := range validArgs {
		tested[tc.cmd] = true
		c.send(`{"id":"1","cmd":"` + tc.cmd + `","args":` + tc.args + "}\n")
		c.expect(`{"id":"1","code":"OK","data":null,"next":null}`)
		if got := made.take(); !slices.Equal(got, []call{{tc.cmd, tc.want}}) {
			t.Errorf("%s %s: %v", tc.cmd, tc.args, got)
		}
	}
	for _, cmd := range Commands() {
		if !tested[cmd.Name] {
			t.Errorf("%s: no valid arguments tested", cmd.Name)
		}
		before := h.rec.count(c.server, phaseHandle)
		for _, args := range invalidArgs(cmd.Name) {
			c.send(`{"id":"1","cmd":"` + cmd.Name + `","args":` + args + "}\n")
			if got := c.receive(); got != rejection {
				t.Errorf("%s %.100s: %s", cmd.Name, args, got)
			}
		}
		if got := made.take(); len(got) != 0 {
			t.Errorf("%s: handled %v", cmd.Name, got)
		}
		if n := h.rec.count(c.server, phaseHandle); n != before {
			t.Errorf("%s: %d dispatched", cmd.Name, n-before)
		}
		other.send(`{"id":"1","cmd":"status"}` + "\n")
		other.expect(`{"id":"1","code":"OK","data":null,"next":null}`)
		made.take()
	}
	// Requests that fail before their arguments are looked at, and commands
	// that refuse to go without an argument.
	for line, want := range map[string]string{
		`{"id":"1","cmd":"dial"}`:            rejection,
		`{"id":"1","cmd":"exec","args":{}}`:  rejection,
		`{"id":"1","cmd":"Status"}`:          rejection,
		`{"id":"1","cmd":"up "}`:             rejection,
		`{"id":"1"}`:                         rejection,
		`{"id":"1","cmd":"up","args":[]}`:    rejection,
		`{"id":"1","cmd":"up","args":"{}"}`:  rejection,
		`{"id":"1","cmd":"route"}`:           rejection,
		`{"id":"1","cmd":"set-auto-check"}`:  rejection,
		`{"cmd":"up"}`:                       rejected,
		`up`:                                 rejected,
		`{"id":"1","cmd":"up"`:               rejected,
		`[{"id":"1","cmd":"up","args":{}}]`:  rejected,
		`{"id":"1","cmd":"up","args":{}} {}`: rejected,
	} {
		c.send(line + "\n")
		if got := c.receive(); got != want {
			t.Errorf("%s: %s", line, got)
		}
	}
	if got := made.take(); len(got) != 0 {
		t.Errorf("handled %v", got)
	}
	for _, c := range []*client{c, other} {
		c.send(`{"id":"1","cmd":"status"}` + "\n")
		c.expect(`{"id":"1","code":"OK","data":null,"next":null}`)
	}
}

func TestParseMembers(t *testing.T) {
	for in, want := range map[string]members{
		`{}`:                      {},
		" {\t} \r\n":              {},
		`{"a":"b","A":"","":"c"}`: {"a": "b", "A": "", "": "c"},
	} {
		if got, ok := parseMembers(json.RawMessage(in)); !ok || !maps.Equal(got, want) {
			t.Errorf("%q: %v, %v", in, got, ok)
		}
	}
	for _, in := range []string{
		"", " ",
		`{} {}`, `{}{}`, `{} x`, `{},`, `{}}`, `{}]`, `{"a":"b"} null`, `{"a":"b"}"c"`,
		`{`, `{"`, `{"a`, `{"a"`, `{"a":`, `{"a":"b`, `{"a":"b"`, `{"a":"b",`, `{"a":"b",}`, `{"a","b"}`,
		`null`, `true`, `1`, `"{}"`, `[]`, `["a","b"]`, `[{}]`, `}`, `x`,
	} {
		if got, ok := parseMembers(json.RawMessage(in)); ok || got != nil {
			t.Errorf("%q: %v, %v", in, got, ok)
		}
	}
}

// TestLimitsOfArguments keeps the limits at what the protocol promises.
func TestLimitsOfArguments(t *testing.T) {
	long := strings.Repeat("a", 32)
	if !validRouteName(long) || validRouteName(long+"a") {
		t.Error("route name")
	}
	if maxCursor != 64 {
		t.Error("cursor")
	}
}

// TestUnwiredCommands sends valid arguments to commands without a handler.
func TestUnwiredCommands(t *testing.T) {
	h := start(t, options{})
	c := h.connect()
	for _, tc := range validArgs {
		if tc.cmd == CmdStatus {
			continue
		}
		c.send(`{"id":"1","cmd":"` + tc.cmd + `","args":` + tc.args + "}\n")
		c.expect(`{"id":"1","code":"COMMAND_REJECTED","data":null,"next":null}`)
	}
	c.status()
	if n := h.rec.count(c.server, phaseHandle); n != 1 {
		t.Errorf("%d dispatched", n)
	}
}
