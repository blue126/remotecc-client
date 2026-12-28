package control

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/blue126/remotecc-client/internal/core/bundle"
	"github.com/blue126/remotecc-client/internal/core/codes"
	"github.com/blue126/remotecc-client/internal/port"
	"github.com/blue126/remotecc-client/internal/port/fake"
)

const sidEmployee = "S-1-5-21-1-2-3-1001"

func TestAuthorizedPeers(t *testing.T) {
	sid := port.Identity{Kind: port.IdentitySID, Value: sidEmployee}
	system := port.Identity{Kind: port.IdentitySID, Value: "S-1-5-18"}
	for _, tc := range []struct{ employee, peer port.Identity }{
		{employee, employee}, {employee, root}, {sid, sid}, {sid, system},
	} {
		h := start(t, options{employee: tc.employee})
		c := h.dial(tc.peer)
		c.send(hello + "\n")
		c.expect(hello)
		c.status()
		if n := h.identifications(c.server); n != 1 {
			t.Errorf("%v: identified %d times", tc, n)
		}
	}
}

func TestUnauthorizedPeers(t *testing.T) {
	uid := func(v string) port.Identity { return port.Identity{Kind: port.IdentityUID, Value: v} }
	sid := func(v string) port.Identity { return port.Identity{Kind: port.IdentitySID, Value: v} }
	failed := func(net.Conn) (port.Identity, error) { return employee, errors.New("who knows") }
	for name, tc := range map[string]struct {
		employee, peer port.Identity
		identify       func(net.Conn) (port.Identity, error)
	}{
		"uid: other":           {employee, uid("502"), nil},
		"uid: sid same value":  {employee, sid("501"), nil},
		"uid: SYSTEM":          {employee, sid("S-1-5-18"), nil},
		"uid: zero as sid":     {employee, sid("0"), nil},
		"uid: SYSTEM as uid":   {employee, uid("S-1-5-18"), nil},
		"uid: error":           {employee, employee, failed},
		"uid: empty":           {employee, port.Identity{}, nil},
		"uid: empty value":     {employee, uid(""), nil},
		"uid: unknown kind":    {employee, port.Identity{Kind: "gid", Value: "501"}, nil},
		"uid: no kind":         {employee, port.Identity{Value: "0"}, nil},
		"uid: other spelling":  {employee, uid("0501"), nil},
		"uid: root, spelling":  {employee, uid("00"), nil},
		"sid: other":           {sid(sidEmployee), sid("S-1-5-21-1-2-3-1002"), nil},
		"sid: longer":          {sid(sidEmployee), sid(sidEmployee + "-1"), nil},
		"sid: root":            {sid(sidEmployee), uid("0"), nil},
		"sid: uid same value":  {sid(sidEmployee), uid(sidEmployee), nil},
		"sid: SYSTEM as uid":   {sid(sidEmployee), uid("S-1-5-18"), nil},
		"sid: zero as sid":     {sid(sidEmployee), sid("0"), nil},
		"sid: empty":           {sid(sidEmployee), port.Identity{}, nil},
		"sid: error":           {sid(sidEmployee), sid(sidEmployee), failed},
		"sid: lower case":      {sid(sidEmployee), sid(strings.ToLower(sidEmployee)), nil},
		"sid: group of admins": {sid(sidEmployee), sid("S-1-5-32-544"), nil},
	} {
		t.Run(name, func(t *testing.T) {
			calls := make(chan struct{}, 1)
			h := start(t, options{
				employee: tc.employee, identify: tc.identify,
				handlers: map[string]Handler{CmdStatus: Handle(func(context.Context, NoArgs) (Result, error) {
					calls <- struct{}{}
					return Result{Code: codes.OK}, nil
				})},
			})
			c := h.dial(tc.peer)
			c.expect(denied)
			c.closed()
			if n := c.server.Reads(); n != 0 {
				t.Errorf("%d reads", n)
			}
			if len(calls) != 0 {
				t.Error("the handler was called")
			}
		})
	}
}

func TestHandshake(t *testing.T) {
	h := start(t, options{})
	for _, line := range []string{
		hello, `{"v":"1.9"}`, `{"v":"1.10"}`, `{"v":"1.123456789012345678901234567890"}`,
		`{"v":"1.9","new":{"a":[1]},"id":"x","V":"2.0"}`, ` { "v" : "1.0" } `,
		`{"v":"2.0","v":"1.0"}`, `{"v":1,"v":"1.0"}`, `{"\u0076":"1.0"}`, "{\"v\":\"1.0\"}\r",
		`{"v":"1.0","p":"` + strings.Repeat("a", MaxLine-len(`{"v":"1.0","p":""}`)-1) + `"}`,
	} {
		c := h.dial(employee)
		c.send(line + "\n")
		c.expect(hello)
		c.status()
	}
	for _, line := range []string{
		`{"v":"0.9"}`, `{"v":"2.0"}`, `{"v":"10.0"}`, `{"v":"11.0"}`,
		statusReq, `hello`, ``, `null`, `[]`, `"1.0"`, `1.0`, `{}`, `{"v":"1.0"`,
		`{"v":1.0}`, `{"v":1}`, `{"v":null}`, `{"v":["1.0"]}`, `{"v":""}`,
		`{"v":"1"}`, `{"v":"1."}`, `{"v":".0"}`, `{"v":"1.0.0"}`, `{"v":"1.x"}`, `{"v":"1.-1"}`, `{"v":"+1.0"}`, `{"v":" 1.0"}`,
		`{"v":"01.0"}`, `{"v":"1.00"}`, `{"v":"1.09"}`,
		`{"V":"1.0"}`, `{"v ":"1.0"}`, `{"v":"1.0","v":"2.0"}`, `{"v":"1.0","v":null}`,
		`{"v":"1.0"}{"v":"1.0"}`, `{"v":"1.0"} x`, "\ufeff" + hello, "{\"v\":\"1.0\",\"p\":\"\xff\"}",
	} {
		c := h.dial(employee)
		c.send(line + "\n")
		if got := c.receive(); got != mismatch {
			t.Errorf("%q: %s", line, got)
		}
		c.closed()
	}

	t.Run("too long", func(t *testing.T) {
		h := start(t, options{})
		// Exactly the limit, no newline, and nothing more to come.
		c := h.dial(employee)
		c.send(hello[:len(hello)-1] + strings.Repeat(" ", MaxLine-len(hello)+1))
		c.expect(mismatch)
		c.closed()
	})
	t.Run("half a line", func(t *testing.T) {
		h := start(t, options{})
		c := h.dial(employee)
		c.send(hello)
		_ = c.Close()
		c.await(phaseEnded, 1)
		if n := h.rec.count(c.server, phaseHandshakeWrite); n != 0 {
			t.Error("a half line was answered")
		}
	})
}

// cursorHandler answers with the cursor it got.
func cursorHandler(_ context.Context, args LogsArgs) (Result, error) {
	return Result{Code: codes.OK, Data: map[string]string{"cursor": args.Cursor}}, nil
}

func TestRequests(t *testing.T) {
	// What the handler of route answers, by the name it gets.
	results := map[string]func() (Result, error){
		"page":       func() (Result, error) { return Result{Code: codes.OK, Next: `c"1<`}, nil },
		"code":       func() (Result, error) { return Result{Code: codes.TunnelDown, Data: json.RawMessage(nil)}, nil },
		"bad-code":   func() (Result, error) { return Result{}, nil },
		"other-code": func() (Result, error) { return Result{Code: "NOT_REGISTERED"}, nil },
		"bad-array":  func() (Result, error) { return Result{Code: codes.OK, Data: []int{1}}, nil },
		"bad-string": func() (Result, error) { return Result{Code: codes.OK, Data: "x"}, nil },
		"bad-raw":    func() (Result, error) { return Result{Code: codes.OK, Data: json.RawMessage{}}, nil },
		"bad-type":   func() (Result, error) { return Result{Code: codes.OK, Data: make(chan int)}, nil },
		"error":      func() (Result, error) { return Result{Code: codes.OK}, errors.New("MARKER") },
	}
	h := start(t, options{handlers: map[string]Handler{
		CmdLogs: Handle(cursorHandler),
		CmdRoute: Handle(func(_ context.Context, args RouteArgs) (Result, error) {
			return results[args.Name]()
		}),
		CmdDown: {},
		CmdUp:   Handle[NoArgs](nil),
	}})
	c := h.connect()
	ok := func(id, cursor string) string {
		return `{"id":"` + id + `","code":"OK","data":{"cursor":"` + cursor + `"},"next":null}`
	}
	coded := func(id, code string) string {
		return `{"id":` + id + `,"code":"` + code + `","data":null,"next":null}`
	}
	id64 := strings.Repeat("i", 64)
	for _, tc := range []struct{ line, want string }{
		{statusReq, statusOK},
		{`{"id":"s","cmd":"status","args":{"any":1}}`, coded(`"s"`, "COMMAND_REJECTED")},

		// Commands without a handler.
		{`{"id":"1","cmd":"dial"}`, coded(`"1"`, "COMMAND_REJECTED")},
		{`{"id":"1","cmd":"exec"}`, coded(`"1"`, "COMMAND_REJECTED")},
		{`{"id":"1","cmd":"up","args":{}}`, coded(`"1"`, "COMMAND_REJECTED")},
		{`{"id":"1","cmd":""}`, coded(`"1"`, "COMMAND_REJECTED")},
		{`{"id":"1","cmd":"Status"}`, coded(`"1"`, "COMMAND_REJECTED")},
		{`{"id":"1","cmd":"status "}`, coded(`"1"`, "COMMAND_REJECTED")},
		{`{"id":"1","cmd":"status\ud800"}`, coded(`"1"`, "COMMAND_REJECTED")},
		{`{"id":"1","cmd":"down"}`, coded(`"1"`, "COMMAND_REJECTED")},

		// Choice of the arguments: the last ones count, whatever they are.
		{`{"id":"1","cmd":"logs"}`, ok("1", "")},
		{`{"id":"1","cmd":"logs","args":null}`, ok("1", "")},
		{`{"id":"1","cmd":"logs","args": { "cursor" : "a" } }`, ok("1", "a")},
		{`{"id":"1","cmd":"logs","args":{"cursor":"a"},"args":{"cursor":"b"}}`, ok("1", "b")},
		{`{"id":"1","cmd":"logs","args":{"cursor":"a"},"args":{}}`, ok("1", "")},
		{`{"id":"1","cmd":"logs","args":{"cursor":"a"},"\u0061rgs":{"cursor":"b"}}`, ok("1", "b")},
		{`{"id":"1","cmd":"logs","args":[],"args":{"cursor":"b"}}`, ok("1", "b")},
		{`{"id":"1","cmd":"logs","args":{"x":1},"args":{"cursor":"b"}}`, ok("1", "b")},
		{`{"id":"1","cmd":"logs","args":{"cursor":"a"},"args":null}`, ok("1", "")},
		{`{"id":"1","cmd":"logs","args":[],"args":null}`, ok("1", "")},
		{`{"id":"1","cmd":"logs","Args":[],"x":{"args":[]}}`, ok("1", "")},
		{`{"id":"1","cmd":"logs","args":[]}`, coded(`"1"`, "COMMAND_REJECTED")},
		{`{"id":"1","cmd":"logs","args":{},"args":[]}`, coded(`"1"`, "COMMAND_REJECTED")},
		{`{"id":"1","cmd":"logs","args":{},"args":{"x":""}}`, coded(`"1"`, "COMMAND_REJECTED")},
		{`{"id":"1","cmd":"logs","args":{"cursor":"a"},"args":{"cursor":null}}`, coded(`"1"`, "COMMAND_REJECTED")},
		{`{"id":"1","cmd":"logs","args":{"cursor":"a"},"args":{"cursor":""}}`, coded(`"1"`, "COMMAND_REJECTED")},
		{`{"id":"1","cmd":"logs","args":"{}"}`, coded(`"1"`, "COMMAND_REJECTED")},
		{`{"id":"1","cmd":"logs","args":1}`, coded(`"1"`, "COMMAND_REJECTED")},
		{`{"id":"1","cmd":"logs","args":false}`, coded(`"1"`, "COMMAND_REJECTED")},

		// Unknown members next to them.
		{`{"id":"1","cmd":"logs","x":1e99999999999,"y":-0.1E+400}`, ok("1", "")},
		{`{"id":"1","cmd":"logs","x":` + strings.Repeat("[", 2000) + strings.Repeat("]", 2000) + `}`, ok("1", "")},
		{`{"id":"1","cmd":"logs","x":` + strings.Repeat(`{"x":`, 600) + "1" + strings.Repeat("}", 600) + `}`, ok("1", "")},
		{`{"id":"1","cmd":"logs","x":1,"x":"\ud800","\udc00":{"a":1,"a":2}}`, ok("1", "")},
		{`{"cmd":"logs","id":"1","cmd":"dial"}`, coded(`"1"`, "COMMAND_REJECTED")},
		{`{"id":"1","cmd":"logs","cmd":null}`, coded(`"1"`, "COMMAND_REJECTED")},

		// IDs and commands.
		{`{"id":"1","id":"2","cmd":"logs"}`, ok("2", "")},
		{`{"id":7,"id":"2","cmd":"dial","cmd":"logs"}`, ok("2", "")},
		{`{"id":"` + id64 + `","cmd":"logs"}`, ok(id64, "")},
		{`{"id":"!<&>~","cmd":"logs"}`, ok("!<&>~", "")},
		{`{"id":"\u0041\"\\","cmd":"logs"}`, ok(`A\"\\`, "")},
		{`{"id":"1"}`, coded(`"1"`, "COMMAND_REJECTED")},
		{`{"id":"1","cmd":null}`, coded(`"1"`, "COMMAND_REJECTED")},
		{`{"id":"1","cmd":1}`, coded(`"1"`, "COMMAND_REJECTED")},
		{`{"id":"1","Cmd":"logs"}`, coded(`"1"`, "COMMAND_REJECTED")},
		{`{"cmd":"logs"}`, rejected},
		{`{"id":null,"cmd":"logs"}`, rejected},
		{`{"ID":"1","cmd":"logs"}`, rejected},
		{`{"id":1,"cmd":"logs"}`, rejected},
		{`{"id":"","cmd":"logs"}`, rejected},
		{`{"id":"` + id64 + `i","cmd":"logs"}`, rejected},
		{`{"id":"a b","cmd":"logs"}`, rejected},
		{`{"id":"a\u0000","cmd":"logs"}`, rejected},
		{`{"id":"a\u007f","cmd":"logs"}`, rejected},
		{`{"id":"é","cmd":"logs"}`, rejected},
		{`{"id":"1","id":"","cmd":"logs"}`, rejected},

		// Not one JSON object.
		{``, rejected}, {`x`, rejected}, {`null`, rejected}, {`[]`, rejected}, {`"id"`, rejected},
		{`{"id":"1","cmd":"logs"`, rejected},
		{`{"id":"1","cmd":"logs",}`, rejected},
		{`{"id":"1","cmd":"logs"}{"id":"2","cmd":"logs"}`, rejected},
		{`{"id":"1","cmd":"logs"} 1`, rejected},
		{`{"id":"1","cmd":"logs","args":{"a":}}`, rejected},
		{"{\"id\":\"1\",\"cmd\":\"logs\",\"x\":\"\xff\"}", rejected},
		{"\ufeff" + statusReq, rejected},
		{strings.Repeat("[", MaxLine-1), rejected},

		// Results.
		{`{"id":"1","cmd":"route","args":{"name":"page"}}`, `{"id":"1","code":"OK","data":null,"next":"c\"1<"}`},
		{`{"id":"1","cmd":"route","args":{"name":"code"}}`, coded(`"1"`, "TUNNEL_DOWN")},
		{`{"id":"1","cmd":"route","args":{"name":"bad-code"}}`, coded(`"1"`, "INTERNAL_ERROR")},
		{`{"id":"1","cmd":"route","args":{"name":"other-code"}}`, coded(`"1"`, "INTERNAL_ERROR")},
		{`{"id":"1","cmd":"route","args":{"name":"bad-array"}}`, coded(`"1"`, "INTERNAL_ERROR")},
		{`{"id":"1","cmd":"route","args":{"name":"bad-string"}}`, coded(`"1"`, "INTERNAL_ERROR")},
		{`{"id":"1","cmd":"route","args":{"name":"bad-raw"}}`, coded(`"1"`, "INTERNAL_ERROR")},
		{`{"id":"1","cmd":"route","args":{"name":"bad-type"}}`, coded(`"1"`, "INTERNAL_ERROR")},
		{`{"id":"1","cmd":"route","args":{"name":"error"}}`, coded(`"1"`, "INTERNAL_ERROR")},
	} {
		c.send(tc.line + "\n")
		if got := c.receive(); got != tc.want {
			t.Errorf("%.100s:\n got  %.300s\n want %.300s", tc.line, got, tc.want)
		}
	}
	c.status() // the connection survived all of it
}

func TestRequestLines(t *testing.T) {
	t.Run("longest", func(t *testing.T) {
		h := start(t, options{handlers: map[string]Handler{CmdLogs: Handle(cursorHandler)}})
		c := h.connect()
		c.send(statusReq + strings.Repeat(" ", MaxLine-len(statusReq)-1) + "\n")
		c.expect(statusOK)
		c.status()
	})
	t.Run("too long", func(t *testing.T) {
		h := start(t, options{handlers: map[string]Handler{CmdLogs: Handle(cursorHandler)}})
		c, other := h.connect(), h.connect()
		c.send(`{"id":"1","cmd":"status"}` + strings.Repeat(" ", MaxLine-len(`{"id":"1","cmd":"status"}`)))
		c.expect(rejected)
		c.closed()
		other.status()
		h.connect().status()
	})
	t.Run("in pieces", func(t *testing.T) {
		h := start(t, options{handlers: map[string]Handler{CmdLogs: Handle(cursorHandler)}})
		c := h.connect()
		for _, b := range []byte(statusReq + "\n") {
			c.send(string(b))
		}
		c.expect(statusOK)
	})
	t.Run("several at once", func(t *testing.T) {
		h := start(t, options{handlers: map[string]Handler{CmdLogs: Handle(cursorHandler)}})
		c := h.connect()
		var lines, want []string
		for i := range 20 {
			id := strconv.Itoa(i)
			lines = append(lines, `{"id":"`+id+`","cmd":"logs"}`+"\n")
			want = append(want, `{"id":"`+id+`","code":"OK","data":{"cursor":""},"next":null}`)
		}
		c.send(strings.Join(lines, "") + statusReq[:5])
		var got []string
		for range want {
			got = append(got, c.receive())
		}
		if !slices.Equal(got, want) {
			t.Errorf("received %q", got)
		}
		c.send(statusReq[5:] + "\n")
		c.expect(statusOK)
	})
	t.Run("handshake and request at once", func(t *testing.T) {
		h := start(t, options{handlers: map[string]Handler{CmdLogs: Handle(cursorHandler)}})
		c := h.dial(employee)
		c.send(hello + "\n" + statusReq + "\n")
		c.expect(hello)
		c.expect(statusOK)
	})
	t.Run("CRLF", func(t *testing.T) {
		h := start(t, options{handlers: map[string]Handler{CmdLogs: Handle(cursorHandler)}})
		c := h.dial(employee)
		c.send(hello + "\r\n")
		c.expect(hello)
		c.send(statusReq + "\r\n")
		c.expect(statusOK)
	})
	t.Run("half a line", func(t *testing.T) {
		h := start(t, options{handlers: map[string]Handler{CmdLogs: Handle(cursorHandler)}})
		c := h.connect()
		c.send(statusReq)
		_ = c.Close()
		c.await(phaseEnded, 1)
		if h.rec.count(c.server, phaseHandle) != 0 || h.rec.count(c.server, phaseWrite) != 0 {
			t.Error("a half line was handled")
		}
	})
}

func TestResponseLength(t *testing.T) {
	var data any
	h := start(t, options{handlers: map[string]Handler{CmdLogs: Handle(func(context.Context, LogsArgs) (Result, error) {
		return Result{Code: codes.OK, Data: data}, nil
	})}})
	c := h.connect()
	ask := func(s string) string {
		data = map[string]string{"p": s} // the server is waiting for a request
		c.send(`{"id":"1","cmd":"logs"}` + "\n")
		return c.receive()
	}
	const frame = `{"id":"1","code":"OK","data":{"p":""},"next":null}` + "\n"
	const internal = `{"id":"1","code":"INTERNAL_ERROR","data":null,"next":null}`
	room := MaxLine - len(frame)

	want := strings.Replace(frame[:len(frame)-1], `""`, `"`+strings.Repeat("a", room)+`"`, 1)
	if len(want)+1 != MaxLine {
		t.Fatal("wrong test")
	}
	if got := ask(strings.Repeat("a", room)); got != want {
		t.Errorf("longest: %d bytes", len(got))
	}
	if got := ask(strings.Repeat("a", room+1)); got != internal {
		t.Errorf("one more: %.100s", got)
	}
	// The length is the one after escaping.
	if got := ask(strings.Repeat("\n", room/2)); len(got) != len(frame)-1+room/2*2 {
		t.Errorf("escaped: %d bytes", len(got))
	}
	if got := ask(strings.Repeat("\n", room/2+1)); got != internal {
		t.Errorf("escaped, one more: %.100s", got)
	}
	c.status()
}

// bomb panics while it is encoded.
type bomb struct{}

func (bomb) MarshalJSON() ([]byte, error) { panic("MARKER") }

func TestHandlerPanics(t *testing.T) {
	h := start(t, options{handlers: map[string]Handler{
		CmdUp:          Handle(func(context.Context, NoArgs) (Result, error) { panic("MARKER") }),
		CmdDown:        Handle(func(context.Context, NoArgs) (Result, error) { panic(errors.New("MARKER")) }),
		CmdCheckUpdate: Handle(func(context.Context, NoArgs) (Result, error) { return Result{Code: codes.OK, Data: bomb{}}, nil }),
	}})
	other := h.connect()
	for _, cmd := range []string{CmdUp, CmdDown, CmdCheckUpdate} {
		c := h.connect()
		c.send(`{"id":"1","cmd":"` + cmd + `"}` + "\n" + statusReq + "\n")
		c.expect(`{"id":"1","code":"INTERNAL_ERROR","data":null,"next":null}`)
		c.closed()
		other.status()
	}
}

// TestCheckPanics makes the check of the arguments panic.
func TestCheckPanics(t *testing.T) {
	table := commands
	t.Cleanup(func() { commands = table }) // after the server stopped
	commands = append(slices.Clone(table), define("bad", func(members) (NoArgs, bool) { panic("MARKER") }))
	h := start(t, options{handlers: map[string]Handler{"bad": Handle(statusHandler)}})
	other, c := h.connect(), h.connect()
	c.send(`{"id":"1","cmd":"bad"}` + "\n" + statusReq + "\n")
	c.expect(`{"id":"1","code":"INTERNAL_ERROR","data":null,"next":null}`)
	c.closed()
	other.status()
}

func TestRequestsOfOneConnectionAreSerial(t *testing.T) {
	b := newBlocker()
	h := start(t, options{handlers: map[string]Handler{CmdUp: Handle(b.handle)}})
	c, other := h.connect(), h.connect()
	c.send(`{"id":"1","cmd":"up"}` + "\n" + statusReq + "\n")
	receive(t, b.entered)
	other.status() // connections are served concurrently
	if n := h.rec.count(c.server, phaseHandle); n != 1 {
		t.Errorf("%d requests handled at a time", n)
	}
	close(b.release)
	c.expect(`{"id":"1","code":"OK","data":null,"next":null}`)
	c.expect(statusOK)
}

// TestReadsFollowIdentification checks that nothing is read while the
// identity is not known.
func TestReadsFollowIdentification(t *testing.T) {
	proceed := make(chan struct{})
	var reads int
	h := start(t, options{identify: func(c net.Conn) (port.Identity, error) {
		<-proceed
		reads = c.(*fake.ControlConn).Reads()
		return fake.PeerOf(c)
	}})
	c := h.dial(employee)
	go func() { _, _ = io.WriteString(c.Conn, hello+"\n") }()
	c.await(phaseIdentify, 1)
	close(proceed)
	c.expect(hello)
	if reads != 0 {
		t.Errorf("%d reads before the identity was known", reads)
	}
}

func TestStatusData(t *testing.T) {
	line, ok := success("1", Result{Code: codes.OK, Data: StatusData{Version: "1.2.3", Tunnel: TunnelStateDown, AccelJoin: AccelJoinNone}})
	if want := `{"id":"1","code":"OK","data":{"version":"1.2.3","device_id":null,"auto_check":false,"tunnel":"down","route":null,"last_handshake":null,"employee_state_dir":"","vm_hostname":null,"tls_certificate_sha256":null,"desktop_url":null,"pending_update":null,"routes":null,"route_active":null,"accel_join":"none","problem":null,"update_problem":null},"next":null}` + "\n"; !ok || string(line) != want {
		t.Errorf("%s, want %s", line, want)
	}

	// The longest values, with a character that JSON spells in six bytes.
	device, at := strings.Repeat("d", 28), "2026-01-01T00:00:00Z"
	dir := "/" + strings.Repeat("\u2028", 341) // 1024 bytes, state.json's limit
	vm, leaf, desktop := "oci-hub-a"+strings.Repeat("9", 19), strings.Repeat("f", 64), "https://255.255.255.255:8443/"
	pending := strings.Repeat("9", 64)
	// The most routes, of the longest names of code points of four bytes
	// each, which JSON spells as they are; the names cannot hold white space
	// such as U+2028.
	routes := make([]string, bundle.MaxEndpoints)
	for i := range routes {
		routes[i] = strings.Repeat(string(rune(0x1F600+i)), bundle.MaxEndpointNameRunes) // distinct, as in a bundle
	}
	// The route of a tunnel is always one of them.
	route, active := routes[0], routes[1]
	problem, undone := codes.RouteConflict, codes.UpdateRolledBack
	line, ok = success(strings.Repeat("i", maxID), Result{Code: codes.OK, Data: StatusData{
		Version: strings.Repeat("9", 64), DeviceID: &device, AutoCheck: true, Tunnel: TunnelStateConnecting, Route: &route, LastHandshake: &at,
		EmployeeStateDir: dir, VMHostname: &vm, TLSCertificateSHA256: &leaf, DesktopURL: &desktop, PendingUpdate: &pending, Routes: &routes,
		RouteActive: &active, AccelJoin: AccelJoinJoining, Problem: &problem, UpdateProblem: &undone,
	}})
	if !ok || len(line) > MaxLine {
		t.Fatalf("%d bytes, %v", len(line), ok)
	}
	var resp Response
	if err := json.Unmarshal(line, &resp); err != nil {
		t.Fatal(err)
	}
	want := `{"version":"` + strings.Repeat("9", 64) + `","device_id":"` + device + `","auto_check":true,"tunnel":"connecting","route":"` +
		route + `","last_handshake":"` + at + `","employee_state_dir":"/` + strings.Repeat(`\u2028`, 341) +
		`","vm_hostname":"` + vm + `","tls_certificate_sha256":"` + leaf + `","desktop_url":"` + desktop + `","pending_update":"` + pending + `","routes":["` + strings.Join(routes, `","`) +
		`"],"route_active":"` + active + `","accel_join":"joining","problem":"ROUTE_CONFLICT","update_problem":"UPDATE_ROLLED_BACK"}`
	if string(resp.Data) != want {
		t.Errorf("%s, want %s", resp.Data, want)
	}
}
