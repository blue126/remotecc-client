package control

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strings"
	"testing"

	"github.com/blue126/remotecc-client/internal/core/codes"
)

// FuzzRequests sends any bytes after the handshake.
func FuzzRequests(f *testing.F) {
	for _, s := range requestSeeds() {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, stream []byte) {
		fuzzStream(t, []byte(hello+"\n"), stream)
	})
}

// FuzzConnection sends any bytes from the start.
func FuzzConnection(f *testing.F) {
	for _, s := range []string{
		"", "\n", "\r\n", hello, "x\n", `{"v":"1.9","x":[]}` + "\n", `{"v":"2.0"}` + "\n" + statusReq + "\n",
		strings.Repeat("x", MaxLine), strings.Repeat("x", MaxLine-1) + "\n",
	} {
		f.Add([]byte(s))
	}
	for _, s := range requestSeeds() {
		f.Add([]byte(hello + "\n" + s))
	}
	f.Fuzz(func(t *testing.T, stream []byte) {
		fuzzStream(t, nil, stream)
	})
}

func requestSeeds() []string {
	seeds := []string{
		"", "\n", "x\n", "{}\n", "null\n", "[]\n", statusReq, statusReq + "\r\n",
		statusReq + "\n" + statusReq + "\n" + statusReq[:9],
		strings.Repeat("x", MaxLine), statusReq + strings.Repeat(" ", MaxLine-len(statusReq)-1) + "\n",
		statusReq + "\n" + strings.Repeat("[", MaxLine+1) + "\n" + statusReq + "\n",
		strings.Repeat("\n", 2*MaxLine),
		`{"id":"1","cmd":"dial"}` + "\n", `{"id":"1"}` + "\n", `{"cmd":"up"}` + "\n",
		`{"id":"1","cmd":"dial","cmd":"up","args":[],"args":null,"x":1e999}` + "\n",
		"{\"id\":\"1\",\"cmd\":\"up\",\"x\":\"\xff\"}\n",
	}
	var all strings.Builder
	for _, c := range validArgs {
		s := `{"id":"1","cmd":"` + c.cmd + `","args":` + c.args + "}\n"
		seeds = append(seeds, s)
		all.WriteString(s)
	}
	for _, c := range Commands() {
		for _, args := range invalidArgs(c.Name) {
			s := `{"id":"1","cmd":"` + c.Name + `","args":` + args + "}\n"
			if len(s) < 200 {
				all.WriteString(s)
			}
		}
	}
	return append(seeds, all.String())
}

// fuzzStream sends greeting, a valid handshake or nothing, and then stream,
// and checks everything that comes back. The server is stopped, and checked
// for leftovers, when t ends.
func fuzzStream(t *testing.T, greeting, stream []byte) {
	made := &calls{}
	h := start(t, options{handlers: made.handlers()})
	other := h.connect()
	alive := func() {
		t.Helper()
		other.send(`{"id":"o","cmd":"status"}` + "\n")
		other.expect(`{"id":"o","code":"OK","data":null,"next":null}`)
		made.take()
	}
	c := h.dial(employee)

	output := make(chan []byte, 1)
	go func() {
		b, _ := io.ReadAll(c.r)
		output <- b
	}()
	// The empty write is received by a Read, and a server that reads again
	// has answered everything it got.
	open := true
	for _, b := range [][]byte{greeting, stream, nil} {
		if _, err := c.Conn.Write(b); err != nil {
			if !errors.Is(err, io.ErrClosedPipe) {
				t.Fatalf("write: %v", err)
			}
			open = false
			break
		}
	}
	if open {
		_ = c.Close()
	}
	got := receive(t, output)
	c.await(phaseEnded, 1)
	handled := made.take()
	// The time limit of a session ends right after it.
	if !h.rec.until(func() bool { return h.rec.tasks == 3 && h.rec.conns == 1 }) {
		t.Error("the connection left something behind")
	}
	alive()

	checkOutput(t, append(bytes.Clone(greeting), stream...), got, open, handled)
}

// checkOutput checks got, which a server answered to all of stream, and
// handled, the calls it made. open is whether it wanted more.
func checkOutput(t *testing.T, stream, got []byte, open bool, handled []call) {
	t.Helper()
	answers := bytes.SplitAfter(got, []byte("\n"))
	if n := len(answers) - 1; len(answers[n]) == 0 {
		answers = answers[:n]
	}
	lines, whole := splitLines(stream)

	if len(lines) == 0 { // no handshake, whole or too long
		if len(answers) != 0 || !open {
			t.Fatalf("answered %q, open %v", got, open)
		}
	} else if len(answers) == 0 {
		t.Fatal("no answer to the handshake")
	} else if string(answers[0]) != `{"v":"1.0"}`+"\n" {
		if string(answers[0]) != mismatch+"\n" || len(answers) != 1 || open || len(handled) != 0 {
			t.Fatalf("answered %q, open %v, handled %v", got, open, handled)
		}
		return
	} else if len(answers) != len(lines) || open != whole {
		t.Fatalf("%d answers to %d lines, open %v", len(answers), len(lines), open)
	}

	succeeded := 0
	for i, a := range answers {
		if i == 0 {
			continue
		}
		code := checkEnvelope(t, a)
		if code == codes.OK {
			succeeded++
		} else if code != codes.CommandRejected {
			t.Errorf("answered %s", a)
		}
		if !whole && i == len(answers)-1 && string(a) != rejected+"\n" {
			t.Errorf("a line that is too long was answered with %s", a)
		}
	}
	if succeeded != len(handled) {
		t.Errorf("%d handled, %d successful", len(handled), succeeded)
	}
	for _, c := range handled {
		checkCall(t, c)
	}
}

// splitLines returns the lines that a server takes from stream. whole is
// false when the last one is too long, and ends the connection.
func splitLines(stream []byte) (lines [][]byte, whole bool) {
	for {
		i := bytes.IndexByte(stream[:min(len(stream), 4096)], '\n')
		switch {
		case i >= 0:
			lines = append(lines, stream[:i])
			stream = stream[i+1:]
		case len(stream) >= 4096:
			return append(lines, stream[:4096]), false
		default:
			return lines, true
		}
	}
}

// envelope is the only spelling of a response here: no data, no next page.
var envelope = regexp.MustCompile(`^\{"id":(null|"(?:[^"\\]|\\["\\])+"),"code":"([A-Z_]+)","data":null,"next":null\}\n$`)

func checkEnvelope(t *testing.T, line []byte) codes.Code {
	t.Helper()
	m := envelope.FindSubmatch(line)
	if m == nil || len(line) > 4096 {
		t.Fatalf("not an envelope: %q", line)
	}
	var id *string
	if err := json.Unmarshal(m[1], &id); err != nil {
		t.Fatalf("ID of %q: %v", line, err)
	}
	if id != nil && !regexp.MustCompile(`^[!-~]{1,64}$`).MatchString(*id) {
		t.Errorf("ID of %q", line)
	}
	code := codes.Code(m[2])
	if id == nil && code != codes.CommandRejected {
		t.Errorf("no ID in %q", line)
	}
	return code
}

var (
	routeText  = regexp.MustCompile(`^[^\p{Cc}\p{Z}]{1,32}$`)
	cursorText = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
)

// checkCall checks what a handler got.
func checkCall(t *testing.T, c call) {
	t.Helper()
	ok := false
	switch args := c.args.(type) {
	case NoArgs:
		ok = true
	case RouteArgs:
		ok = routeText.MatchString(args.Name)
	case AutoCheckArgs:
		ok = args.State == "on" || args.State == "off"
	case LogsArgs:
		ok = args.Cursor == "" || cursorText.MatchString(args.Cursor)
	}
	if !ok {
		t.Errorf("handled %q with %#v", c.cmd, c.args)
	}
}
