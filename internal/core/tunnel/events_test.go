package tunnel

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/blue126/remotecc-client/test/e2e/fakehub"
)

// loggerCalls returns the calls of the logger in the files: those of the
// functions of a field called log, with a literal for a format.
func loggerCalls(t *testing.T, files []string) map[call]bool {
	t.Helper()
	found := map[call]bool{}
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), file, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			c, ok := n.(*ast.CallExpr)
			if !ok || len(c.Args) == 0 {
				return true
			}
			fun, ok := c.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			recv, ok := fun.X.(*ast.SelectorExpr)
			if !ok || recv.Sel.Name != "log" {
				return true
			}
			lit, ok := c.Args[0].(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				return true
			}
			format, err := strconv.Unquote(lit.Value)
			if err != nil {
				t.Fatal(err)
			}
			found[call{level(fun.Sel.Name), format}] = true
			return true
		})
	}
	return found
}

// TestEventsAreInTheLibrary looks for the known calls in the pinned library.
func TestEventsAreInTheLibrary(t *testing.T) {
	out, err := exec.Command("go", "list", "-f", "{{.Dir}}", "golang.zx2c4.com/wireguard/device").Output()
	if err != nil {
		t.Fatal(err)
	}
	files, err := filepath.Glob(filepath.Join(strings.TrimSpace(string(out)), "*.go"))
	if err != nil {
		t.Fatal(err)
	}
	found := loggerCalls(t, files)
	have := map[Event]bool{}
	for c, e := range events {
		have[e] = true
		if !found[c] {
			t.Errorf("no %s(%q) in the library", c.level, c.format)
		}
		other := call{levelError, c.format}
		if c.level == levelError {
			other.level = levelVerbose
		}
		if found[other] {
			t.Errorf("%q has two levels", c.format)
		}
	}
	for _, e := range []Event{EventInitiation, EventResponse, EventKeypair, EventTUNRead, EventTUNWrite, EventSend, EventBindUpdate} {
		if !have[e] {
			t.Errorf("no call for %s", e)
		}
	}
	if !found[responseReceived] {
		t.Errorf("no %s(%q) in the library", responseReceived.level, responseReceived.format)
	}
	// The check itself: a literal that the library has at another level, and
	// one that only looks like a call of the logger.
	for _, c := range []call{
		{levelVerbose, "Bind close failed: %v"},
		{levelError, "invalid state for keypair derivation: %v"},
	} {
		if found[c] {
			t.Errorf("%v is found", c)
		}
	}
	if !found[call{levelVerbose, "Device closed"}] {
		t.Error("a call is not found")
	}
}

func TestLogger(t *testing.T) {
	rows := []struct {
		level, format string
		want          Event
	}{
		{"Errorf", "%v - Failed to create initiation message: %v", "wireguard_initiation_failed"},
		{"Errorf", "%v - Failed to send handshake initiation: %v", "wireguard_initiation_failed"},
		{"Errorf", "%v - Failed to create response message: %v", "wireguard_response_failed"},
		{"Errorf", "%v - Failed to send handshake response: %v", "wireguard_response_failed"},
		{"Errorf", "%v - Failed to derive keypair: %v", "wireguard_keypair_failed"},
		{"Errorf", "Failed to read packet from TUN device: %v", "wireguard_tun_read_failed"},
		{"Errorf", "Failed to write packets to TUN device: %v", "wireguard_tun_write_failed"},
		{"Errorf", "%v - Failed to send data packets: %v", "wireguard_send_failed"},
		{"Verbosef", "Failed to receive %s packet: %v", "wireguard_receive_failed"},
		{"Errorf", "Unable to update bind: %v", "wireguard_bind_update_failed"},
		{"Errorf", "Bind close failed: %v", "wireguard_bind_close_failed"},
	}
	if len(events) != len(rows) {
		t.Errorf("%d rows, want %d", len(events), len(rows))
	}
	var got []Event
	responses := 0
	l := newLogger(func(e Event) { got = append(got, e) }, func() { responses++ })
	for _, c := range rows {
		got = nil
		printf, other := l.Errorf, l.Verbosef
		if c.level == "Verbosef" {
			printf, other = other, printf
		}
		printf(c.format, "argument")
		if !slices.Equal(got, []Event{c.want}) {
			t.Errorf("%v: %q", c, got)
		}
		got = nil
		other(c.format, "argument")
		if slices.Contains(got, c.want) {
			t.Errorf("%v at the other level: %q", c, got)
		}
	}
	dynamic := "private_key=" + strings.Repeat("0", 64)
	for _, format := range []string{"%v", dynamic, "", "Failed to read packet from TUN device: x"} {
		got = nil
		l.Verbosef(format, "argument")
		if len(got) != 0 {
			t.Errorf("Verbosef(%q): %q", format, got)
		}
		l.Errorf(format, "argument")
		if !slices.Equal(got, []Event{"wireguard_error"}) {
			t.Errorf("Errorf(%q): %q", format, got)
		}
	}
	// A handshake response is counted, and no event, at its own level alone.
	if responses != 0 {
		t.Errorf("%d responses", responses)
	}
	got = nil
	l.Verbosef(responseReceived.format, "argument")
	if responses != 1 || len(got) != 0 {
		t.Errorf("%d responses, events %q", responses, got)
	}
	l.Errorf(responseReceived.format, "argument")
	if responses != 1 {
		t.Errorf("%d responses", responses)
	}
	silent := newLogger(nil, func() { responses++ })
	silent.Errorf("%v", "argument")
	silent.Verbosef("%v", "argument")
	silent.Verbosef(responseReceived.format, "argument")
	if responses != 2 {
		t.Errorf("%d responses", responses)
	}
}

// eventLog collects events.
type eventLog struct {
	mu   sync.Mutex
	list []Event
}

func (l *eventLog) add(e Event) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.list = append(l.list, e)
}

func (l *eventLog) events() []Event {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.list)
}

// TestDeviceEvents takes events from the real library.
func TestDeviceEvents(t *testing.T) {
	for name, tc := range map[string]struct {
		edit func(*stubBind, *fakehub.TUN)
		want Event
	}{
		"update of the bind": {func(b *stubBind, d *fakehub.TUN) {
			d.HoldEventUp = true
			b.onOpen = func(int) error { return errInjected }
		}, EventBindUpdate},
		"configuration": {func(b *stubBind, _ *fakehub.TUN) { b.onParse = func() error { return errInjected } }, EventError},
	} {
		t.Run(name, func(t *testing.T) {
			var l eventLog
			cfg, bind, dev := testConfig(t), newStubBind(), newTestTUN()
			tc.edit(bind, dev)
			cfg.Bind, cfg.Event = bind, l.add
			out := captured(t, func() {
				if _, err := Up(cfg, dev, &recorder{}, newTestClock()); err == nil {
					t.Error("no error")
				}
			})
			if got := l.events(); !slices.Equal(got, []Event{tc.want}) || out != "" {
				t.Errorf("events %q, want %s; printed %d bytes", got, tc.want, len(out))
			}
		})
	}
	t.Run("TUN", func(t *testing.T) {
		var l eventLog
		cfg, dev := testConfig(t), newTestTUN()
		cfg.Bind, cfg.Event = newStubBind(), l.add
		tn := mustUp(t, cfg, dev, &recorder{}, newTestClock())
		dev.Fail(fmt.Errorf("injected"))
		await(t, limit(t), tn.Done(), "the device is lost")
		if got := l.events(); !slices.Equal(got, []Event{EventTUNRead}) {
			t.Errorf("events %q", got)
		}
	})
}
