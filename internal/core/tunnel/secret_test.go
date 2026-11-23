package tunnel

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"

	"github.com/blue126/remotecc-client/internal/core/bundle"
	"github.com/blue126/remotecc-client/test/e2e/fakehub"
)

// spellings are the ways in which a key could show up, whole or in part.
func spellings(key [32]byte) []string {
	var out []string
	clamped := key
	clamped[0] &= 248
	clamped[31] = clamped[31]&127 | 64
	for _, k := range [][]byte{key[:], clamped[:], key[:12], key[12:24]} {
		out = append(out, hex.EncodeToString(k), strings.ToUpper(hex.EncodeToString(k)),
			strings.TrimRight(base64.StdEncoding.EncodeToString(k), "="),
			strings.TrimRight(base64.URLEncoding.EncodeToString(k), "="),
			strings.Trim(fmt.Sprint(k), "[]"), strings.ReplaceAll(strings.Trim(fmt.Sprint(k), "[]"), " ", ","),
			strings.TrimSuffix(strings.TrimPrefix(fmt.Sprintf("%#v", k), "[]byte{"), "}"), string(k))
	}
	return out
}

func leaks(key [32]byte, text string) bool {
	for _, s := range spellings(key) {
		if strings.Contains(text, s) {
			return true
		}
	}
	return false
}

// rendered is v in every way the program could print or log it.
func rendered(v any) string {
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

// tree is err and everything below it.
func tree(err error) []error {
	out := []error{err}
	switch e := err.(type) {
	case interface{ Unwrap() error }:
		if u := e.Unwrap(); u != nil {
			out = append(out, tree(u)...)
		}
	case interface{ Unwrap() []error }:
		for _, u := range e.Unwrap() {
			out = append(out, tree(u)...)
		}
	}
	return out
}

// captured returns what f, and the devices it makes, write to the standard
// streams and the standard logger.
func captured(t *testing.T, f func()) string {
	t.Helper()
	file, err := os.CreateTemp(t.TempDir(), "output")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	stdout, stderr, logger := os.Stdout, os.Stderr, log.Writer()
	defer func() {
		os.Stdout, os.Stderr = stdout, stderr
		log.SetOutput(logger)
	}()
	os.Stdout, os.Stderr = file, file
	log.SetOutput(file)
	f()
	data, err := os.ReadFile(file.Name())
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestPrivateKeyNeverShows(t *testing.T) {
	key := fakehub.NewKey(t)
	marker := fmt.Errorf("private_key=%s, %s", hex.EncodeToString(key.Private[:]), key.File())
	for _, text := range []string{rendered(marker), rendered(key.Private[:]), rendered(struct{ K [32]byte }{key.Private})} {
		if !leaks(key.Private, text) {
			t.Fatal("the scan does not see a leak")
		}
	}

	config := func() Config {
		cfg := testConfig(t)
		cfg.WGKeyFile = bundle.NewSecret(key.File())
		cfg.Bind = newStubBind()
		return cfg
	}
	fails := func() error { return marker }
	text := marker.Error() // what a device could return, with the marker
	errs := map[string]error{}
	failUp := func(name string, cfg Config, edit func(*fakehub.TUN, *recorder), make func(tun.Device, conn.Bind) engine) {
		t.Helper()
		dev, nc := newTestTUN(), &recorder{onReset: fails}
		edit(dev, nc)
		_, err := up(cfg, dev, nc, newTestClock(), make)
		if err == nil {
			t.Fatalf("%s: no error", name)
		}
		errs[name] = err
	}
	none := func(*fakehub.TUN, *recorder) {}

	bad := config()
	bad.WGKeyFile = bundle.NewSecret(append(key.File(), '\n'))
	failUp("wg.key", bad, none, newEngine)
	bad = config()
	bad.HubPublicKey = key.Public
	failUp("own key", bad, none, newEngine)
	failUp("name", config(), func(d *fakehub.TUN, _ *recorder) { d.NameErr = marker }, newEngine)
	failUp("configure", config(), func(_ *fakehub.TUN, n *recorder) { n.configureErr = marker }, newEngine)
	failUp("MTU", config(), func(d *fakehub.TUN, _ *recorder) { d.MTUErr = marker }, newEngine)
	stub := newStubEngine(nil)
	stub.setErr = marker
	failUp("write, scripted", config(), none, stub.make)
	parse := config()
	parse.Bind = &stubBind{opened: make(chan struct{}), onParse: fails}
	out := captured(t, func() { failUp("write, real", parse, none, newEngine) })
	if out != "" {
		t.Errorf("a refused configuration prints %d bytes, key shown: %t", len(out), leaks(key.Private, out))
	}
	// The same with the library's log on shows that the capture works.
	out = captured(t, func() {
		failUp("write, logged", parse, none, func(d tun.Device, b conn.Bind) engine {
			return device.NewDevice(d, b, device.NewLogger(device.LogLevelVerbose, ""))
		})
	})
	if !leaks(key.Private, out) {
		t.Error("the capture does not see the library's log")
	}
	for name, print := range map[string]func(){
		"stdout": func() { fmt.Print("x") }, "stderr": func() { fmt.Fprint(os.Stderr, "x") }, "logger": func() { log.Print("x") },
	} {
		if captured(t, print) == "" {
			t.Errorf("the capture does not see %s", name)
		}
	}
	stub = newStubEngine(nil)
	stub.upErr = marker
	failUp("start, scripted", config(), none, stub.make)
	open := config()
	open.Bind = &stubBind{opened: make(chan struct{}), onOpen: func(int) error { return marker }}
	out = captured(t, func() {
		failUp("start, real", open, func(d *fakehub.TUN, _ *recorder) { d.HoldEventUp = true }, newEngine)
	})
	if out != "" {
		t.Errorf("a failed start prints %d bytes, key shown: %t", len(out), leaks(key.Private, out))
	}

	var values []any
	for name, get := range map[string]func() (string, error){
		"read":        func() (string, error) { return text, marker },
		"parse":       func() (string, error) { return text, nil },
		"parse value": func() (string, error) { return "public_key=00\ntx_bytes=" + text, nil },
	} {
		clock := newTestClock()
		nc := &recorder{onReset: fails}
		tn, err := up(config(), newTestTUN(), nc, clock, newStubEngine(get).make)
		if err != nil {
			t.Fatal(err)
		}
		_, errs[name+", Stats"] = tn.Stats()
		if err := clock.BlockUntil(limit(t), 1); err != nil {
			t.Fatal(err)
		}
		clock.Advance(selfCheckWindow)
		errs[name+", SelfCheck"] = tn.SelfCheck(limit(t))
		errs[name+", Close"] = closeTunnel(t, tn)
		values = append(values, tn)
	}

	// A working device: what it returns, and the tunnel itself.
	var live *Tunnel
	var stats Stats
	out = captured(t, func() {
		var err error
		live, err = Up(config(), newTestTUN(), &recorder{}, newTestClock())
		if err != nil {
			t.Fatal(err)
		}
		if stats, err = live.Stats(); err != nil {
			t.Fatal(err)
		}
		if err := closeTunnel(t, live); err != nil {
			t.Fatal(err)
		}
	})
	if out != "" {
		t.Errorf("a working device prints %d bytes, key shown: %t", len(out), leaks(key.Private, out))
	}
	cfg := config()
	values = append(values, stats, live, *cfgWithTime(cfg), &cfg, cfg)

	for name, err := range errs {
		if err == nil {
			t.Errorf("%s: no error", name)
			continue
		}
		for _, e := range tree(err) {
			if errors.Is(e, marker) || leaks(key.Private, rendered(e)) {
				t.Errorf("%s: the error holds the key", name)
			}
		}
	}
	for _, v := range values {
		if leaks(key.Private, rendered(v)) {
			t.Errorf("%T shows the key", v)
		}
	}
}

// cfgWithTime nests a configuration the way a caller could log it.
func cfgWithTime(c Config) *struct {
	At     time.Time
	Config Config
	hidden Config
} {
	return &struct {
		At     time.Time
		Config Config
		hidden Config
	}{time.Now(), c, c}
}
