package tunnel

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"

	"github.com/blue126/remotecc-client/internal/core/bundle"
	"github.com/blue126/remotecc-client/test/e2e/fakehub"
)

// leaks reports whether text shows key, whole or in part.
func leaks(key [32]byte, text string) bool {
	var s fakehub.Secrets
	s.AddKey(key)
	return s.In(text)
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
	for _, text := range []string{fakehub.Rendered(marker), fakehub.Rendered(key.Private[:]), fakehub.Rendered(struct{ K [32]byte }{key.Private})} {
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
	coded := fmt.Errorf("%w, and %w", marker, syscall.EACCES)
	text := marker.Error() // what a device could return, with the marker
	errs := map[string]error{}
	failUp := func(name string, cfg Config, edit func(*fakehub.TUN, *recorder), make func(tun.Device, conn.Bind, func(Event)) engine) {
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
	failUp("name, errno", config(), func(d *fakehub.TUN, _ *recorder) { d.NameErr = coded }, newEngine)
	failUp("configure, errno", config(), func(_ *fakehub.TUN, n *recorder) {
		n.configureErr, n.onReset = coded, func() error { return coded }
	}, newEngine)
	failUp("MTU, errno", config(), func(d *fakehub.TUN, _ *recorder) { d.MTUErr = coded }, newEngine)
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
		failUp("write, logged", parse, none, func(d tun.Device, b conn.Bind, _ func(Event)) engine {
			return wgEngine{device.NewDevice(d, b, device.NewLogger(device.LogLevelVerbose, "")), &atomic.Uint64{}}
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
	cfg.Event = func(Event) {}
	if _, err := json.Marshal(cfg); err != nil { // the scan would see nothing
		t.Error(err)
	}
	values = append(values, stats, live, *cfgWithTime(cfg), &cfg, cfg)

	for name, err := range errs {
		if err == nil {
			t.Errorf("%s: no error", name)
			continue
		}
		for _, e := range fakehub.Tree(err) {
			if errors.Is(e, marker) || leaks(key.Private, fakehub.Rendered(e)) {
				t.Errorf("%s: the error holds the key", name)
			}
		}
	}
	for _, v := range values {
		if leaks(key.Private, fakehub.Rendered(v)) {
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
