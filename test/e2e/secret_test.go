package e2e

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/tun"

	"github.com/blue126/remotecc-client/internal/app/cli"
	"github.com/blue126/remotecc-client/internal/app/daemon"
	"github.com/blue126/remotecc-client/internal/core/bundle"
	"github.com/blue126/remotecc-client/internal/core/codes"
	"github.com/blue126/remotecc-client/internal/core/control"
	"github.com/blue126/remotecc-client/internal/core/tunnel"
	"github.com/blue126/remotecc-client/internal/port"
	"github.com/blue126/remotecc-client/internal/port/fake"
	"github.com/blue126/remotecc-client/test/e2e/fakehub"
)

// secretError is an error, and a value, that shows everything. It has a
// system error for a cause.
type secretError string

func (e secretError) Error() string { return string(e) }
func (e secretError) Unwrap() error { return syscall.EACCES }

// treasure is a published test bundle and what must not be shown of it.
type treasure struct {
	bundle  *bundle.Bundle
	public  [32]byte
	secrets fakehub.Secrets
	marker  secretError
}

func newTreasure(t *testing.T) *treasure {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "docs", "contracts", "testdata", "bundle-v3", "ok-base", bundle.OuterZipName))
	if err != nil {
		t.Fatal(err)
	}
	r, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{}
	for _, f := range r.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		if files[f.Name], err = io.ReadAll(rc); err != nil {
			t.Fatal(err)
		}
		_ = rc.Close()
	}
	b := vector(t, "ok-base")
	tr := &treasure{bundle: b}
	if tr.public, err = tunnel.PublicKey(b.Root.WGKeyFile); err != nil {
		t.Fatal(err)
	}
	var private [32]byte
	if n, err := base64.StdEncoding.Decode(private[:], bytes.TrimSpace(files[bundle.FileWGKey])); err != nil || n != len(private) {
		t.Fatal("wg.key is not a key")
	}
	parsed, err := ssh.ParseRawPrivateKey(files[bundle.FileClientKey])
	if err != nil {
		t.Fatal(err)
	}
	key, ok := parsed.(*ed25519.PrivateKey)
	if !ok {
		t.Fatalf("a %T", parsed)
	}
	tr.secrets.AddKey(private)
	tr.secrets.AddKey([32]byte(key.Seed()))
	tr.secrets.AddFile(raw)
	for _, name := range []string{bundle.FileManifest, bundle.FileClientKey, bundle.FileSignature} {
		if len(files[name]) == 0 {
			t.Fatalf("no %s", name)
		}
		tr.secrets.AddFile(files[name])
	}
	tr.marker = secretError(fmt.Sprintf("%s %x %v %s %x %s %s %s", files[bundle.FileWGKey], private, private,
		files[bundle.FileClientKey], key.Seed(), files[bundle.FileManifest], files[bundle.FileSignature], raw))

	// The controls: every one of them is found, in every way to print it.
	for name, v := range map[string]any{
		"wg.key": string(files[bundle.FileWGKey]), "wg.key, bytes": private, "wg.key, slice": private[:],
		"client-key": string(files[bundle.FileClientKey]), "seed": key.Seed(),
		"manifest": string(files[bundle.FileManifest]), "signature": files[bundle.FileSignature], "zip": raw,
		"marker": tr.marker, "wrapped": fmt.Errorf("x: %w", tr.marker), "joined": errors.Join(io.EOF, tr.marker),
		"field": &struct{ Err error }{tr.marker},
	} {
		if !tr.secrets.In(fakehub.Rendered(v)) {
			t.Fatalf("the scan does not see the %s", name)
		}
	}
	for _, text := range []string{"", "connect_failed", string(files[bundle.FileWGKey][:8]), b.DeviceID} {
		if tr.secrets.In(text) {
			t.Fatalf("the scan sees a secret in %q", text)
		}
	}
	return tr
}

// scan fails the test when text shows a secret. It does not show it itself.
func (tr *treasure) scan(t *testing.T, what, text string) {
	t.Helper()
	if tr.secrets.In(text) {
		t.Errorf("%s: a secret shows", what)
	}
}

// faults makes ports fail, by name.
type faults struct {
	mu   sync.Mutex
	errs map[string]error
	hits map[string]int
}

func (f *faults) set(name string, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.errs == nil {
		f.errs = map[string]error{}
	}
	f.errs[name] = err
}

func (f *faults) get(name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.errs[name] != nil {
		if f.hits == nil {
			f.hits = map[string]int{}
		}
		f.hits[name]++
	}
	return f.errs[name]
}

// happened reports whether something has failed with the error of name.
func (f *faults) happened(name string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.hits[name] > 0
}

type faultyFS struct {
	port.PrivFS
	f *faults
}

func (p faultyFS) ReadFile(path string) ([]byte, error) {
	if err := p.f.get("read " + path); err != nil {
		return nil, err
	}
	return p.PrivFS.ReadFile(path)
}

type faultyNet struct {
	port.NetConfig
	f *faults
}

func (p faultyNet) Configure(ifname string, local, peer netip.Addr, route netip.Prefix, mtu int) error {
	if err := p.f.get("configure"); err != nil {
		return err
	}
	return p.NetConfig.Configure(ifname, local, peer, route, mtu)
}

func (p faultyNet) Reset(ifname string) error {
	if err := p.f.get("reset"); err != nil {
		return err
	}
	return p.NetConfig.Reset(ifname)
}

type faultyResolver struct {
	port.Resolver
	f *faults
}

func (p faultyResolver) LookupIP(ctx context.Context, host string) ([]netip.Addr, error) {
	if err := p.f.get("resolve"); err != nil {
		return nil, err
	}
	return p.Resolver.LookupIP(ctx, host)
}

type faultyPeers struct {
	port.PeerCred
	f *faults
}

func (p faultyPeers) Identify(c net.Conn) (port.Identity, error) {
	if err := p.f.get("identify"); err != nil {
		return port.Identity{}, err
	}
	return p.PeerCred.Identify(c)
}

// faultyClock panics in the goroutine of up, which takes a timer of 120 s.
type faultyClock struct {
	systemClock
	f *faults
}

func (p faultyClock) NewTimer(d time.Duration) port.Timer {
	if err := p.f.get("clock"); err != nil && d == 120*time.Second {
		panic(err)
	}
	return p.systemClock.NewTimer(d)
}

type faultyTUN struct {
	tun.Device
	f *faults
}

func (p faultyTUN) Name() (string, error) {
	if err := p.f.get("name"); err != nil {
		return "", err
	}
	return p.Device.Name()
}

func (p faultyTUN) MTU() (int, error) {
	if err := p.f.get("mtu"); err != nil {
		return 0, err
	}
	return p.Device.MTU()
}

type faultyBind struct {
	conn.Bind
	f *faults
}

func (p faultyBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	if err := p.f.get("bind"); err != nil {
		return nil, 0, err
	}
	return p.Bind.Open(port)
}

func (p faultyBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	if err := p.f.get("endpoint"); err != nil {
		return nil, err
	}
	return p.Bind.ParseEndpoint(s)
}

func (p faultyBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	if err := p.f.get("send"); err != nil {
		return err
	}
	return p.Bind.Send(bufs, ep)
}

// syncBuffer is a buffer for several goroutines.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

// End, Size and ReadAt make it a daemon.LogReader with one file, so that the
// command logs gives out what the daemon wrote.
func (b *syncBuffer) End() (uint32, int64) { return 1, int64(len(b.String())) }

func (b *syncBuffer) Size(file uint32) (int64, error) {
	if file != 1 {
		return 0, fs.ErrNotExist
	}
	return int64(len(b.String())), nil
}

func (b *syncBuffer) ReadAt(file uint32, p []byte, off int64) (int, error) {
	if file != 1 {
		return 0, fs.ErrNotExist
	}
	return strings.NewReader(b.String()).ReadAt(p, off)
}

// newLogs returns a logger at the lowest level, and what it writes.
func newLogs() (*slog.Logger, *syncBuffer, *syncBuffer) {
	var asJSON, asText syncBuffer
	opts := &slog.HandlerOptions{Level: slog.LevelDebug, AddSource: true}
	return slog.New(slog.NewMultiHandler(slog.NewJSONHandler(&asJSON, opts), slog.NewTextHandler(&asText, opts))), &asJSON, &asText
}

// TestNothingSecretShows drives a daemon whose ports fail, with errors that
// hold everything secret, through all commands.
func TestNothingSecretShows(t *testing.T) {
	tr := newTreasure(t)
	m := newMachine(t, fakehub.Options{Client: tr.public})
	const host = "hub.example.com"
	tr.bundle.Root.HubPublicKey = m.hub.Key.Public
	tr.bundle.Root.DeviceAddress = netip.PrefixFrom(fakehub.DeviceAddress, 32)
	tr.bundle.Root.Gateway = fakehub.Gateway
	tr.bundle.Root.Endpoints = []bundle.Endpoint{{Name: "main", Host: host}}
	m.installBundle(tr.bundle)

	f := &faults{}
	log, asJSON, asText := newLogs()
	m.lis.OnAccept = func() error { return f.get("accept") }
	f.set("read "+m.files.Device.Path, tr.marker)
	m.start(func(d *daemon.Deps) {
		d.Log, d.Logs = log, asJSON
		d.FS = faultyFS{d.FS, f}
		d.NetConfig = faultyNet{d.NetConfig, f}
		d.Resolver = faultyResolver{&fake.Resolver{Hosts: map[string][]netip.Addr{host: {m.hub.Endpoint.Addr()}}}, f}
		d.Peers = faultyPeers{d.Peers, f}
		d.Clock = faultyClock{f: f}
		open, bind := d.OpenTUN, d.Bind
		d.OpenTUN = func(mtu int) (tun.Device, error) {
			if err := f.get("open"); err != nil {
				return nil, err
			}
			dev, err := open(mtu)
			if err != nil {
				return nil, err
			}
			return faultyTUN{dev, f}, nil
		}
		d.Bind = func() conn.Bind { return faultyBind{bind(), f} }
	})
	ended := false
	t.Cleanup(func() {
		if !ended {
			m.cancel()
			<-m.result
		}
	})
	t.Cleanup(func() {
		if t.Failed() { // every key in it is made for this test
			t.Logf("the log:\n%s", asJSON.String())
		}
	})
	logged := func(line string) {
		t.Helper()
		eventually(t, m.ctx, line, func() bool { return strings.Contains(asJSON.String(), line) })
	}
	ask := func(cmd, args, code string) {
		t.Helper()
		answer := m.ask(cmd, args)
		tr.scan(t, "answer to "+cmd, answer)
		if !strings.Contains(answer, `"code":"`+code+`"`) {
			t.Errorf("%s: not %s", cmd, code)
		}
	}
	logged(`"reason":"device_unreadable","cause":"permission_denied","errno":`)
	ask("down", "{}", "OK")
	f.set("read "+m.files.Device.Path, nil)

	for _, tc := range []struct{ fault, code, reason string }{
		{"read " + m.files.State.Path, "INTERNAL_ERROR", "state_unreadable"},
		{"read " + m.files.WGKey.Path, "INTERNAL_ERROR", "key_unreadable"},
		{"resolve", "TUNNEL_DOWN", "resolve"},
		{"open", "TUNNEL_DOWN", "interface_open"},
		{"name", "TUNNEL_DOWN", "interface_name"},
		{"configure", "TUNNEL_DOWN", "interface_configure"},
		{"mtu", "TUNNEL_DOWN", "interface_mtu"},
		{"endpoint", "TUNNEL_DOWN", "wireguard_setup"},
		{"bind", "TUNNEL_DOWN", "wireguard_start"},
		{"clock", "INTERNAL_ERROR", "panic"},
	} {
		f.set(tc.fault, tr.marker)
		ask("up", "{}", tc.code)
		ask("status", "{}", "OK")
		ask("down", "{}", "OK")
		f.set(tc.fault, nil)
		logged(`"reason":"` + tc.reason + `"`)
	}
	logged(`"msg":"wireguard_error"`)
	logged(`"msg":"wireguard_bind_update_failed"`)
	logged(`"msg":"command_failed","reason":"panic","command":"up"`)

	// A failed cleanup after a failure.
	f.set("configure", tr.marker)
	f.set("reset", tr.marker)
	ask("up", "{}", "TUNNEL_DOWN")
	ask("down", "{}", "INTERNAL_ERROR")
	logged(`"msg":"cleanup_failed","reason":"reset","cause":"permission_denied"`)
	f.set("configure", nil)
	f.set("reset", nil)
	ask("down", "{}", "OK")

	// A key file that is not a key.
	whole := tr.bundle.Root.WGKeyFile.Reveal()
	put := func(data []byte) {
		t.Helper()
		if err := m.fs.WriteFileAtomic(m.files.WGKey.Path, data, m.files.WGKey.Mode); err != nil {
			t.Fatal(err)
		}
	}
	put(append(bytes.Clone(whole), 'x'))
	ask("up", "{}", "INTERNAL_ERROR")
	ask("down", "{}", "OK")
	logged(`"reason":"key_invalid"`)
	put(whole)

	// A tunnel that cannot send.
	f.set("send", tr.marker)
	waiting := make(chan string, 1)
	go func() { waiting <- m.ask("up", "{}") }()
	// Not the line in the log: one of the failures above may have written it,
	// and then it is not written again for a minute.
	eventually(t, m.ctx, "a failure to send", func() bool { return f.happened("send") })
	logged(`"msg":"wireguard_initiation_failed"`)
	ask("down", "{}", "OK")
	tr.scan(t, "answer to up", <-waiting)
	f.set("send", nil)

	// Peers.
	f.set("identify", tr.marker)
	tr.scan(t, "answer to a peer", m.dialed(port.Identity{Kind: port.IdentityUID, Value: employeeUID}))
	f.set("identify", nil)
	tr.scan(t, "answer to a peer", m.dialed(port.Identity{Kind: port.IdentityUID, Value: "502"}))
	tr.scan(t, "answer to a peer", m.dialed(port.Identity{Kind: port.IdentityUID, Value: string(tr.marker)}))
	logged(`"reason":"identify_failed","cause":"permission_denied"`)
	logged(`"reason":"not_allowed","uid":"502"`)

	// All commands, with a tunnel that works.
	for _, c := range control.Commands() {
		code := "COMMAND_REJECTED"
		args := "{}"
		switch c.Name {
		case control.CmdStatus, control.CmdUp, control.CmdLogs:
			code = "OK"
		case control.CmdDown:
			continue // below
		case control.CmdRoute:
			code, args = "ROUTE_CHANGED", `{"name":"main"}`
		case control.CmdSetAutoCheck:
			code, args = "OK", `{"state":"on"}`
		}
		ask(c.Name, args, code)
		secret, err := json.Marshal(string(tr.marker[:40]))
		if err != nil {
			t.Fatal(err)
		}
		ask(c.Name, `{`+string(secret)+`:`+string(secret)+`}`, "COMMAND_REJECTED")
	}
	logged(`"msg":"first_handshake","handshake_at":"`)
	ask("status", "{}", "OK")
	m.settle()
	f.set("reset", tr.marker)
	ask("down", "{}", "INTERNAL_ERROR")
	logged(`"msg":"cleanup_failed","reason":"close","cause":"permission_denied"`)

	// The whole log, as the employee gets it: all the failures are in it.
	written := asJSON.String()
	given := m.logs()
	tr.scan(t, "logs", given)
	if !strings.HasPrefix(given, written) || !strings.Contains(given, `"msg":"command_failed","reason":"panic","command":"up"`) {
		t.Errorf("logs gave %d bytes, %d are written", len(given), len(written))
	}
	checkLog(t, given)

	// The end, with everything failing.
	f.set("accept", errors.Join(net.ErrClosed, tr.marker))
	_ = m.dialed(port.Identity{Kind: port.IdentityUID, Value: "502"}) // wakes Accept
	logged(`"msg":"control_accept_failed","cause":"permission_denied"`)
	err := <-m.result
	ended = true
	if !errors.Is(err, daemon.ErrCleanup) || !errors.Is(err, tr.marker) {
		t.Error("Run does not return the errors")
	}
	tr.scan(t, "error of Run", fakehub.Rendered(err))
	logged(`"msg":"control_failed","cause":"permission_denied"`)
	logged(`"msg":"daemon_stopped","reason":"cleanup_failed"`)

	tr.scan(t, "log, JSON", asJSON.String())
	tr.scan(t, "log, text", asText.String())
	checkLog(t, asJSON.String())
}

// logs returns the log as status --logs fetches it.
func (m *machine) logs() string {
	m.t.Helper()
	c, _, err := m.lis.Dial(m.ctx, port.Identity{Kind: port.IdentityUID, Value: employeeUID})
	if err != nil {
		m.t.Fatal(err)
	}
	client, err := control.Open(m.ctx, c)
	if err != nil {
		m.t.Fatal(err)
	}
	defer client.Close()
	lines, code, err := client.Logs(m.ctx)
	if err != nil || code != codes.OK {
		m.t.Errorf("logs: %s, %v", code, err)
	}
	var b strings.Builder
	for _, l := range lines {
		if l.Truncated {
			m.t.Error("a line was cut")
		}
		b.WriteString(l.Text + "\n")
	}
	return b.String()
}

// ask sends a command and returns the answer as it is.
func (m *machine) ask(cmd, args string) string {
	c, server, err := m.lis.Dial(m.ctx, port.Identity{Kind: port.IdentityUID, Value: employeeUID})
	if err != nil {
		m.t.Error(err)
		return ""
	}
	// The daemon refuses a connection while too many are open, so this one has
	// to be gone before the next.
	defer func() {
		_ = c.Close()
		for !server.Closed() && m.ctx.Err() == nil {
			time.Sleep(time.Millisecond)
		}
	}()
	_ = c.SetDeadline(time.Now().Add(30 * time.Second))
	var b strings.Builder
	for _, line := range []string{`{"v":"1.0"}`, fmt.Sprintf(`{"id":"1","cmd":%q,"args":%s}`, cmd, args)} {
		if _, err := io.WriteString(c, line+"\n"); err != nil {
			m.t.Error(err)
			return ""
		}
		var one [1]byte
		for one[0] = 0; one[0] != '\n'; {
			if _, err := c.Read(one[:]); err != nil {
				m.t.Errorf("no answer to %s: %v", cmd, err)
				return b.String()
			}
			b.WriteByte(one[0])
		}
	}
	return b.String()
}

// dialed returns what a peer receives that sends nothing.
func (m *machine) dialed(id port.Identity) string {
	m.t.Helper()
	c, _, err := m.lis.Dial(m.ctx, id)
	if err != nil {
		m.t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(30 * time.Second))
	all, _ := io.ReadAll(c)
	return string(all)
}

var identifier = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)

// checkLog checks that a log consists of fixed names.
func checkLog(t *testing.T, text string) {
	t.Helper()
	keys := []string{"time", "level", "msg", "reason", "cause", "errno", "uid", "sid", "command", "suppressed", "handshake_at"}
	for line := range strings.Lines(text) {
		var fields map[string]any
		if err := json.Unmarshal([]byte(line), &fields); err != nil {
			t.Fatal(err)
		}
		for k, v := range fields {
			if !slices.Contains(keys, k) {
				t.Errorf("field %q", k)
			}
			if s, ok := v.(string); ok && slices.Contains([]string{"msg", "reason", "cause"}, k) && !identifier.MatchString(s) {
				t.Errorf("%s is not a name", k)
			}
		}
		at, err := time.Parse(time.RFC3339, fmt.Sprint(fields["time"]))
		if err != nil || !strings.HasSuffix(fmt.Sprint(fields["time"]), "Z") || time.Since(at) > time.Hour {
			t.Errorf("time %v", fields["time"])
		}
	}
}

// TestStartErrorsShowNothing fails every step of the start.
func TestStartErrorsShowNothing(t *testing.T) {
	tr := newTreasure(t)
	for name, edit := range map[string]func(*machine, *faults){
		"lock":    func(m *machine, _ *faults) { m.lock.Err = tr.marker },
		"state":   func(m *machine, f *faults) { f.set("read "+m.files.State.Path, tr.marker) },
		"cleanup": func(m *machine, _ *faults) { m.lis.OnCleanup = func(context.Context) error { return tr.marker } },
		"listen":  func(m *machine, _ *faults) { m.lis.OnListen = func(context.Context) error { return tr.marker } },
	} {
		t.Run(name, func(t *testing.T) {
			m := newMachine(t, fakehub.Options{Client: tr.public})
			m.install(fakehub.NewKey(t))
			f := &faults{}
			edit(m, f)
			log, asJSON, asText := newLogs()
			err := daemon.Run(m.ctx, daemon.Deps{
				Version: "1.2.3", Roots: roots(), Lock: m.lock, FS: faultyFS{m.fs, f}, Control: m.lis, Log: log,
				Peers: &fake.PeerCred{}, Clock: systemClock{}, NetConfig: m.nc, Resolver: &fake.Resolver{}, OpenTUN: m.open,
			})
			if !errors.Is(err, tr.marker) {
				t.Error("no cause")
			}
			tr.scan(t, "error", fakehub.Rendered(err))
			tr.scan(t, "log", asJSON.String()+asText.String())
			if !strings.Contains(asJSON.String(), `"msg":"daemon_start_failed"`) || !strings.Contains(asJSON.String(), `"cause":"permission_denied"`) {
				t.Errorf("log %s", asJSON.String())
			}
			checkLog(t, asJSON.String())
		})
	}
}

// TestTunnelShowsNothing prints a configuration, a tunnel and its errors.
func TestTunnelShowsNothing(t *testing.T) {
	tr := newTreasure(t)
	hub := fakehub.Start(t, fakehub.Options{Client: tr.public})
	config := func(f *faults) tunnel.Config {
		return tunnel.Config{
			WGKeyFile: tr.bundle.Root.WGKeyFile, HubPublicKey: hub.Key.Public, Endpoint: hub.Endpoint,
			Gateway: fakehub.Gateway, DeviceAddress: fakehub.DeviceAddress, Bind: faultyBind{hub.ClientBind(), f},
			Event: func(e tunnel.Event) { tr.scan(t, "event", string(e)) },
		}
	}
	for _, names := range [][]string{{"name"}, {"configure"}, {"configure", "reset"}, {"mtu", "reset"}, {"endpoint"}, {"bind", "reset"}} {
		f := &faults{}
		for _, n := range names {
			f.set(n, tr.marker)
		}
		dev := &fakehub.TUN{InterfaceName: "utun0", InterfaceMTU: bundle.DefaultMTU, HoldEventUp: true}
		_, err := tunnel.Up(config(f), faultyTUN{dev, f}, faultyNet{&fake.NetConfig{}, f}, fake.NewClock(time.Now()))
		if err == nil {
			t.Errorf("%q: no error", names)
			continue
		}
		for _, e := range fakehub.Tree(err) {
			tr.scan(t, fmt.Sprintf("%q", names), fakehub.Rendered(e))
			if errors.Is(e, tr.marker) {
				t.Errorf("%q: the error is wrapped", names)
			}
		}
	}

	cfg := config(&faults{})
	tr.scan(t, "configuration", fakehub.Rendered(cfg)+fakehub.Rendered(&cfg))
	tr.scan(t, "installed bundle", fakehub.Rendered(tr.bundle.Root)+fakehub.Rendered(tr.bundle.Employee.SSHKeyFile))
	c := connect(t, cfg)
	c.handshake(t, limit(t))
	s, err := c.tn.Stats()
	if err != nil {
		t.Fatal(err)
	}
	tr.scan(t, "tunnel", fakehub.Rendered(c.tn)+fakehub.Rendered(*c)+fakehub.Rendered(s))
}

// unprintable is data of a result that cannot be encoded.
type unprintable struct{ err error }

func (u unprintable) MarshalJSON() ([]byte, error) { return nil, u.err }

// TestControlShowsNothing has handlers of all commands that fail.
func TestControlShowsNothing(t *testing.T) {
	tr := newTreasure(t)
	name := string(tr.marker)
	for what, f := range map[string]func() (control.Result, error){
		"error": func() (control.Result, error) { return control.Result{}, tr.marker },
		"panic": func() (control.Result, error) { panic(tr.marker) },
		"field name": func() (control.Result, error) {
			return control.Result{Code: codes.OK, Data: map[string]any{name: func() {}}}, nil
		},
		"nested name": func() (control.Result, error) {
			return control.Result{Code: codes.OK, Data: map[string]any{name: map[string]any{name: make(chan int)}}}, nil
		},
		"encoder error": func() (control.Result, error) {
			return control.Result{Code: codes.OK, Data: unprintable{tr.marker}}, nil
		},
		"no object": func() (control.Result, error) { return control.Result{Code: codes.OK, Data: name}, nil },
		"too long": func() (control.Result, error) {
			return control.Result{Code: codes.OK, Data: map[string]string{"x": strings.Repeat(name, 10)}}, nil
		},
	} {
		t.Run(what, func(t *testing.T) {
			handlers := map[string]control.Handler{}
			for _, c := range control.Commands() {
				switch c.Args.(type) {
				case control.NoArgs:
					handlers[c.Name] = control.Handle(func(context.Context, control.NoArgs) (control.Result, error) { return f() })
				case control.RouteArgs:
					handlers[c.Name] = control.Handle(func(context.Context, control.RouteArgs) (control.Result, error) { return f() })
				case control.AutoCheckArgs:
					handlers[c.Name] = control.Handle(func(context.Context, control.AutoCheckArgs) (control.Result, error) { return f() })
				case control.LogsArgs:
					handlers[c.Name] = control.Handle(func(context.Context, control.LogsArgs) (control.Result, error) { return f() })
				default:
					t.Fatalf("arguments of %s", c.Name)
				}
			}
			m := &machine{t: t, ctx: limit(t), lis: &fake.ControlListener{}}
			employee := port.Identity{Kind: port.IdentityUID, Value: employeeUID}
			srv, err := control.NewServer(control.Config{
				Employee: employee, Peers: &fake.PeerCred{ByConn: fake.PeerOf}, Clock: systemClock{}, Handlers: handlers,
			})
			if err != nil {
				t.Fatal(err)
			}
			ln, err := m.lis.Listen(m.ctx, "endpoint", employee)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(m.ctx)
			done := make(chan error, 1)
			go func() { done <- srv.Serve(ctx, ln) }()
			for _, c := range control.Commands() {
				args := "{}"
				switch c.Name {
				case control.CmdRoute:
					args = `{"name":"main"}`
				case control.CmdSetAutoCheck:
					args = `{"state":"on"}`
				}
				answer := m.ask(c.Name, args)
				tr.scan(t, c.Name, answer)
				if !strings.Contains(answer, `"code":"INTERNAL_ERROR"`) {
					t.Errorf("%s: no INTERNAL_ERROR", c.Name)
				}
			}
			cancel()
			if err := <-done; err != nil {
				t.Error("Serve fails")
			}
		})
	}
}

// TestCLIShowsNothing looks at both streams of every subcommand. What fails
// inside of one is up to the tests of the package.
func TestCLIShowsNothing(t *testing.T) {
	tr := newTreasure(t)
	runs := [][]string{{}, {"help"}, {"--help"}, {"help", string(tr.marker)}, {"no-such-command"}}
	for _, c := range cli.Commands() {
		runs = append(runs, []string{c.Name}, []string{c.Name, string(tr.marker)})
	}
	for _, args := range runs {
		var stdout, stderr bytes.Buffer
		cli.Main(args, &stdout, &stderr, cli.Deps{Version: "1.2.3"})
		if stdout.Len() == 0 || stderr.Len() == 0 {
			t.Errorf("%d bytes and %d bytes", stdout.Len(), stderr.Len())
		}
		tr.scan(t, "stdout", stdout.String())
		tr.scan(t, "stderr", stderr.String())
	}
}
