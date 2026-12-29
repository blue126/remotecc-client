package daemon

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"path"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/tun"

	"github.com/blue126/remotecc-client/internal/core/bundle"
	"github.com/blue126/remotecc-client/internal/core/control"
	"github.com/blue126/remotecc-client/internal/core/paths"
	"github.com/blue126/remotecc-client/internal/core/state"
	"github.com/blue126/remotecc-client/internal/core/tunnel"
	"github.com/blue126/remotecc-client/internal/port"
	"github.com/blue126/remotecc-client/internal/port/fake"
	"github.com/blue126/remotecc-client/test/e2e/fakehub"
)

var (
	employee    = port.Identity{Kind: port.IdentityUID, Value: "501"}
	root        = port.Identity{Kind: port.IdentityUID, Value: "0"}
	errInjected = errors.New("injected")
	hubAddr     = netip.MustParseAddr("203.0.113.30")
)

const (
	hubHost    = "hub.example.com"
	firstRoute = "线路一"
	otherRoute = "普通"
	otherHost  = "203.0.113.31"
)

// env is a daemon with everything it depends on. Tests run in a synctest
// bubble: settle waits until everything is blocked, and only the fake clock
// makes time pass for the daemon.
type env struct {
	t     *testing.T
	ctx   context.Context
	roots paths.Roots
	key   fakehub.Key
	hub   fakehub.Key
	files paths.StateFileSet
	own   int // writes of the test
	// updates are the files that only a daemon with updates reads.
	updates []string

	lock  *fake.InstanceLock
	fs    *fake.PrivFS
	lis   *fake.ControlListener
	clock *fake.Clock
	nc    *fake.NetConfig
	res   *fake.Resolver
	ev    *fake.NetEvents
	deps  Deps
	log   *logBuffer

	// openErr fails OpenTUN. editTUN changes a new interface. onOpen runs in
	// OpenTUN after the interface was made.
	openErr error
	editTUN func(*fakehub.TUN)
	onOpen  func()
	// bindFails makes binds fail at that method.
	bindFails string
	// afterUp runs after tunnel.Up has returned, and may replace the error;
	// the tunnel is closed then.
	afterUp func() error
	// handshake is what new tunnels report.
	handshake time.Time
	// newLink changes a new tunnel.
	newLink func(*testLink)

	// Behind mu. They may also be read after settle.
	mu      sync.Mutex
	configs []tunnel.Config
	tuns    []*fakehub.TUN
	binds   []*testBind
	links   []*testLink
	open    int // interfaces at this time
	most    int // and at most

	cancel context.CancelFunc
	result chan error
	ended  bool
}

// testLink is a tunnel without WireGuard, whose library cannot run in a
// bubble. It does to its interface, its bind and the NetConfig what
// tunnel.Tunnel does.
type testLink struct {
	dev    tun.Device
	bind   conn.Bind
	nc     port.NetConfig
	ifname string
	onStat func() // runs in Stats, after the state was read
	// done, when set, replaces the notice that the device is gone.
	done chan struct{}

	gone chan struct{}
	once sync.Once

	mu        sync.Mutex
	handshake time.Time
	err       error
	reads     int
	closes    int
	clean     bool
	// endpoint is the address of the Hub, as Up and SetEndpoint left it.
	// setErr fails SetEndpoint, which then changes nothing; sets counts its
	// calls.
	endpoint netip.AddrPort
	setErr   error
	sets     int
	// onSet runs in SetEndpoint, before it does anything.
	onSet func()
	// handshakeErr fails Handshake; handshakes counts its calls.
	handshakeErr error
	handshakes   int
	// responses are the handshake responses so far. onHandshake runs in
	// Handshake, once it is sent.
	responses   uint64
	onHandshake func()
}

func (l *testLink) shutDown() {
	l.once.Do(func() {
		_ = l.dev.Close()
		_ = l.bind.Close()
		close(l.gone)
	})
}

func (l *testLink) Stats() (tunnel.Stats, error) {
	s, err := l.read()
	if l.onStat != nil {
		l.onStat()
	}
	return s, err
}

func (l *testLink) read() (tunnel.Stats, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.reads++
	switch {
	case l.closes > 0:
		return tunnel.Stats{}, tunnel.ErrClosed
	case isClosed(l.gone):
		return tunnel.Stats{}, tunnel.ErrDeviceLost
	case l.err != nil:
		return tunnel.Stats{}, l.err
	}
	return tunnel.Stats{LastHandshake: l.handshake, Responses: l.responses}, nil
}

func (l *testLink) SetEndpoint(e netip.AddrPort) error {
	if l.onSet != nil {
		l.onSet()
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.sets++
	switch {
	case l.closes > 0:
		return tunnel.ErrClosed
	case l.setErr != nil:
		return l.setErr
	}
	l.endpoint = e
	return nil
}

func (l *testLink) Handshake() (uint64, error) {
	l.mu.Lock()
	l.handshakes++
	baseline, err := l.responses, l.handshakeErr
	if l.closes > 0 {
		baseline, err = 0, tunnel.ErrClosed
	}
	l.mu.Unlock()
	if l.onHandshake != nil && err == nil {
		l.onHandshake()
	}
	return baseline, err
}

// started returns the number of Handshake calls.
func (l *testLink) started() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.handshakes
}

// target returns the endpoint and the number of SetEndpoint calls.
func (l *testLink) target() (netip.AddrPort, int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.endpoint, l.sets
}

func (l *testLink) Done() <-chan struct{} {
	if l.done != nil {
		return l.done
	}
	return l.gone
}

func (l *testLink) Close() error {
	l.mu.Lock()
	l.closes++
	clean := l.clean
	l.mu.Unlock()
	if clean {
		return nil
	}
	err := l.nc.Reset(l.ifname)
	l.shutDown()
	if err != nil {
		return errors.Join(&tunnel.CleanupError{Interface: l.ifname}, port.Cause(err))
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.clean = true
	return nil
}

func (l *testLink) set(handshake time.Time, err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.handshake, l.err = handshake, err
}

func (l *testLink) readCount() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.reads
}

// scriptedUp is tunnel.Up for testLink.
func scriptedUp(cfg tunnel.Config, dev tun.Device, nc port.NetConfig) (*testLink, error) {
	release := func() { _ = dev.Close(); _ = cfg.Bind.Close() }
	if _, err := tunnel.PublicKey(cfg.WGKeyFile); err != nil {
		release()
		return nil, err
	}
	name, err := dev.Name()
	if err != nil {
		release()
		return nil, tunnel.ErrInterface
	}
	abandon := func(stage error) (*testLink, error) {
		defer release()
		if nc.Reset(name) != nil {
			return nil, errors.Join(stage, &tunnel.CleanupError{Interface: name})
		}
		return nil, stage
	}
	if err := nc.Configure(name, cfg.DeviceAddress, cfg.Gateway, netip.PrefixFrom(cfg.Gateway, 32), cfg.EffectiveMTU()); err != nil {
		return abandon(errors.Join(tunnel.ErrConfigure, port.Cause(err)))
	}
	if mtu, err := dev.MTU(); err != nil || mtu != cfg.EffectiveMTU() {
		return abandon(tunnel.ErrMTU)
	}
	if _, err := cfg.Bind.ParseEndpoint(cfg.Endpoint.String()); err != nil {
		return abandon(tunnel.ErrSetup)
	}
	if _, _, err := cfg.Bind.Open(0); err != nil {
		return abandon(tunnel.ErrStart)
	}
	l := &testLink{dev: dev, bind: cfg.Bind, nc: nc, ifname: name, gone: make(chan struct{}), endpoint: cfg.Endpoint}
	go func() {
		if _, err := dev.Read(nil, nil, 0); err != nil {
			l.shutDown()
		}
	}()
	return l, nil
}

// testBind has no network. All packets are lost.
type testBind struct {
	fails string
	mu    sync.Mutex
	done  chan struct{}
}

type testEndpoint struct{ netip.AddrPort }

func (testEndpoint) ClearSrc()             {}
func (testEndpoint) SrcToString() string   { return "" }
func (testEndpoint) SrcIP() netip.Addr     { return netip.Addr{} }
func (e testEndpoint) DstToString() string { return e.String() }
func (e testEndpoint) DstIP() netip.Addr   { return e.Addr() }
func (e testEndpoint) DstToBytes() []byte  { return []byte(e.String()) }

func (b *testBind) Open(uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.fails == "Open" {
		return nil, 0, errInjected
	}
	if b.done != nil {
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	done := make(chan struct{})
	b.done = done
	return []conn.ReceiveFunc{func([][]byte, []int, []conn.Endpoint) (int, error) {
		<-done
		return 0, net.ErrClosed
	}}, 45678, nil
}

func (b *testBind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.done != nil {
		close(b.done)
		b.done = nil
	}
	return nil
}

func (b *testBind) isOpen() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.done != nil
}

func (b *testBind) Send([][]byte, conn.Endpoint) error { return nil }
func (b *testBind) SetMark(uint32) error               { return nil }
func (b *testBind) BatchSize() int                     { return 1 }

func (b *testBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	if b.fails == "ParseEndpoint" {
		return nil, errInjected
	}
	a, err := netip.ParseAddrPort(s)
	return testEndpoint{a}, err
}

func testRoots() paths.Roots {
	if runtime.GOOS == "windows" {
		return paths.Roots{Program: `C:\p`, Data: `D:\d`}
	}
	return paths.Roots{Program: "/p", Data: "/d"}
}

// newEnv returns an installation whose daemon does not run yet.
func newEnv(t *testing.T) *env {
	t.Helper()
	return newEnvAt(t, testRoots())
}

// newEnvAt does so with the installation in roots.
func newEnvAt(t *testing.T, roots paths.Roots) *env {
	t.Helper()
	e := &env{
		t: t, roots: roots, key: fakehub.NewKey(t), hub: fakehub.NewKey(t),
		lock:  &fake.InstanceLock{},
		fs:    fake.NewPrivFS(),
		lis:   &fake.ControlListener{},
		clock: fake.NewClock(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)),
		nc:    &fake.NetConfig{},
		res:   &fake.Resolver{Hosts: map[string][]netip.Addr{hubHost: {hubAddr}}},
		ev:    &fake.NetEvents{},
	}
	e.log = &logBuffer{}
	ctx, cancel := context.WithCancel(context.Background())
	e.ctx = ctx
	t.Cleanup(cancel)
	var err error
	if e.files, err = paths.StateFiles(e.roots); err != nil {
		t.Fatal(err)
	}
	if err := e.fs.MkdirAll(e.roots.Data, 0o755); err != nil {
		t.Fatal(err)
	}
	e.install(nil)
	e.deps = Deps{
		Version: "1.2.3", Roots: e.roots, Lock: e.lock, FS: e.fs, Control: e.lis,
		Peers: &fake.PeerCred{ByConn: fake.PeerOf}, Clock: e.clock, NetConfig: e.nc, Resolver: e.res, NetEvents: e.ev,
		OpenTUN: e.openTUN, Bind: e.bind, Log: e.log.logger(), Logs: e.log,
	}
	return e
}

// install writes the state files, after edit has changed what goes in.
func (e *env) install(edit func(*bundle.Bundle, *state.State)) {
	e.t.Helper()
	b := &bundle.Bundle{
		DeviceID: "demo", VMHostname: testVMHostname, IssuedAt: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		DesktopURL:           "https://" + fakehub.Gateway.String() + ":8443/",
		TLSCertificateSHA256: [32]byte(bytes.Repeat([]byte{0x0a}, 32)),
		Root: bundle.RootPart{
			WGKeyFile:     bundle.NewSecret(e.key.File()),
			HubPublicKey:  e.hub.Public,
			DeviceAddress: netip.PrefixFrom(fakehub.DeviceAddress, 32),
			Gateway:       fakehub.Gateway,
			Endpoints:     []bundle.Endpoint{{Name: firstRoute, Host: hubHost}, {Name: otherRoute, Host: otherHost}},
			MTU:           1280,
		},
	}
	st := state.State{
		Route: firstRoute, AutoCheck: true, Employee: state.Employee{Kind: employee.Kind, Value: employee.Value},
		EmployeeStateDir: testStateDir,
	}
	if edit != nil {
		edit(b, &st)
	}
	scratch := fake.NewPrivFS()
	if err := scratch.MkdirAll(e.roots.Data, 0o755); err != nil {
		e.t.Fatal(err)
	}
	store, err := state.New(scratch, e.roots)
	if err != nil {
		e.t.Fatal(err)
	}
	p, err := store.PrepareInstall(b, st)
	if err != nil {
		e.t.Fatal(err)
	}
	if err := p.Commit(); err != nil {
		e.t.Fatal(err)
	}
	for _, w := range scratch.Writes() {
		if w.Op == "WriteFileAtomic" {
			e.put(paths.File{Path: w.Path, Mode: w.Perm}, string(w.Data))
		}
	}
	e.put(e.files.WGKey, string(e.key.File()))
}

func (e *env) put(f paths.File, data string) {
	e.t.Helper()
	e.own++
	if err := e.fs.WriteFileAtomic(f.Path, []byte(data), f.Mode); err != nil {
		e.t.Fatal(err)
	}
}

// written returns what is in a file, without reading it through the port.
func (e *env) written(f paths.File) string {
	e.t.Helper()
	data := ""
	for _, w := range e.fs.Writes() {
		if w.Path == f.Path {
			data = string(w.Data)
		}
	}
	return data
}

func (e *env) remove(f paths.File) {
	e.t.Helper()
	e.own++
	if err := e.fs.Remove(f.Path); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) openTUN(mtu int) (tun.Device, error) {
	if e.openErr != nil {
		return nil, e.openErr
	}
	e.mu.Lock()
	d := &fakehub.TUN{InterfaceName: fmt.Sprintf("utun%d", len(e.tuns)), InterfaceMTU: mtu}
	if e.editTUN != nil {
		e.editTUN(d)
	}
	called := d.Called
	d.Called = func(method string) {
		if called != nil {
			called(method)
		}
		if method == "Close" {
			e.mu.Lock()
			defer e.mu.Unlock()
			e.open--
		}
	}
	e.tuns = append(e.tuns, d)
	e.open++
	e.most = max(e.most, e.open)
	e.mu.Unlock()
	if e.onOpen != nil {
		e.onOpen()
	}
	return d, nil
}

func (e *env) bind() conn.Bind {
	b := &testBind{fails: e.bindFails}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.binds = append(e.binds, b)
	return b
}

// up is what the daemon calls for tunnel.Up.
func (e *env) up(cfg tunnel.Config, dev tun.Device, nc port.NetConfig, _ port.Clock) (link, error) {
	e.mu.Lock()
	e.configs = append(e.configs, cfg)
	e.mu.Unlock()
	if cfg.Bind == nil {
		cfg.Bind = e.bind() // tunnel.Up makes one as well
	}
	l, err := scriptedUp(cfg, dev, nc)
	if err != nil {
		return nil, err
	}
	if e.afterUp != nil {
		if err := e.afterUp(); err != nil {
			return nil, errors.Join(err, l.Close())
		}
	}
	l.handshake = e.handshake
	if e.newLink != nil {
		e.newLink(l)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.links = append(e.links, l)
	return l, nil
}

// settle waits until everything is blocked.
func (e *env) settle() { synctest.Wait() }

// pass lets time go by, in steps so small that timers fire in time.
func (e *env) pass(d time.Duration) {
	e.settle()
	for d > 0 {
		step := min(d, pollInterval/2)
		e.clock.Advance(step)
		d -= step
		e.settle()
	}
}

// begin starts the daemon. finish has to follow.
func (e *env) begin() {
	e.t.Helper()
	ctx, cancel := context.WithCancel(e.ctx)
	e.cancel = cancel
	e.result = make(chan error, 1)
	go func() { e.result <- run(ctx, e.deps, e.up) }()
	e.settle()
}

// returned returns what Run returned, which must have happened without time
// passing.
func (e *env) returned() error {
	e.t.Helper()
	e.settle()
	select {
	case err := <-e.result:
		e.ended = true
		e.cancel()
		e.checkEnd()
		return err
	default:
		e.t.Fatal("Run does not return")
		return nil
	}
}

// checkEnd checks what holds after every run.
func (e *env) checkEnd() {
	e.t.Helper()
	e.log.check(e.t)
	if e.lock.Held() {
		e.t.Error("the lock is held")
	}
	if e.open != 0 || e.most > 1 {
		e.t.Errorf("%d interfaces open, %d at a time", e.open, e.most)
	}
	for i, d := range e.tuns {
		if d.Closes() != 1 {
			e.t.Errorf("interface %d: closed %d times", i, d.Closes())
		}
	}
	for i, b := range e.binds {
		if b.isOpen() {
			e.t.Errorf("bind %d is open", i)
		}
	}
	for _, c := range e.lis.Calls() {
		if c.Op == fake.ControlAccept && !e.lis.Closed() {
			e.t.Error("the listener is open")
			break
		}
	}
	if n := len(e.fs.Writes()); n != e.own+1 { // and the directory
		e.t.Errorf("%d writes, %d of the test", n, e.own+1)
	}
	program, _ := paths.VersionsDir(e.roots)
	allowed := append([]string{e.files.State.Path, e.files.Device.Path, e.files.WGKey.Path}, e.updates...)
	for _, r := range e.fs.Reads() {
		if isInstallCheck(r, e.roots) || r.Op == "ReadDir" && slices.Contains(e.updates, r.Path) {
			continue
		}
		// The search for temporary files.
		if r.Op == "ReadDir" && (r.Path == e.roots.Program || r.Path == e.roots.Data || strings.HasPrefix(r.Path, program)) {
			continue
		}
		if r.Op != "ReadFile" || !slices.Contains(allowed, r.Path) {
			e.t.Errorf("%s of %s", r.Op, path.Base(r.Path))
		}
	}
}

// isInstallCheck reports whether r is a read of paths.CheckInstall: one
// that describes a root, an ancestor of one, or something in one, without
// reading any content.
func isInstallCheck(r fake.PrivFSCall, roots paths.Roots) bool {
	if r.Op != "Lstat" && r.Op != "Owner" && r.Op != "Readlink" {
		return false
	}
	slash := func(p string) string { return strings.ReplaceAll(p, `\`, "/") } // on Windows
	at := slash(r.Path)
	for _, root := range []string{slash(roots.Program), slash(roots.Data)} {
		if at == root || strings.HasPrefix(at, root+"/") || at == "/" || strings.HasPrefix(root, at+"/") {
			return true
		}
	}
	return false
}

// readFiles returns the ReadFile calls of e.fs.
func (e *env) readFiles() []fake.PrivFSCall {
	var out []fake.PrivFSCall
	for _, r := range e.fs.Reads() {
		if r.Op == "ReadFile" {
			out = append(out, r)
		}
	}
	return out
}

// finish cancels the daemon, which has to end well.
func (e *env) finish() {
	e.t.Helper()
	if e.ended {
		return
	}
	e.cancel()
	if err := e.returned(); err != nil {
		e.t.Errorf("Run: %v", err)
	}
	if len(e.nc.Interfaces) != 0 {
		e.t.Errorf("left: %v", e.nc.Interfaces)
	}
}

// client is a connection after the handshake.
type client struct {
	e    *env
	conn net.Conn
	r    *bufio.Reader
}

func (e *env) dial(peer port.Identity) *client {
	e.t.Helper()
	c, _, err := e.lis.Dial(e.ctx, peer)
	if err != nil {
		e.t.Fatal(err)
	}
	cl := &client{e: e, conn: c, r: bufio.NewReader(c)}
	if got := cl.exchange(`{"v":"1.0"}`); got != `{"v":"1.0"}` {
		e.t.Fatalf("handshake: %s", got)
	}
	return cl
}

// send sends a line. What comes back arrives at the channel, which is closed
// instead when the connection is.
func (cl *client) send(line string) <-chan string {
	out := make(chan string, 1)
	go func() {
		defer close(out)
		if _, err := io.WriteString(cl.conn, line+"\n"); err != nil {
			return
		}
		if answer, err := cl.r.ReadString('\n'); err == nil {
			out <- strings.TrimSuffix(answer, "\n")
		}
	}()
	return out
}

func (cl *client) exchange(line string) string {
	cl.e.t.Helper()
	out := cl.send(line)
	cl.e.settle()
	select {
	case s := <-out:
		return s
	default:
		cl.e.t.Fatalf("no answer to %s", line)
		return ""
	}
}

// call is a command that was sent.
type call struct {
	e      *env
	client *client
	out    <-chan string
	answer string
}

// send sends a command on a connection of its own.
func (e *env) send(cmd string) *call {
	e.t.Helper()
	cl := e.dial(employee)
	c := &call{e: e, client: cl, out: cl.send(`{"id":"1","cmd":"` + cmd + `"}`)}
	e.settle()
	return c
}

// code returns the code of the answer, or "" while there is none. Anything
// but a plain code is a failure.
func (c *call) code() string {
	c.e.t.Helper()
	c.e.settle()
	if c.answer == "" {
		select {
		case s, ok := <-c.out:
			if !ok {
				s = "closed"
			}
			c.answer = s
			_ = c.client.conn.Close()
			c.e.settle()
		default:
			return ""
		}
	}
	if c.answer == "closed" {
		return c.answer
	}
	var r control.Response
	if err := json.Unmarshal([]byte(c.answer), &r); err != nil {
		c.e.t.Fatal(err)
	}
	if want := fmt.Sprintf(`{"id":"1","code":"%s","data":null,"next":null}`, r.Code); c.answer != want {
		c.e.t.Errorf("answer %s", c.answer)
	}
	return string(r.Code)
}

// want checks the code of the answer; "" is none yet.
func (c *call) want(code string) {
	c.e.t.Helper()
	if got := c.code(); got != code {
		c.e.t.Errorf("answer %q, want %q", got, code)
	}
}

// wantAbort checks that the command ended with the daemon. The answer is
// code, if it is out before the connection is closed.
func (c *call) wantAbort(code string) {
	c.e.t.Helper()
	if got := c.code(); got != code && got != "closed" {
		c.e.t.Errorf("answer %q", got)
	}
}

// do is a command that has to answer at once.
func (e *env) do(cmd, code string) {
	e.t.Helper()
	e.send(cmd).want(code)
}

// status returns the status as it is sent.
func (e *env) status() string {
	e.t.Helper()
	cl := e.dial(employee)
	defer func() { _ = cl.conn.Close(); e.settle() }()
	got := cl.exchange(`{"id":"1","cmd":"status"}`)
	data, ok := strings.CutPrefix(got, `{"id":"1","code":"OK","data":`)
	data, ok2 := strings.CutSuffix(data, `,"next":null}`)
	if !ok || !ok2 {
		e.t.Fatalf("status: %s", got)
	}
	return data
}

// statusText is a status in full; "" is null.
func statusText(tunnel, device, route, handshake string) string {
	q := func(s string) string {
		if s == "" {
			return "null"
		}
		return `"` + s + `"`
	}
	vm, leaf, desktop, routes := "", "", "", "null"
	if device != "" {
		vm, leaf, desktop = testVMHostname, testLeaf, "https://"+fakehub.Gateway.String()+":8443/"
		routes = `["` + firstRoute + `","` + otherRoute + `"]`
	}
	return fmt.Sprintf(`{"version":"1.2.3","device_id":%s,"auto_check":true,"tunnel":%s,"route":%s,"last_handshake":%s,`+
		`"employee_state_dir":"`+testStateDir+`","vm_hostname":%s,"tls_certificate_sha256":%s,"desktop_url":%s,"pending_update":null,"routes":%s,"route_active":%s,"accel_join":"none","problem":null,"update_problem":null}`,
		q(device), q(tunnel), q(route), q(handshake), q(vm), q(leaf), q(desktop), routes, q(route))
}

// What install writes of the device and of the employee, unless a test
// changes it.
const (
	testVMHostname = "oci-hub-vm1"
	testStateDir   = "/Users/e/EmployeeWorkspace/remotecc/demo"
	testLeaf       = "0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a"
)

func (e *env) wantStatus(tunnel, device, route, handshake string) {
	e.t.Helper()
	if got, want := e.status(), statusText(tunnel, device, route, handshake); got != want {
		e.t.Errorf("status %s\nwant   %s", got, want)
	}
}

// wantTunnel checks the state of the tunnel alone.
func (e *env) wantTunnel(want string) {
	e.t.Helper()
	if got := e.status(); !strings.Contains(got, `"tunnel":"`+want+`"`) {
		e.t.Errorf("status %s, want %s", got, want)
	}
}

// counts are the side effects so far.
type counts struct{ opens, lookups, reads, resets int }

func (e *env) counts() counts {
	e.settle()
	e.mu.Lock()
	defer e.mu.Unlock()
	return counts{len(e.tuns), len(e.res.Lookups()), len(e.readFiles()), e.nc.Resets}
}

func (e *env) wantCounts(since, want counts) {
	e.t.Helper()
	got := e.counts()
	got = counts{got.opens - since.opens, got.lookups - since.lookups, got.reads - since.reads, got.resets - since.resets}
	if got != want {
		e.t.Errorf("side effects %+v, want %+v", got, want)
	}
}

// last is the latest tunnel.
func (e *env) last() *testLink {
	e.t.Helper()
	if len(e.links) == 0 {
		e.t.Fatal("no tunnel")
	}
	return e.links[len(e.links)-1]
}

// lose makes the latest device fail by itself.
func (e *env) lose() {
	e.t.Helper()
	e.tuns[len(e.tuns)-1].Fail(errInjected)
	e.settle()
}

// connected starts a daemon and lets it connect.
func connected(t *testing.T, edit ...func(*env)) *env {
	t.Helper()
	e := newEnv(t)
	for _, f := range edit {
		f(e)
	}
	e.begin()
	e.wantTunnel("up")
	return e
}

// disconnected does the same and then disconnects.
func disconnected(t *testing.T, edit ...func(*env)) *env {
	t.Helper()
	e := connected(t, edit...)
	e.do("down", "OK")
	return e
}

// gate is a point that a goroutine stops at once it is closed, and until it
// is opened or ctx is done.
type gate struct {
	mu      sync.Mutex
	ch      chan struct{} // nil while open
	entered int
}

func (g *gate) close() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.ch = make(chan struct{})
}

func (g *gate) open() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.ch != nil {
		close(g.ch)
		g.ch = nil
	}
}

// pass stops at the gate.
func (g *gate) pass(ctx context.Context) error {
	g.mu.Lock()
	ch := g.ch
	if ch != nil {
		g.entered++
	}
	g.mu.Unlock()
	if ch == nil {
		return nil
	}
	select {
	case <-ch:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (g *gate) waiting() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.entered
}

// bubble runs a test in a bubble, which also fails it when a goroutine is
// left.
func bubble(t *testing.T, f func(t *testing.T)) {
	t.Helper()
	synctest.Test(t, f)
}

// each runs a subtest per case, in an order that is always the same.
func each[T any](t *testing.T, cases map[string]T, f func(t *testing.T, c T)) {
	t.Helper()
	names := make([]string, 0, len(cases))
	for name := range cases {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		t.Run(name, func(t *testing.T) { bubble(t, func(t *testing.T) { f(t, cases[name]) }) })
	}
}
