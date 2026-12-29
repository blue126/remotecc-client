package e2e

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"

	"github.com/blue126/remotecc-client/internal/app/daemon"
	"github.com/blue126/remotecc-client/internal/core/bundle"
	"github.com/blue126/remotecc-client/internal/core/control"
	"github.com/blue126/remotecc-client/internal/core/paths"
	"github.com/blue126/remotecc-client/internal/core/state"
	"github.com/blue126/remotecc-client/internal/port"
	"github.com/blue126/remotecc-client/internal/port/fake"
	"github.com/blue126/remotecc-client/test/e2e/fakehub"
	"github.com/blue126/remotecc-client/test/e2e/fakerelease"
)

// systemClock is the real time, which WireGuard goes by.
type systemClock struct{}

type systemTimer struct{ *time.Timer }

func (t systemTimer) C() <-chan time.Time { return t.Timer.C }

func (systemClock) Now() time.Time                      { return time.Now() }
func (systemClock) NewTimer(d time.Duration) port.Timer { return systemTimer{time.NewTimer(d)} }

// machine is a daemon with a fake Hub.
type machine struct {
	t     *testing.T
	ctx   context.Context
	hub   *fakehub.Hub
	fs    *fake.PrivFS
	files paths.StateFileSet
	// What the test itself did.
	reads, writes int
	lock          *fake.InstanceLock
	lis           *fake.ControlListener
	nc            *fake.NetConfig
	resolver      *fake.Resolver
	// hosts are those of the routes of the installed device, and ran what
	// each daemon worked with.
	hosts []string
	ran   []daemon.Deps

	mu     sync.Mutex
	nets   []*fakehub.Net
	devs   []*breakable
	opened []time.Time

	cancel context.CancelFunc
	result chan error
}

const employeeUID = "501"

func roots() paths.Roots {
	if runtime.GOOS == "windows" {
		return paths.Roots{Program: `C:\p`, Data: `D:\d`}
	}
	return paths.Roots{Program: "/p", Data: "/d"}
}

// startDaemon installs a device and starts its daemon.
func startDaemon(t *testing.T, opts fakehub.Options) *machine {
	t.Helper()
	key := fakehub.NewKey(t)
	opts.Client = key.Public
	m := newMachine(t, opts)
	m.install(key)
	t.Cleanup(m.stop)
	m.start(nil)
	return m
}

// newMachine returns a machine on which nothing is installed.
func newMachine(t *testing.T, opts fakehub.Options) *machine {
	t.Helper()
	m := &machine{
		t: t, ctx: limit(t), hub: fakehub.Start(t, opts),
		fs: fake.NewPrivFS(), lock: &fake.InstanceLock{}, lis: &fake.ControlListener{}, nc: &fake.NetConfig{},
		resolver: &fake.Resolver{}, result: make(chan error, 1),
	}
	if m.hub.Endpoint.Port() != bundle.WireGuardPort {
		t.Fatal("the Hub is at another port")
	}
	return m
}

// start runs the daemon until it listens. edit may change what it depends on.
func (m *machine) start(edit func(*daemon.Deps)) {
	m.t.Helper()
	listening := make(chan struct{})
	var once sync.Once
	accept := m.lis.OnAccept
	m.lis.OnAccept = func() error {
		once.Do(func() { close(listening) })
		if accept != nil {
			return accept()
		}
		return nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	m.cancel = cancel
	deps := daemon.Deps{
		Version: "1.2.3", Roots: roots(), Lock: m.lock, FS: m.fs, Control: m.lis,
		Peers: &fake.PeerCred{ByConn: fake.PeerOf}, Clock: systemClock{}, NetConfig: m.nc,
		Resolver: m.resolver, OpenTUN: m.open, Bind: m.hub.ClientBind,
	}
	if edit != nil {
		edit(&deps)
	}
	m.ran = append(m.ran, deps)
	go func() { m.result <- daemon.Run(ctx, deps) }()
	select {
	case <-listening:
	case <-m.ctx.Done():
		m.t.Fatal("the daemon does not listen")
	}
}

func (m *machine) install(key fakehub.Key) {
	m.t.Helper()
	m.installBundle(&bundle.Bundle{
		DeviceID: "demo", VMHostname: "oci-hub-vm1", IssuedAt: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		DesktopURL: "https://" + fakehub.Gateway.String() + ":8443/", TLSCertificateSHA256: [32]byte{1},
		Root: bundle.RootPart{
			WGKeyFile:     bundle.NewSecret(key.File()),
			HubPublicKey:  m.hub.Key.Public,
			DeviceAddress: netip.PrefixFrom(fakehub.DeviceAddress, 32),
			Gateway:       fakehub.Gateway,
			Endpoints:     []bundle.Endpoint{{Name: "main", Host: m.hub.Endpoint.Addr().String()}},
			MTU:           bundle.DefaultMTU,
		},
	})
}

func (m *machine) installBundle(b *bundle.Bundle) {
	m.t.Helper()
	check := func(err error) {
		m.t.Helper()
		if err != nil {
			m.t.Fatal(err)
		}
	}
	var err error
	m.files, err = paths.StateFiles(roots())
	check(err)
	check(m.fs.MkdirAll(roots().Data, 0o755))
	store, err := state.New(m.fs, roots())
	check(err)
	p, err := store.PrepareInstall(b, state.State{
		Route: b.Root.Endpoints[0].Name, Employee: state.Employee{Kind: port.IdentityUID, Value: employeeUID},
		EmployeeStateDir: "/Users/e/EmployeeWorkspace/remotecc/demo",
	})
	check(err)
	check(p.Commit())
	check(m.fs.WriteFileAtomic(m.files.WGKey.Path, b.Root.WGKeyFile.Reveal(), m.files.WGKey.Mode))
	m.reads, m.writes = len(m.fs.Reads()), len(m.fs.Writes())
	for _, e := range b.Root.Endpoints {
		m.hosts = append(m.hosts, e.Host)
	}
}

func (m *machine) open(mtu int) (tun.Device, error) {
	n, err := fakehub.CreateNet(mtu, fakehub.DeviceAddress)
	if err != nil {
		return nil, err
	}
	d := &breakable{Net: n}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.nets, m.devs, m.opened = append(m.nets, n), append(m.devs, d), append(m.opened, time.Now())
	return d, nil
}

// breakable is an interface that can fail by itself.
type breakable struct {
	*fakehub.Net
	broken atomic.Bool
	closes atomic.Int64
}

func (d *breakable) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	n, err := d.Net.Read(bufs, sizes, offset)
	if d.broken.Load() {
		return 0, os.ErrInvalid
	}
	return n, err
}

func (d *breakable) Close() error {
	d.closes.Add(1)
	return d.Net.Close()
}

// breakDown makes Read fail, which a packet wakes.
func (d *breakable) breakDown(t *testing.T) {
	t.Helper()
	d.broken.Store(true)
	c, err := d.DialUDPAddrPort(netip.AddrPort{}, netip.AddrPortFrom(fakehub.Gateway, fakehub.ServicePort))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
}

// interfaces returns all interfaces and when they were opened.
func (m *machine) interfaces() ([]*breakable, []time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.devs), slices.Clone(m.opened)
}

// current is the latest interface.
func (m *machine) current() *fakehub.Net {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.nets[len(m.nets)-1]
}

// stop stops the daemon and checks what is left.
func (m *machine) stop() {
	m.settle()
	m.cancel()
	if err := fakehub.Within(m.t, "Run", func() error { return <-m.result }); err != nil {
		m.t.Errorf("Run: %v", err)
	}
	if m.lock.Held() || !m.lis.Closed() || len(m.nc.Interfaces) != 0 || m.nc.Resets != len(m.nets) {
		m.t.Errorf("lock held: %v, listener closed: %v, %d resets of %d interfaces, left %v",
			m.lock.Held(), m.lis.Closed(), m.nc.Resets, len(m.nets), m.nc.Interfaces)
	}
	if n := len(m.fs.Writes()); n != m.writes {
		m.t.Errorf("the daemon wrote %d times", n-m.writes)
	}
	m.keptToItself()
}

// keptToItself checks what the daemons did outside this computer (R14.2):
// they looked up and connected to nothing but the routes of the device and the
// releases, and started nothing but the trial run of an update.
func (m *machine) keptToItself() {
	m.t.Helper()
	routes := map[netip.Addr]bool{}
	for _, h := range m.hosts {
		if a, err := netip.ParseAddr(h); err == nil {
			routes[a] = true
		}
	}
	for _, d := range m.ran {
		if r, ok := d.Resolver.(*fake.Resolver); ok {
			for _, h := range r.Lookups() {
				if !slices.Contains(m.hosts, h) {
					m.t.Errorf("the daemon looked up %q", h)
				}
				for _, a := range r.Hosts[h] {
					routes[a] = true
				}
			}
		}
		if f, ok := d.Fetcher.(*fake.Fetcher); ok {
			for _, r := range f.Fetched() {
				if !strings.HasPrefix(r.URL, fakerelease.Prefix) {
					m.t.Errorf("the daemon fetched %s", r.URL)
				}
			}
			if len(f.LeafRequests) != 0 {
				m.t.Errorf("the daemon connected to %q", f.LeafRequests)
			}
		}
		if p, ok := d.Procs.(*fake.ProcRunner); ok {
			staged, err := paths.Staged(roots())
			if err != nil {
				m.t.Fatal(err)
			}
			for _, c := range p.Calls {
				if c.Path != staged.Program.Path || !slices.Equal(c.Args, []string{daemon.TrialRole}) {
					m.t.Errorf("the daemon ran %+v", c)
				}
			}
		}
	}
	for to := range m.hub.Traffic().ClientSentTo {
		if !routes[to.Addr()] || to.Port() != bundle.WireGuardPort {
			m.t.Errorf("the daemon sent packets to %v, not a route of the device", to)
		}
	}
}

// settle waits until no traffic is in flight, as closing the stack requires.
func (m *machine) settle() {
	m.mu.Lock()
	nets := slices.Clone(m.nets)
	m.mu.Unlock()
	for _, n := range nets {
		n.MustSettle(m.t)
	}
}

// do sends a command and returns the code and the data of the answer.
func (m *machine) do(cmd string) (string, control.StatusData) {
	m.t.Helper()
	c, _, err := m.lis.Dial(m.ctx, port.Identity{Kind: port.IdentityUID, Value: employeeUID})
	if err != nil {
		m.t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(30 * time.Second))
	r := bufio.NewReader(c)
	if got := m.exchange(c, r, `{"v":"1.0"}`); got != `{"v":"1.0"}`+"\n" {
		m.t.Fatalf("handshake: %s", got)
	}
	var resp control.Response
	answer := m.exchange(c, r, fmt.Sprintf(`{"id":"1","cmd":%q}`, cmd))
	if err := json.Unmarshal([]byte(answer), &resp); err != nil {
		m.t.Fatal(err)
	}
	var data control.StatusData
	if err := json.Unmarshal(resp.Data, &data); err != nil {
		m.t.Fatal(err)
	}
	return string(resp.Code), data
}

func (m *machine) exchange(c net.Conn, r *bufio.Reader, line string) string {
	m.t.Helper()
	if _, err := io.WriteString(c, line+"\n"); err != nil {
		m.t.Fatal(err)
	}
	answer, err := r.ReadString('\n')
	if err != nil {
		m.t.Fatal(err)
	}
	return answer
}

func (m *machine) want(cmd, code string) {
	m.t.Helper()
	if got, _ := m.do(cmd); got != code {
		m.t.Fatalf("%s: %s, want %s", cmd, got, code)
	}
}

// connected checks a tunnel after a successful up.
func (m *machine) connected(since time.Time) {
	m.t.Helper()
	code, s := m.do("status")
	if code != "OK" || s.Tunnel != control.TunnelStateUp || s.DeviceID == nil || *s.DeviceID != "demo" ||
		s.Route == nil || *s.Route != "main" || s.LastHandshake == nil {
		m.t.Fatalf("status %s, %+v", code, s)
	}
	at, err := time.Parse(time.RFC3339, *s.LastHandshake)
	if err != nil || at.Before(since.Truncate(time.Second)) || at.After(time.Now()) {
		m.t.Errorf("handshake at %s, since %v", *s.LastHandshake, since)
	}
	want := fake.NetConfigEntry{
		Local: fakehub.DeviceAddress, Peer: fakehub.Gateway,
		Route: netip.PrefixFrom(fakehub.Gateway, 32), MTU: bundle.DefaultMTU,
	}
	if got := m.nc.Interfaces["go"]; len(m.nc.Interfaces) != 1 || got != want {
		m.t.Errorf("configured %+v", m.nc.Interfaces)
	}
	answer, err := fakehub.Ask(m.ctx, m.current(), "udp", fakehub.Gateway, "through the tunnel")
	if err != nil || answer != fakehub.Reply("through the tunnel") {
		m.t.Errorf("answer %q, %v", answer, err)
	}
}

// TestDaemon connects, disconnects and connects again by control commands.
func TestDaemon(t *testing.T) {
	begin := time.Now()
	m := startDaemon(t, fakehub.Options{})
	m.want("up", "OK")
	m.connected(begin)

	m.settle()
	m.want("down", "OK")
	if _, s := m.do("status"); s.Tunnel != control.TunnelStateDown || s.Route != nil || s.LastHandshake != nil {
		t.Errorf("status %+v", s)
	}
	if len(m.nc.Interfaces) != 0 || m.nc.Resets != 1 {
		t.Errorf("%d resets, left %v", m.nc.Resets, m.nc.Interfaces)
	}
	if err := m.hub.ClientBind().Send(nil, nil); !errors.Is(err, net.ErrClosed) {
		t.Errorf("the bind is open: %v", err)
	}

	again := time.Now()
	m.want("up", "OK")
	m.connected(again)
	if len(m.nets) != 2 {
		t.Errorf("%d interfaces", len(m.nets))
	}

	allowed := []string{m.files.State.Path, m.files.Device.Path, m.files.WGKey.Path}
	for _, r := range m.fs.Reads()[m.reads:] {
		if isInstallCheck(r) {
			continue
		}
		// The search for temporary files.
		if versions, _ := paths.VersionsDir(roots()); r.Op == "ReadDir" && slices.Contains([]string{roots().Program, roots().Data, versions}, r.Path) {
			continue
		}
		if r.Op != "ReadFile" || !slices.Contains(allowed, r.Path) {
			t.Errorf("%s of %s", r.Op, r.Path)
		}
	}
}

// isInstallCheck reports whether r is a read of the start-up check of the
// install directory (paths.CheckInstall): one that describes a root, an
// ancestor of one or something in one, without reading any content.
func isInstallCheck(r fake.PrivFSCall) bool {
	if r.Op != "Lstat" && r.Op != "Owner" && r.Op != "Readlink" {
		return false
	}
	slash := func(p string) string { return strings.ReplaceAll(p, `\`, "/") } // on Windows
	at := slash(r.Path)
	for _, root := range []string{slash(roots().Program), slash(roots().Data)} {
		if at == root || strings.HasPrefix(at, root+"/") || at == "/" || strings.HasPrefix(root, at+"/") {
			return true
		}
	}
	return false
}

// TestDaemonLosesTheDevice has an interface that fails by itself, with the
// real tunnel on it.
func TestDaemonLosesTheDevice(t *testing.T) {
	m := startDaemon(t, fakehub.Options{})
	m.want("up", "OK")
	m.settle()
	lost := time.Now()
	devs, _ := m.interfaces()
	devs[0].breakDown(t)
	eventually(t, m.ctx, "a new interface", func() bool {
		devs, _ = m.interfaces()
		return len(devs) == 2
	})
	_, opened := m.interfaces()
	if d := opened[1].Sub(lost); d < 5*time.Second {
		t.Errorf("opened again after %v", d)
	}
	if n := devs[0].closes.Load(); n != 1 {
		t.Errorf("closed %d times", n)
	}
	// A handshake is not there before the interface, so this is a new one.
	m.want("up", "OK")
	if m.nc.Resets != 1 {
		t.Errorf("%d resets", m.nc.Resets)
	}
	m.connected(lost)
}

// TestDaemonWithSilentHub is connected, but nobody answers.
func TestDaemonWithSilentHub(t *testing.T) {
	m := startDaemon(t, fakehub.Options{DropResponses: true})
	if err := m.hub.WaitTraffic(m.ctx, func(tr fakehub.Traffic) bool { return tr.HubResponses > 0 }); err != nil {
		t.Fatal(err)
	}
	if code, s := m.do("status"); code != "OK" || s.Tunnel != control.TunnelStateUp || s.LastHandshake != nil {
		t.Errorf("status %s, %+v", code, s)
	}
}

// TestDaemonSwitchesRoute switches the route of a tunnel that is up, from a
// route whose host is a name to one whose host is an address, while a UDP
// session runs through the tunnel: the endpoint changes in place, and one
// handshake follows on the new route. The Hub keeps answering along the old
// route, and still the client sends nothing there after the switch. It
// connects on the new route again after a restart.
func TestDaemonSwitchesRoute(t *testing.T) {
	const (
		fast  = "加速"
		plain = "普通"
		host  = "hub.example.com"
	)
	key := fakehub.NewKey(t)
	m := newMachine(t, fakehub.Options{Client: key.Public})
	m.installBundle(&bundle.Bundle{
		DeviceID: "demo", VMHostname: "oci-hub-vm1", IssuedAt: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		DesktopURL: "https://" + fakehub.Gateway.String() + ":8443/", TLSCertificateSHA256: [32]byte{1},
		Root: bundle.RootPart{
			WGKeyFile:     bundle.NewSecret(key.File()),
			HubPublicKey:  m.hub.Key.Public,
			DeviceAddress: netip.PrefixFrom(fakehub.DeviceAddress, 32),
			Gateway:       fakehub.Gateway,
			Endpoints: []bundle.Endpoint{
				{Name: fast, Host: host},
				{Name: plain, Host: m.hub.Endpoint.Addr().String()},
			},
			MTU: bundle.DefaultMTU,
		},
	})
	var configures atomic.Int64
	m.nc.OnConfigure = func(string) error { configures.Add(1); return nil }
	// 加速 reaches the Hub at its second address, which its answers come
	// from.
	if m.hub.Relay.Port() != bundle.WireGuardPort {
		t.Fatal("the Hub's second address is at another port")
	}
	resolver := &fake.Resolver{Hosts: map[string][]netip.Addr{host: {m.hub.Relay.Addr()}}}
	m.hub.SendFrom(m.hub.Relay)
	deps := func(d *daemon.Deps) { d.Resolver = resolver }
	t.Cleanup(m.stop)
	m.start(deps)

	connecting := time.Now() // before the first initiation
	m.want("up", "OK")
	m.onRoute(fast)
	if _, s := m.do("status"); s.Routes == nil || !slices.Equal(*s.Routes, []string{fast, plain}) {
		t.Errorf("routes %v", s.Routes)
	}
	conn, err := m.current().ListenUDPAddrPort(netip.AddrPortFrom(fakehub.DeviceAddress, 7100))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	exchange := func(payload string) {
		t.Helper()
		if err := conn.SetDeadline(time.Now().Add(20 * time.Second)); err != nil {
			t.Fatal(err)
		}
		to := net.UDPAddrFromAddrPort(netip.AddrPortFrom(fakehub.Gateway, fakehub.ServicePort))
		if _, err := conn.WriteTo([]byte(payload), to); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 1500)
		n, _, err := conn.ReadFrom(buf)
		if err != nil || string(buf[:n]) != fakehub.Reply(payload) {
			t.Fatalf("answer %q, %v", buf[:n], err)
		}
	}
	exchange("before")
	handshake := func() time.Time {
		t.Helper()
		_, s := m.do("status")
		if s.LastHandshake == nil {
			t.Fatalf("status %+v", s)
		}
		at, err := time.Parse(time.RFC3339, *s.LastHandshake)
		if err != nil {
			t.Fatal(err)
		}
		return at
	}
	first := handshake()
	// last_handshake has whole seconds: from the next one on, a new
	// handshake shows as later. The Hub drops an initiation that comes
	// within HandshakeInitationRate of the one before it (flood protection),
	// as a person switching routes never would. Both waits are short of
	// RekeyTimeout, within which wireguard-go alone sends no initiation.
	time.Sleep(max(time.Until(first.Add(time.Second)), 2*device.HandshakeInitationRate))
	if since := time.Since(connecting); since >= device.RekeyTimeout {
		t.Fatalf("switching %v after the first initiation, not within the rate limit", since)
	}
	initiations := m.hub.Traffic().HubInitiations
	if sentTo := m.hub.Traffic().ClientSentTo; sentTo[m.hub.Relay] == 0 || sentTo[m.hub.Endpoint] != 0 {
		t.Errorf("before the switch: %v", sentTo)
	}

	if got := m.route(plain); got != "ROUTE_CHANGED" {
		t.Fatalf("route: %s", got)
	}
	// The endpoint changed before the answer: every packet from here on
	// reads the new one. The Hub still answers along the old route.
	switched := m.hub.Traffic().ClientSentTo
	m.writes++ // state.json
	// The daemon starts a handshake on the new route.
	if err := m.hub.WaitTraffic(m.ctx, func(tr fakehub.Traffic) bool { return tr.HubInitiations > initiations }); err != nil {
		t.Fatal(err)
	}
	for !handshake().After(first) {
		select {
		case <-m.ctx.Done():
			t.Fatal("no handshake after the switch")
		case <-time.After(10 * time.Millisecond):
		}
	}
	exchange("after")
	m.onRoute(plain)
	if n := m.hub.Traffic().HubInitiations; n != initiations+1 {
		t.Errorf("%d handshakes, %d before", n, initiations)
	}
	if sentTo := m.hub.Traffic().ClientSentTo; sentTo[m.hub.Relay] != switched[m.hub.Relay] || sentTo[m.hub.Endpoint] <= switched[m.hub.Endpoint] {
		t.Errorf("after the switch: %v, at the switch %v", sentTo, switched)
	}
	if devs, _ := m.interfaces(); len(devs) != 1 || configures.Load() != 1 || m.nc.Resets != 0 || len(m.nc.Interfaces) != 1 {
		t.Errorf("%d interfaces, %d configured, %d resets", len(devs), configures.Load(), m.nc.Resets)
	}
	if got := m.storedRoute(); got != plain {
		t.Errorf("stored %q", got)
	}
	if got := m.route("主线路"); got != "COMMAND_REJECTED" {
		t.Errorf("route: %s", got)
	}
	if n := len(resolver.Lookups()); n != 1 {
		t.Errorf("%d lookups", n)
	}

	// Again, after a restart. The Hub still answers from the second
	// address, its first handshake response included: the new device does
	// not take that address either.
	conn.Close()
	m.stop()
	restarted := m.hub.Traffic().ClientSentTo
	m.lis = &fake.ControlListener{}
	m.start(deps)
	m.want("up", "OK")
	m.onRoute(plain)
	if n := len(resolver.Lookups()); n != 1 {
		t.Errorf("%d lookups", n)
	}
	conn, err = m.current().ListenUDPAddrPort(netip.AddrPortFrom(fakehub.DeviceAddress, 7100))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	exchange("restarted")
	if sentTo := m.hub.Traffic().ClientSentTo; sentTo[m.hub.Relay] != restarted[m.hub.Relay] || sentTo[m.hub.Endpoint] <= restarted[m.hub.Endpoint] {
		t.Errorf("after the restart: %v, before it %v", sentTo, restarted)
	}
}

// TestDaemonFallsBack has 加速 selected while its entry loses every packet:
// the tunnel, made once, carries data over 普通. A TCP session goes on
// through several probes of 加速 that fail, each time before the next try
// of 普通 is due, and over 加速 once its entry is open. How long each step
// takes to the second is for the tests of the daemon, whose clock does not
// depend on the load of the computer.
func TestDaemonFallsBack(t *testing.T) {
	const fast, plain = bundle.RouteAccelerated, bundle.RouteDirect
	key := fakehub.NewKey(t)
	m := newMachine(t, fakehub.Options{Client: key.Public})
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	t.Cleanup(cancel)
	m.ctx = ctx
	m.installBundle(&bundle.Bundle{
		DeviceID: "demo", VMHostname: "oci-hub-vm1", IssuedAt: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		DesktopURL: "https://" + fakehub.Gateway.String() + ":8443/", TLSCertificateSHA256: [32]byte{1},
		Root: bundle.RootPart{
			WGKeyFile:     bundle.NewSecret(key.File()),
			HubPublicKey:  m.hub.Key.Public,
			DeviceAddress: netip.PrefixFrom(fakehub.DeviceAddress, 32),
			Gateway:       fakehub.Gateway,
			Endpoints: []bundle.Endpoint{ // the first is selected
				{Name: fast, Host: m.hub.Relay.Addr().String()},
				{Name: plain, Host: m.hub.Endpoint.Addr().String()},
			},
			MTU: bundle.DefaultMTU,
		},
	})
	var configures atomic.Int64
	m.nc.OnConfigure = func(string) error { configures.Add(1); return nil }
	m.hub.Block(m.hub.Relay, true)
	t.Cleanup(m.stop) // which checks that nothing was written
	begin := time.Now()
	m.start(nil)
	status := func(active string, join control.AccelJoin) bool {
		t.Helper()
		code, s := m.do("status")
		if code != "OK" || s.Route == nil || *s.Route != fast || s.RouteActive == nil {
			t.Fatalf("status %s, %+v", code, s)
		}
		return *s.RouteActive == active && s.AccelJoin == join
	}
	eventually(t, m.ctx, "the tunnel", func() bool { // the daemon listens before
		_, s := m.do("status")
		return s.Route != nil
	})
	if !status(fast, control.AccelJoinJoining) {
		t.Error("not joining at the start")
	}
	m.want("up", "OK") // by the handshake over 普通
	if took := time.Since(begin); took < 6*time.Second || took > 15*time.Second {
		t.Errorf("connected after %v", took)
	}
	if !status(plain, control.AccelJoinJoining) {
		t.Error("not joining over 普通")
	}

	conn, err := m.current().DialContext(m.ctx, "tcp", netip.AddrPortFrom(fakehub.Gateway, fakehub.EchoPort).String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	// exchange sends a line and reads it back, and returns how long it took.
	lines := 0
	exchange := func() time.Duration {
		t.Helper()
		lines++
		line, sent := fmt.Sprintf("line %08d", lines), time.Now()
		_ = conn.SetDeadline(sent.Add(15 * time.Second))
		if _, err := io.WriteString(conn, line); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, len(line))
		if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != line {
			t.Fatalf("read %q, want %q, %v", buf, line, err)
		}
		return time.Since(sent)
	}
	// Three probes, which show as packets to the entry of 加速.
	var longest time.Duration
	probes, probed := 0, m.hub.Traffic().ClientSentTo[m.hub.Relay]
	for last := time.Now(); probes < 3 || time.Since(last) < 2*time.Second; time.Sleep(20 * time.Millisecond) {
		longest = max(longest, exchange())
		if n := m.hub.Traffic().ClientSentTo[m.hub.Relay]; n > probed && time.Since(last) > 3*time.Second || probes == 0 && n > probed {
			probes, last = probes+1, time.Now()
			probed = n
		} else {
			probed = n
		}
		if m.ctx.Err() != nil {
			t.Fatalf("%d probes", probes)
		}
	}
	const retry = 5 * time.Second // between two handshakes over 普通
	if longest >= retry || longest < 500*time.Millisecond {
		t.Errorf("the longest exchange took %v", longest)
	}
	if !status(plain, control.AccelJoinJoining) {
		t.Error("not joining after the probes")
	}

	m.hub.Block(m.hub.Relay, false)
	opened := time.Now()
	for !status(fast, control.AccelJoinJoined) {
		exchange()
		// On a busy computer the probes may be as far as 60 s apart by now.
		if time.Since(opened) > 100*time.Second {
			t.Fatal("not joined")
		}
	}
	before := m.hub.Traffic().ClientSentTo
	for range 5 {
		if d := exchange(); d >= retry {
			t.Errorf("an exchange over 加速 took %v", d)
		}
	}
	if after := m.hub.Traffic().ClientSentTo; after[m.hub.Relay] <= before[m.hub.Relay] || after[m.hub.Endpoint] != before[m.hub.Endpoint] {
		t.Errorf("packets %v, before %v", after, before)
	}
	if devs, _ := m.interfaces(); len(devs) != 1 || configures.Load() != 1 || m.nc.Resets != 0 {
		t.Errorf("%d interfaces, %d configured, %d resets", len(devs), configures.Load(), m.nc.Resets)
	}
}

// R5: set-auto-check is answered, recorded in state.json, reported by status
// and kept by a restarted daemon.
func TestDaemonSetsAutoCheck(t *testing.T) {
	m := startDaemon(t, fakehub.Options{})
	m.want("up", "OK")
	autoCheck := func(want bool) {
		t.Helper()
		if code, s := m.do("status"); code != "OK" || s.AutoCheck != want || s.PendingUpdate != nil {
			t.Errorf("status %s, %+v", code, s)
		}
		if got := m.storedState().AutoCheck; got != want {
			t.Errorf("stored auto_check %v, want %v", got, want)
		}
	}
	setAutoCheck := func(s control.Switch) {
		t.Helper()
		args, err := json.Marshal(control.AutoCheckArgs{State: s})
		if err != nil {
			t.Fatal(err)
		}
		_, answer, _ := strings.Cut(m.ask(control.CmdSetAutoCheck, string(args)), "\n")
		if answer != `{"id":"1","code":"OK","data":null,"next":null}`+"\n" {
			t.Fatalf("set-auto-check %s: %s", s, answer)
		}
	}
	autoCheck(false) // as installed
	setAutoCheck(control.SwitchOn)
	m.writes++ // state.json
	autoCheck(true)
	setAutoCheck(control.SwitchOn) // unchanged: not written
	autoCheck(true)

	// Again, after a restart.
	m.stop()
	m.lis = &fake.ControlListener{}
	m.start(nil)
	autoCheck(true)
	setAutoCheck(control.SwitchOff)
	m.writes++
	autoCheck(false)
	m.stop()
	m.lis = &fake.ControlListener{}
	m.start(nil)
	autoCheck(false)
}

// route sends a route command and returns the code of the answer.
func (m *machine) route(name string) string {
	m.t.Helper()
	args, err := json.Marshal(control.RouteArgs{Name: name})
	if err != nil {
		m.t.Fatal(err)
	}
	// The answer to the handshake, and then the one to the command.
	_, answer, _ := strings.Cut(m.ask(control.CmdRoute, string(args)), "\n")
	var resp control.Response
	if err := json.Unmarshal([]byte(answer), &resp); err != nil {
		m.t.Fatal(err)
	}
	return string(resp.Code)
}

// onRoute checks that the tunnel is up on route.
func (m *machine) onRoute(route string) {
	m.t.Helper()
	code, s := m.do("status")
	if code != "OK" || s.Tunnel != control.TunnelStateUp || s.Route == nil || *s.Route != route {
		m.t.Errorf("status %s, %+v", code, s)
	}
}

// storedRoute returns the route in state.json.
func (m *machine) storedRoute() string {
	m.t.Helper()
	return m.storedState().Route
}

// storedState returns state.json.
func (m *machine) storedState() state.State {
	m.t.Helper()
	store, err := state.New(m.fs, roots())
	if err != nil {
		m.t.Fatal(err)
	}
	st, err := store.State()
	if err != nil {
		m.t.Fatal(err)
	}
	return st
}
