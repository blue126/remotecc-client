package darwin

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"golang.zx2c4.com/wireguard/tun"

	"github.com/blue126/remotecc-client/internal/port"
	"github.com/blue126/remotecc-client/internal/port/fake"
)

var (
	local = netip.MustParseAddr("192.0.2.2")
	peer  = netip.MustParseAddr("192.0.2.1")
	host  = netip.PrefixFrom(peer, 32)
)

// The commands as sim records them.
const (
	listIfaces = "ifconfig -a"
	listRoutes = "netstat -rn -f inet"
	setAddr    = "ifconfig utun7 inet 192.0.2.2 192.0.2.1 netmask 255.255.255.255 up"
	addRoute   = "route -n add -host 192.0.2.1 -interface utun7"
	delAddr    = "ifconfig utun7 inet 192.0.2.2 -alias"
	delRoute   = "route -n delete -host 192.0.2.1 -interface utun7"
)

// read is the pair of commands that read the state.
var read = []string{listIfaces, listRoutes}

// seq joins commands and lists of commands.
func seq(parts ...any) []string {
	var out []string
	for _, p := range parts {
		switch v := p.(type) {
		case string:
			out = append(out, v)
		case []string:
			out = append(out, v...)
		}
	}
	return out
}

// testDev is a utun device of sim.
type testDev struct {
	name    string
	nameErr error
	s       *sim
	mu      sync.Mutex
	closes  int
	// closeErr is returned by Close.
	closeErr error
}

func (d *testDev) File() *os.File                         { return nil }
func (d *testDev) Read([][]byte, []int, int) (int, error) { return 0, os.ErrClosed }
func (d *testDev) Write([][]byte, int) (int, error)       { return 0, os.ErrClosed }
func (d *testDev) Events() <-chan tun.Event               { return nil }
func (d *testDev) BatchSize() int                         { return 1 }
func (d *testDev) Name() (string, error)                  { return d.name, d.nameErr }

func (d *testDev) MTU() (int, error) {
	var mtu int
	d.s.do(func() { mtu = d.s.ifaces[d.name].mtu })
	return mtu, nil
}

func (d *testDev) Close() error {
	d.mu.Lock()
	d.closes++
	first := d.closes == 1
	d.mu.Unlock()
	if first { // like the library, which closes once
		d.s.removeIface(d.name)
	}
	return d.closeErr
}

type rig struct {
	t      *testing.T
	s      *sim
	net    *Net
	env    map[string]string
	opened []*testDev
	// createErr, when set, makes create fail.
	createErr error
	nameErr   error
	closeErr  error
}

func newRig(t *testing.T) *rig {
	t.Helper()
	s := newSim()
	rg := &rig{t: t, s: s, env: map[string]string{}}
	rg.net = New(&fake.ProcRunner{Handler: s.run})
	rg.net.getenv = func(k string) string { return rg.env[k] }
	rg.net.create = func(name string, mtu int) (tun.Device, error) {
		if name != "utun" {
			t.Errorf("create(%q)", name)
		}
		if rg.createErr != nil {
			return nil, rg.createErr
		}
		s.do(func() { s.addIface("utun7", false, mtu) })
		d := &testDev{name: "utun7", s: s, nameErr: rg.nameErr, closeErr: rg.closeErr}
		rg.opened = append(rg.opened, d)
		return d, nil
	}
	t.Cleanup(func() {
		if len(s.badEnv) > 0 {
			t.Errorf("commands without the tool environment: %q", s.badEnv)
		}
	})
	return rg
}

func (rg *rig) open() tun.Device {
	rg.t.Helper()
	dev, err := rg.net.OpenTUN(1280)
	if err != nil {
		rg.t.Fatal(err)
	}
	return dev
}

// since returns the commands after the first n.
func (rg *rig) since(n int) []string { return rg.s.callList()[n:] }

func (rg *rig) calls() int { return len(rg.s.callList()) }

func (rg *rig) wantCalls(from int, want []string) {
	rg.t.Helper()
	if got := rg.since(from); !slices.Equal(got, want) {
		rg.t.Errorf("commands\n  %s\nwant\n  %s", strings.Join(got, "\n  "), strings.Join(want, "\n  "))
	}
}

func (rg *rig) snapshot() *snapshot {
	rg.t.Helper()
	var s *snapshot
	rg.s.do(func() {
		ifaces, err := parseIfconfig(rg.s.ifconfig())
		if err != nil {
			rg.t.Fatal(err)
		}
		routes, err := parseNetstat(rg.s.netstat())
		if err != nil {
			rg.t.Fatal(err)
		}
		s = &snapshot{ifaces: ifaces, routes: routes}
	})
	return s
}

// wantConfigured checks the address, the MTU and the single route.
func (rg *rig) wantConfigured(mtu int) {
	rg.t.Helper()
	s := rg.snapshot()
	if s.ifaces["utun7"] == nil {
		rg.t.Fatal("utun7 is gone")
	}
	if st := s.inspect("utun7", local, peer, mtu); !st.done() {
		rg.t.Errorf("state %+v", st)
	}
}

// wantClean checks that utun7 has no address and no route to peer.
func (rg *rig) wantClean() {
	rg.t.Helper()
	s := rg.snapshot()
	if i := s.ifaces["utun7"]; i != nil && len(i.inet) > 0 {
		rg.t.Errorf("addresses left: %+v", i.inet)
	}
	for _, r := range s.routes {
		if r.dest == host {
			rg.t.Errorf("route left: %+v", r)
		}
	}
}

// recView is a copy of the fields of a record.
type recView struct {
	open        bool
	local, peer netip.Addr
	explicit    bool
}

func (rg *rig) record() recView {
	r := rg.net.lookup("utun7")
	if r == nil {
		return recView{}
	}
	r.lock()
	defer r.unlock()
	return recView{open: r.open, local: r.local, peer: r.peer, explicit: r.explicit}
}

// wantFixed checks that err has the fixed text of kind and nothing else.
func wantFixed(t *testing.T, err, kind error) {
	t.Helper()
	if !errors.Is(err, kind) || err.Error() != kind.Error() {
		t.Errorf("error %v, want %v", err, kind)
	}
}

func TestConfigureNewInterface(t *testing.T) {
	rg := newRig(t)
	rg.open()
	if err := rg.net.Configure("utun7", local, peer, host, 1280); err != nil {
		t.Fatal(err)
	}
	// The kernel made the route for the address.
	rg.wantCalls(0, seq(read, setAddr, read))
	rg.wantConfigured(1280)
	if r := rg.record(); r.local != local || r.peer != peer || r.explicit {
		t.Errorf("record %+v", r)
	}

	n := rg.calls()
	if err := rg.net.Configure("utun7", local, peer, host, 1280); err != nil {
		t.Fatal(err)
	}
	rg.wantCalls(n, read)
	rg.wantConfigured(1280)
}

func TestConfigureSetsMTU(t *testing.T) {
	rg := newRig(t)
	rg.open()
	if err := rg.net.Configure("utun7", local, peer, host, 1420); err != nil {
		t.Fatal(err)
	}
	rg.wantCalls(0, seq(read, setAddr, read, "ifconfig utun7 mtu 1420", read))
	rg.wantConfigured(1420)
}

func TestConfigureBringsUp(t *testing.T) {
	rg := newRig(t)
	rg.open()
	if err := rg.net.Configure("utun7", local, peer, host, 1280); err != nil {
		t.Fatal(err)
	}
	rg.s.do(func() { rg.s.ifaces["utun7"].up = false })
	n := rg.calls()
	if err := rg.net.Configure("utun7", local, peer, host, 1280); err != nil {
		t.Fatal(err)
	}
	rg.wantCalls(n, seq(read, "ifconfig utun7 up", read))
	rg.wantConfigured(1280)
}

func TestConfigureAddsMissingRoute(t *testing.T) {
	rg := newRig(t)
	rg.s.noDerived = true
	rg.open()
	if err := rg.net.Configure("utun7", local, peer, host, 1280); err != nil {
		t.Fatal(err)
	}
	rg.wantCalls(0, seq(read, setAddr, read, addRoute, read))
	rg.wantConfigured(1280)
	if r := rg.record(); !r.explicit {
		t.Errorf("record %+v", r)
	}

	n := rg.calls()
	if err := rg.net.Configure("utun7", local, peer, host, 1280); err != nil {
		t.Fatal(err)
	}
	rg.wantCalls(n, read)

	// The address goes first; the explicit route stays and goes next.
	n = rg.calls()
	if err := rg.net.Reset("utun7"); err != nil {
		t.Fatal(err)
	}
	rg.wantCalls(n, seq(read, delAddr, read, delRoute, read))
	rg.wantClean()
	if r := rg.record(); r.local.IsValid() || r.explicit || !r.open {
		t.Errorf("record %+v", r)
	}
}

func TestConfigureConflicts(t *testing.T) {
	for name, set := range map[string]func(s *sim){
		"local address on another interface": func(s *sim) {
			s.addIface("en1", true, 1500, inetAddr{local: local, mask: 0xffffff00})
		},
		"peer address on another interface": func(s *sim) {
			s.addIface("en1", true, 1500, inetAddr{local: peer, mask: 0xffffff00})
		},
		"local at the end of another link": func(s *sim) {
			s.addIface("utun2", true, 1280, inetAddr{local: netip.MustParseAddr("192.0.2.9"), dest: local, mask: hostMask})
		},
		"peer at the end of another link": func(s *sim) {
			s.addIface("utun2", true, 1280, inetAddr{local: netip.MustParseAddr("192.0.2.9"), dest: peer, mask: hostMask})
		},
		"host route to peer via another interface": func(s *sim) {
			s.routes = append(s.routes, simRoute{dest: "192.0.2.1", gateway: "198.51.100.1", flags: "UGHS", netif: "en0"})
		},
		"scoped route to peer via another interface": func(s *sim) {
			s.routes = append(s.routes, simRoute{dest: "192.0.2.1", gateway: "link#6", flags: "UHSI", netif: "en0"})
		},
		"network /32 route to peer via another interface": func(s *sim) {
			s.routes = append(s.routes, simRoute{dest: "192.0.2.1/32", gateway: "link#6", flags: "UCS", netif: "en0"})
		},
		"other address on the interface": func(s *sim) {
			s.ifaces["utun7"].inet = []inetAddr{{local: netip.MustParseAddr("192.0.2.5"), dest: peer, mask: hostMask}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			rg := newRig(t)
			rg.open()
			rg.s.do(func() { set(rg.s) })
			before := rg.snapshot()
			err := rg.net.Configure("utun7", local, peer, host, 1280)
			foreign := name == "other address on the interface"
			if foreign {
				wantFixed(t, err, ErrOtherAddress)
			} else {
				wantFixed(t, err, ErrConflict)
			}
			if got := port.Cause(err) == port.ErrRouteConflict; got == foreign {
				t.Errorf("cause %v", port.Cause(err))
			}
			rg.wantCalls(0, read)
			// Conflict sees the same, and also before there is an interface.
			for _, own := range []string{"utun7", ""} {
				if got, err := rg.net.Conflict(own, local, peer); err != nil || got != (!foreign || own == "") {
					t.Errorf("Conflict(%q): %v, %v", own, got, err)
				}
			}
			rg.wantCalls(0, seq(read, read, read))
			if r := rg.record(); r.local.IsValid() {
				t.Errorf("recorded %+v", r)
			}
			if after := rg.snapshot(); !equalSnapshots(before, after) {
				t.Error("state changed")
			}
			n := rg.calls()
			if err := rg.net.Reset("utun7"); err != nil {
				t.Fatal(err)
			}
			rg.wantCalls(n, nil)
		})
	}
}

// TestConfigureConflictMeanwhile has the route taken by another interface
// right after the address was set.
func TestConfigureConflictMeanwhile(t *testing.T) {
	rg := newRig(t)
	rg.open()
	rg.s.hook = func(_ context.Context, argv string, apply func() port.Result) (port.Result, error, bool) {
		if argv != setAddr {
			return port.Result{}, nil, false
		}
		res := apply()
		rg.s.do(func() {
			rg.s.routes = append(rg.s.routes, simRoute{dest: "192.0.2.1", gateway: "link#6", flags: "UHSI", netif: "en0"})
		})
		return res, nil, true
	}
	err := rg.net.Configure("utun7", local, peer, host, 1280)
	if !errors.Is(err, ErrSetAddress) || port.Cause(err) != port.ErrRouteConflict {
		t.Errorf("%v, cause %v", err, port.Cause(err))
	}
}

// TestConflict reads only, and does not count the own interface.
func TestConflict(t *testing.T) {
	rg := newRig(t)
	want := func(ifname string, want bool) {
		t.Helper()
		n := rg.calls()
		if got, err := rg.net.Conflict(ifname, local, peer); err != nil || got != want {
			t.Errorf("Conflict(%q): %v, %v", ifname, got, err)
		}
		rg.wantCalls(n, read)
	}
	want("", false)
	rg.open()
	if err := rg.net.Configure("utun7", local, peer, host, 1280); err != nil {
		t.Fatal(err)
	}
	want("utun7", false)
	// As "route change" to lo0 does.
	rg.s.do(func() {
		for i, r := range rg.s.routes {
			if r.dest == "192.0.2.1" {
				rg.s.routes[i].netif = "lo0"
			}
		}
	})
	want("utun7", true)

	n := rg.calls()
	for _, bad := range []func() (bool, error){
		func() (bool, error) { return rg.net.Conflict("en0", local, peer) },
		func() (bool, error) { return rg.net.Conflict("", netip.Addr{}, peer) },
		func() (bool, error) { return rg.net.Conflict("", local, local) },
	} {
		_, err := bad()
		wantFixed(t, err, ErrInvalid)
	}
	rg.wantCalls(n, nil)
	rg.s.hook = func(_ context.Context, argv string, _ func() port.Result) (port.Result, error, bool) {
		return failed("no"), nil, argv == listRoutes
	}
	if got, err := rg.net.Conflict("utun7", local, peer); got || !errors.Is(err, ErrRead) {
		t.Errorf("unreadable: %v, %v", got, err)
	}
}

func equalSnapshots(a, b *snapshot) bool {
	if len(a.ifaces) != len(b.ifaces) || !slices.Equal(a.routes, b.routes) {
		return false
	}
	for k, v := range a.ifaces {
		w := b.ifaces[k]
		if w == nil || v.up != w.up || v.mtu != w.mtu || !slices.Equal(v.inet, w.inet) {
			return false
		}
	}
	return true
}

func TestConfigureRejects(t *testing.T) {
	rg := newRig(t)
	rg.open()
	for name, c := range map[string]struct {
		ifname      string
		local, peer netip.Addr
		route       netip.Prefix
		mtu         int
	}{
		"bad name":         {"en0", local, peer, host, 1280},
		"IPv6 local":       {"utun7", netip.MustParseAddr("2001:db8::2"), peer, host, 1280},
		"mapped peer":      {"utun7", local, netip.MustParseAddr("::ffff:192.0.2.1"), host, 1280},
		"same addresses":   {"utun7", peer, peer, host, 1280},
		"other route":      {"utun7", local, peer, netip.MustParsePrefix("192.0.2.0/24"), 1280},
		"route elsewhere":  {"utun7", local, peer, netip.MustParsePrefix("192.0.2.3/32"), 1280},
		"zero MTU":         {"utun7", local, peer, host, 0},
		"MTU out of range": {"utun7", local, peer, host, 70000},
	} {
		wantFixed(t, rg.net.Configure(c.ifname, c.local, c.peer, c.route, c.mtu), ErrInvalid)
		if n := rg.calls(); n != 0 {
			t.Errorf("%s: %d commands", name, n)
		}
	}
}

func TestConfigureNeedsOpenDevice(t *testing.T) {
	rg := newRig(t)
	wantFixed(t, rg.net.Configure("utun7", local, peer, host, 1280), ErrNotOpen)
	dev := rg.open()
	if err := dev.Close(); err != nil {
		t.Fatal(err)
	}
	wantFixed(t, rg.net.Configure("utun7", local, peer, host, 1280), ErrNotOpen)
	// A name that is listed but was not opened here.
	wantFixed(t, rg.net.Configure("utun0", local, peer, host, 1280), ErrNotOpen)
	if n := rg.calls(); n != 0 {
		t.Errorf("%d commands", n)
	}
}

func TestConfigureOtherAddressesNeedReset(t *testing.T) {
	rg := newRig(t)
	rg.open()
	if err := rg.net.Configure("utun7", local, peer, host, 1280); err != nil {
		t.Fatal(err)
	}
	n := rg.calls()
	wantFixed(t, rg.net.Configure("utun7", netip.MustParseAddr("192.0.2.5"), peer, host, 1280), ErrReconfigure)
	rg.wantCalls(n, nil)
}

func TestConfigureNoEffect(t *testing.T) {
	for name, c := range map[string]struct {
		cmd     string
		noRoute bool
		kind    error
		want    []string
	}{
		"address": {cmd: setAddr, kind: ErrSetAddress, want: seq(read, setAddr, read)},
		"MTU":     {cmd: "ifconfig utun7 mtu 1420", kind: ErrSetMTU, want: seq(read, setAddr, read, "ifconfig utun7 mtu 1420", read)},
		"route":   {cmd: addRoute, noRoute: true, kind: ErrAddRoute, want: seq(read, setAddr, read, addRoute, read)},
	} {
		t.Run(name, func(t *testing.T) {
			rg := newRig(t)
			rg.s.noDerived = c.noRoute
			rg.s.hook = func(_ context.Context, argv string, _ func() port.Result) (port.Result, error, bool) {
				// It says it did it, and did not.
				return port.Result{Stdout: []byte("ok\n")}, nil, argv == c.cmd
			}
			rg.open()
			mtu := 1280
			if c.kind == ErrSetMTU {
				mtu = 1420
			}
			wantFixed(t, rg.net.Configure("utun7", local, peer, host, mtu), c.kind)
			rg.wantCalls(0, c.want)
			if r := rg.record(); r.local != local || r.explicit != c.noRoute {
				t.Errorf("record %+v", r)
			}
		})
	}
}

func TestConfigureToolFails(t *testing.T) {
	for name, c := range map[string]struct {
		cmd  string
		kind error
		want []string
	}{
		"list interfaces": {listIfaces, ErrRead, seq(listIfaces)},
		"list routes":     {listRoutes, ErrRead, seq(read)},
		"set address":     {setAddr, ErrSetAddress, seq(read, setAddr)},
	} {
		t.Run(name, func(t *testing.T) {
			rg := newRig(t)
			rg.s.hook = func(_ context.Context, argv string, _ func() port.Result) (port.Result, error, bool) {
				return port.Result{ExitCode: 1, Stdout: []byte("tool-output\n"), Stderr: []byte("tool-error\n")}, nil, argv == c.cmd
			}
			rg.open()
			err := rg.net.Configure("utun7", local, peer, host, 1280)
			wantFixed(t, err, c.kind)
			if port.Cause(err) != nil {
				t.Errorf("cause %v", port.Cause(err))
			}
			rg.wantCalls(0, c.want)
		})
	}
}

func TestConfigureKeepsErrno(t *testing.T) {
	rg := newRig(t)
	rg.s.hook = func(_ context.Context, argv string, _ func() port.Result) (port.Result, error, bool) {
		return port.Result{}, &os.PathError{Op: "fork/exec", Path: ifconfigPath, Err: syscall.EACCES}, argv == setAddr
	}
	rg.open()
	err := rg.net.Configure("utun7", local, peer, host, 1280)
	var errno syscall.Errno
	if !errors.Is(err, ErrSetAddress) || !errors.As(err, &errno) || errno != syscall.EACCES || err.Error() != ErrSetAddress.Error() {
		t.Errorf("error %v", err)
	}
	if port.Cause(err) != syscall.EACCES {
		t.Errorf("cause %v", port.Cause(err))
	}
}

func TestConfigureBadOutput(t *testing.T) {
	for name, c := range map[string]struct{ cmd, out string }{
		"garbled interfaces": {listIfaces, "garbage\n"},
		"cut interfaces":     {listIfaces, "lo0: flags=8049<UP> mtu 16384\n\tinet 127.0"},
		"empty routes":       {listRoutes, ""},
		"garbled routes":     {listRoutes, "Routing tables\n\nInternet:\nDestination Gateway Flags Netif\nnot-an-address x UH utun7\n"},
	} {
		t.Run(name, func(t *testing.T) {
			rg := newRig(t)
			rg.s.hook = func(_ context.Context, argv string, _ func() port.Result) (port.Result, error, bool) {
				return port.Result{Stdout: []byte(c.out)}, nil, argv == c.cmd
			}
			rg.open()
			err := rg.net.Configure("utun7", local, peer, host, 1280)
			wantFixed(t, err, ErrRead)
			if r := rg.record(); r.local.IsValid() {
				t.Errorf("recorded %+v", r)
			}
		})
	}
}

func TestConfigureInterfaceMissing(t *testing.T) {
	rg := newRig(t)
	rg.open()
	rg.s.removeIface("utun7")
	wantFixed(t, rg.net.Configure("utun7", local, peer, host, 1280), ErrMissing)
	rg.wantCalls(0, read)
}

func TestConfigureDuplicateRoute(t *testing.T) {
	rg := newRig(t)
	rg.open()
	if err := rg.net.Configure("utun7", local, peer, host, 1280); err != nil {
		t.Fatal(err)
	}
	rg.s.do(func() {
		rg.s.routes = append(rg.s.routes, simRoute{dest: "192.0.2.1", gateway: "link#20", flags: "UHSI", netif: "utun7"})
	})
	n := rg.calls()
	wantFixed(t, rg.net.Configure("utun7", local, peer, host, 1280), ErrAddRoute)
	rg.wantCalls(n, read)
}

// hang applies cmd and then waits for the end of ctx, as a tool that did
// its work and never exited.
func hang(cmd string) func(context.Context, string, func() port.Result) (port.Result, error, bool) {
	return func(ctx context.Context, argv string, apply func() port.Result) (port.Result, error, bool) {
		if argv != cmd {
			return port.Result{}, nil, false
		}
		apply()
		<-ctx.Done()
		return port.Result{}, ctx.Err(), true
	}
}

func TestConfigureTimesOutAfterWrite(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rg := newRig(t)
		rg.s.hook = hang(setAddr)
		rg.open()
		start := time.Now()
		err := rg.net.Configure("utun7", local, peer, host, 1280)
		if !errors.Is(err, ErrSetAddress) || !errors.Is(err, context.DeadlineExceeded) || err.Error() != ErrSetAddress.Error() {
			t.Errorf("error %v", err)
		}
		if port.Cause(err) != context.DeadlineExceeded {
			t.Errorf("cause %v", port.Cause(err))
		}
		if d := time.Since(start); d != callTimeout {
			t.Errorf("took %v", d)
		}
		if r := rg.record(); r.local != local || r.peer != peer {
			t.Errorf("record %+v", r)
		}

		// Reset goes by the record.
		rg.s.hook = nil
		n := rg.calls()
		if err := rg.net.Reset("utun7"); err != nil {
			t.Fatal(err)
		}
		rg.wantCalls(n, seq(read, delAddr, read))
		rg.wantClean()
	})
}

func TestConfigureWholeCallDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rg := newRig(t)
		// Every command takes 4 s: the fourth would end after 16 s.
		rg.s.hook = func(ctx context.Context, _ string, apply func() port.Result) (port.Result, error, bool) {
			select {
			case <-time.After(4 * time.Second):
				return apply(), nil, true
			case <-ctx.Done():
				return port.Result{}, ctx.Err(), true
			}
		}
		rg.open()
		start := time.Now()
		err := rg.net.Configure("utun7", local, peer, host, 1280)
		if !errors.Is(err, ErrRead) || !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("error %v", err)
		}
		if d := time.Since(start); d != opTimeout {
			t.Errorf("took %v", d)
		}
		rg.wantCalls(0, seq(read, setAddr, listIfaces))
	})
}

func TestResetUnknownInterface(t *testing.T) {
	rg := newRig(t)
	if err := rg.net.Reset("utun7"); err != nil {
		t.Fatal(err)
	}
	if err := rg.net.Reset("en0"); err != nil {
		t.Fatal(err)
	}
	if n := rg.calls(); n != 0 {
		t.Errorf("%d commands", n)
	}
}

func TestResetOpenDevice(t *testing.T) {
	rg := newRig(t)
	dev := rg.open()
	if err := rg.net.Configure("utun7", local, peer, host, 1280); err != nil {
		t.Fatal(err)
	}
	n := rg.calls()
	if err := rg.net.Reset("utun7"); err != nil {
		t.Fatal(err)
	}
	// The kernel took the route away with the address.
	rg.wantCalls(n, seq(read, delAddr, read))
	rg.wantClean()

	n = rg.calls()
	if err := rg.net.Reset("utun7"); err != nil {
		t.Fatal(err)
	}
	rg.wantCalls(n, nil)

	// The device can be configured again.
	if err := rg.net.Configure("utun7", local, peer, host, 1280); err != nil {
		t.Fatal(err)
	}
	rg.wantConfigured(1280)
	if err := rg.net.Reset("utun7"); err != nil {
		t.Fatal(err)
	}
	if err := dev.Close(); err != nil {
		t.Fatal(err)
	}
	if rg.net.lookup("utun7") != nil {
		t.Error("record kept")
	}
}

func TestResetRetriesAfterFailure(t *testing.T) {
	rg := newRig(t)
	rg.open()
	if err := rg.net.Configure("utun7", local, peer, host, 1280); err != nil {
		t.Fatal(err)
	}
	rg.s.hook = func(_ context.Context, argv string, _ func() port.Result) (port.Result, error, bool) {
		return port.Result{ExitCode: 1, Stderr: []byte("busy\n")}, nil, argv == delAddr
	}
	n := rg.calls()
	err := rg.net.Reset("utun7")
	wantFixed(t, err, ErrDeleteAddress)
	rg.wantCalls(n, seq(read, delAddr))
	if r := rg.record(); r.local != local {
		t.Errorf("record %+v", r)
	}

	rg.s.hook = nil
	n = rg.calls()
	if err := rg.net.Reset("utun7"); err != nil {
		t.Fatal(err)
	}
	rg.wantCalls(n, seq(read, delAddr, read))
	rg.wantClean()
}

func TestResetChecksRemoval(t *testing.T) {
	for name, c := range map[string]struct {
		cmd     string
		noRoute bool
		kind    error
	}{
		"address": {delAddr, false, ErrDeleteAddress},
		"route":   {delRoute, true, ErrDeleteRoute},
	} {
		t.Run(name, func(t *testing.T) {
			rg := newRig(t)
			rg.s.noDerived = c.noRoute
			rg.open()
			if err := rg.net.Configure("utun7", local, peer, host, 1280); err != nil {
				t.Fatal(err)
			}
			rg.s.hook = func(_ context.Context, argv string, _ func() port.Result) (port.Result, error, bool) {
				return port.Result{}, nil, argv == c.cmd // exits 0, changes nothing
			}
			wantFixed(t, rg.net.Reset("utun7"), c.kind)
			if r := rg.record(); r.local != local {
				t.Errorf("record %+v", r)
			}
		})
	}
}

func TestResetAfterRouteGone(t *testing.T) {
	// An explicit route that went with the address is not deleted.
	rg := newRig(t)
	rg.s.noDerived = true
	rg.open()
	if err := rg.net.Configure("utun7", local, peer, host, 1280); err != nil {
		t.Fatal(err)
	}
	rg.s.hook = func(_ context.Context, argv string, apply func() port.Result) (port.Result, error, bool) {
		if argv != delAddr {
			return port.Result{}, nil, false
		}
		res := apply()
		rg.s.do(func() {
			rg.s.routes = slices.DeleteFunc(rg.s.routes, func(r simRoute) bool { return r.dest == "192.0.2.1" })
		})
		return res, nil, true
	}
	n := rg.calls()
	if err := rg.net.Reset("utun7"); err != nil {
		t.Fatal(err)
	}
	rg.wantCalls(n, seq(read, delAddr, read))
	rg.wantClean()
}

func TestResetClosedDevice(t *testing.T) {
	t.Run("interface gone", func(t *testing.T) {
		rg := newRig(t)
		dev := rg.open()
		if err := rg.net.Configure("utun7", local, peer, host, 1280); err != nil {
			t.Fatal(err)
		}
		if err := dev.Close(); err != nil {
			t.Fatal(err)
		}
		n := rg.calls()
		if err := rg.net.Reset("utun7"); err != nil {
			t.Fatal(err)
		}
		rg.wantCalls(n, read)
		if rg.net.lookup("utun7") != nil {
			t.Error("record kept")
		}
	})
	t.Run("same name, someone else's", func(t *testing.T) {
		rg := newRig(t)
		dev := rg.open()
		if err := rg.net.Configure("utun7", local, peer, host, 1280); err != nil {
			t.Fatal(err)
		}
		if err := dev.Close(); err != nil {
			t.Fatal(err)
		}
		rg.s.do(func() {
			rg.s.addIface("utun7", true, 1500, inetAddr{local: netip.MustParseAddr("192.0.2.77"), mask: 0xffffff00})
		})
		n := rg.calls()
		if err := rg.net.Reset("utun7"); err != nil {
			t.Fatal(err)
		}
		rg.wantCalls(n, read)
	})
	for name, set := range map[string]func(s *sim){
		"same name, same address": func(s *sim) {
			s.addIface("utun7", true, 1280, inetAddr{local: local, dest: peer, mask: hostMask})
		},
		"same name, explicit route": func(s *sim) {
			s.addIface("utun7", true, 1280)
			s.routes = append(s.routes, simRoute{dest: "192.0.2.1", gateway: "link#20", flags: "UHS", netif: "utun7"})
		},
	} {
		t.Run(name, func(t *testing.T) {
			rg := newRig(t)
			rg.s.noDerived = true // so that the route is explicit
			dev := rg.open()
			if err := rg.net.Configure("utun7", local, peer, host, 1280); err != nil {
				t.Fatal(err)
			}
			if err := dev.Close(); err != nil {
				t.Fatal(err)
			}
			rg.s.do(func() { set(rg.s) })
			before := rg.snapshot()
			for range 2 {
				n := rg.calls()
				wantFixed(t, rg.net.Reset("utun7"), ErrLeft)
				rg.wantCalls(n, read)
			}
			if !equalSnapshots(before, rg.snapshot()) {
				t.Error("state changed")
			}
			// Once it is gone, Reset succeeds.
			rg.s.removeIface("utun7")
			if err := rg.net.Reset("utun7"); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestResetClosedUnreadable(t *testing.T) {
	rg := newRig(t)
	dev := rg.open()
	if err := rg.net.Configure("utun7", local, peer, host, 1280); err != nil {
		t.Fatal(err)
	}
	if err := dev.Close(); err != nil {
		t.Fatal(err)
	}
	rg.s.hook = func(_ context.Context, argv string, _ func() port.Result) (port.Result, error, bool) {
		return port.Result{ExitCode: 1}, nil, argv == listRoutes
	}
	wantFixed(t, rg.net.Reset("utun7"), ErrRead)
	if r := rg.record(); r.local != local {
		t.Errorf("record %+v", r)
	}
}

// closeWaits starts a Close of dev while call is held inside the command
// cmd, and checks that Close returns only after call did.
func closeWaits(t *testing.T, cmd string, prepare func(rg *rig), call func(rg *rig) error) {
	synctest.Test(t, func(t *testing.T) {
		rg := newRig(t)
		dev := rg.open()
		prepare(rg)
		started, release := make(chan struct{}), make(chan struct{})
		rg.s.hook = func(_ context.Context, argv string, apply func() port.Result) (port.Result, error, bool) {
			if argv != cmd {
				return port.Result{}, nil, false
			}
			close(started)
			<-release
			return apply(), nil, true
		}
		done := make(chan error)
		go func() { done <- call(rg) }()
		<-started
		closed := make(chan struct{})
		go func() {
			_ = dev.Close()
			close(closed)
		}()
		synctest.Wait() // both goroutines are blocked now
		select {
		case <-closed:
			t.Fatal("Close did not wait")
		default:
		}
		close(release)
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		<-closed
	})
}

func TestCloseWaitsForConfigure(t *testing.T) {
	closeWaits(t, setAddr, func(*rig) {}, func(rg *rig) error {
		return rg.net.Configure("utun7", local, peer, host, 1280)
	})
}

func TestCloseWaitsForReset(t *testing.T) {
	closeWaits(t, delAddr, func(rg *rig) {
		if err := rg.net.Configure("utun7", local, peer, host, 1280); err != nil {
			t.Fatal(err)
		}
	}, func(rg *rig) error { return rg.net.Reset("utun7") })
}

func TestResetKernelRouteSurvives(t *testing.T) {
	rg := newRig(t)
	rg.s.keepDerived = true
	rg.open()
	if err := rg.net.Configure("utun7", local, peer, host, 1280); err != nil {
		t.Fatal(err)
	}
	n := rg.calls()
	wantFixed(t, rg.net.Reset("utun7"), ErrDeleteRoute)
	// The route was not added here, so it is not deleted here.
	rg.wantCalls(n, seq(read, delAddr, read))
	if r := rg.record(); r.local != local || r.explicit {
		t.Errorf("record %+v", r)
	}
}

func TestResetRouteDeleteFails(t *testing.T) {
	rg := newRig(t)
	rg.s.noDerived = true
	rg.open()
	if err := rg.net.Configure("utun7", local, peer, host, 1280); err != nil {
		t.Fatal(err)
	}
	rg.s.hook = func(_ context.Context, argv string, _ func() port.Result) (port.Result, error, bool) {
		return port.Result{ExitCode: 1, Stderr: []byte("tool-error\n")}, nil, argv == delRoute
	}
	n := rg.calls()
	err := rg.net.Reset("utun7")
	wantFixed(t, err, ErrDeleteRoute)
	if port.Cause(err) != nil {
		t.Errorf("cause %v", port.Cause(err))
	}
	rg.wantCalls(n, seq(read, delAddr, read, delRoute))
	if r := rg.record(); r.local != local || !r.explicit {
		t.Errorf("record %+v", r)
	}

	rg.s.hook = nil
	if err := rg.net.Reset("utun7"); err != nil {
		t.Fatal(err)
	}
	rg.wantClean()
}

func TestResetWholeCallDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rg := newRig(t)
		rg.s.noDerived = true // so that an explicit route is recorded
		rg.open()
		if err := rg.net.Configure("utun7", local, peer, host, 1280); err != nil {
			t.Fatal(err)
		}
		// Every command takes 4 s: the fourth would end after 16 s.
		rg.s.hook = func(ctx context.Context, _ string, apply func() port.Result) (port.Result, error, bool) {
			select {
			case <-time.After(4 * time.Second):
				return apply(), nil, true
			case <-ctx.Done():
				return port.Result{}, ctx.Err(), true
			}
		}
		n := rg.calls()
		start := time.Now()
		err := rg.net.Reset("utun7")
		if !errors.Is(err, ErrRead) || !errors.Is(err, context.DeadlineExceeded) || err.Error() != ErrRead.Error() {
			t.Errorf("error %v", err)
		}
		if d := time.Since(start); d != opTimeout {
			t.Errorf("took %v", d)
		}
		rg.wantCalls(n, seq(read, delAddr, listIfaces))
		if r := rg.record(); r.local != local || r.peer != peer || !r.explicit {
			t.Errorf("record %+v", r)
		}
	})
}
