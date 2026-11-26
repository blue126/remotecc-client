package darwin

// Tests that make real utun interfaces. They need root and are meant for an
// isolated test Mac:
//
//	go test -c -o darwin.test ./internal/platform/darwin
//	sudo env -i REMOTECC_ROOT_TESTS=1 ./darwin.test -test.run Root -test.v
//
// Keep the output: it is the evidence of what a killed daemon leaves behind.

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun"

	"github.com/blue126/remotecc-client/internal/port"
)

const (
	rootTestsEnv  = "REMOTECC_ROOT_TESTS"
	rootHelperEnv = "REMOTECC_ROOT_HELPER"
)

// needRoot skips unless the process is root and the switch is set.
func needRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 || os.Getenv(rootTestsEnv) != "1" {
		t.Skip("needs root and " + rootTestsEnv + "=1 on an isolated test Mac")
	}
}

// execRunner is a minimal port.ProcRunner for these tests alone; the real
// one belongs to another story.
type execRunner struct{}

func (execRunner) Run(ctx context.Context, c port.Cmd) (port.Result, error) {
	if err := c.Validate(); err != nil {
		return port.Result{}, err
	}
	cmd := exec.CommandContext(ctx, c.Path, c.Args...)
	cmd.Env = append([]string{}, c.Env...)
	if c.InheritEnv {
		cmd.Env = append(os.Environ(), c.Env...)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	cmd.WaitDelay = time.Second
	err := cmd.Run()
	if ctx.Err() != nil {
		return port.Result{}, ctx.Err()
	}
	var exit *exec.ExitError
	switch {
	case errors.As(err, &exit):
		return port.Result{ExitCode: exit.ExitCode(), Stdout: stdout.Bytes(), Stderr: stderr.Bytes()}, nil
	case err != nil:
		return port.Result{}, err
	}
	return port.Result{Stdout: stdout.Bytes(), Stderr: stderr.Bytes()}, nil
}

// output runs a tool and returns its stdout.
func output(t *testing.T, path string, args ...string) []byte {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	res, err := execRunner{}.Run(ctx, port.Cmd{Path: path, Args: args, Env: toolEnv})
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("%s %v: exit %d, %v\n%s", path, args, res.ExitCode, err, res.Stderr)
	}
	return res.Stdout
}

// readNet reads the state as Configure and Reset see it.
func readNet(t *testing.T) *snapshot {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), opTimeout)
	defer cancel()
	s, err := New(execRunner{}).read(ctx)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	return s
}

// preflight stops the run when the test addresses or routes that cover them
// are in use.
func preflight(t *testing.T) {
	t.Helper()
	s := readNet(t)
	for name, i := range s.ifaces {
		for _, a := range i.inet {
			for _, x := range []any{a.local, a.dest} {
				if x == local || x == peer {
					t.Fatalf("%s has %v: the test addresses are in use", name, x)
				}
			}
		}
	}
	for _, r := range s.routes {
		if r.dest.Bits() > 0 && (r.dest.Contains(local) || r.dest.Contains(peer)) {
			t.Fatalf("route to %v via %s covers the test addresses", r.dest, r.netif)
		}
	}
}

// system is what must not change apart from the test interface.
type system struct {
	routes   map[string]bool // "family dest netif scoped", without cloned and link-layer entries
	defaults []string
	dns      []string
	ifaces   map[string]string // name: MTU and addresses
}

// capture reads the system, leaving out the interface skip.
func capture(t *testing.T, skip string) system {
	t.Helper()
	s := system{routes: map[string]bool{}, ifaces: map[string]string{}}
	for _, family := range []string{"inet", "inet6"} {
		for _, r := range rawRoutes(t, output(t, netstatPath, "-rn", "-f", family)) {
			if r.netif == skip {
				continue
			}
			key := fmt.Sprintf("%s %s %s scoped=%v", family, r.dest, r.netif, r.scoped)
			if r.dest == "default" {
				s.defaults = append(s.defaults, key)
			}
			if !strings.ContainsAny(r.flags, "WL") {
				s.routes[key] = true
			}
		}
	}
	slices.Sort(s.defaults)
	for _, l := range strings.Split(string(output(t, "/usr/sbin/scutil", "--dns")), "\n") {
		l = strings.TrimSpace(l)
		for _, p := range []string{"DNS configuration", "resolver #", "nameserver[", "search domain[", "domain "} {
			if strings.HasPrefix(l, p) {
				s.dns = append(s.dns, l)
			}
		}
	}
	var name string
	for _, l := range strings.Split(string(output(t, ifconfigPath, "-a")), "\n") {
		if l == "" {
			continue
		}
		if l[0] != '\t' && l[0] != ' ' {
			h, err := parseIfHeader(l)
			if err != nil {
				t.Fatalf("ifconfig header %q", l)
			}
			name = h.name
			if name != skip {
				s.ifaces[name] = fmt.Sprintf("mtu %d;", h.mtu)
			}
			continue
		}
		f := strings.Fields(l)
		if name == skip || len(f) < 2 || (f[0] != "inet" && f[0] != "inet6") ||
			strings.Contains(l, "temporary") || strings.Contains(l, "deprecated") {
			continue
		}
		s.ifaces[name] += " " + f[0] + " " + f[1]
	}
	return s
}

type rawRoute struct {
	dest, flags, netif string
	scoped             bool
}

// rawRoutes reads every section of netstat without interpreting the
// destinations.
func rawRoutes(t *testing.T, out []byte) []rawRoute {
	t.Helper()
	var routes []rawRoute
	flagsCol, netifCol := -1, -1
	for _, l := range strings.Split(string(out), "\n") {
		f := strings.Fields(l)
		switch {
		case len(f) == 0 || (len(f) == 1 && strings.HasSuffix(f[0], ":")) || f[0] == "Routing":
			continue
		case f[0] == "Destination":
			flagsCol, netifCol = slices.Index(f, "Flags"), slices.Index(f, "Netif")
			continue
		}
		if flagsCol < 0 || netifCol < 0 || len(f) <= max(flagsCol, netifCol) {
			t.Fatalf("netstat line %q", l)
		}
		flags := f[flagsCol]
		routes = append(routes, rawRoute{dest: f[0], flags: flags, netif: f[netifCol], scoped: strings.Contains(flags, "I")})
	}
	return routes
}

// compare reports what differs between two captures.
func compare(t *testing.T, stage string, a, b system) {
	t.Helper()
	for k := range a.routes {
		if !b.routes[k] {
			t.Errorf("%s: route gone: %s", stage, k)
		}
	}
	for k := range b.routes {
		if !a.routes[k] {
			t.Errorf("%s: route added: %s", stage, k)
		}
	}
	if !slices.Equal(a.defaults, b.defaults) {
		t.Errorf("%s: default routes\n%q\nwere\n%q", stage, b.defaults, a.defaults)
	}
	if !slices.Equal(a.dns, b.dns) {
		t.Errorf("%s: DNS\n%q\nwas\n%q", stage, b.dns, a.dns)
	}
	if !maps.Equal(a.ifaces, b.ifaces) {
		t.Errorf("%s: other interfaces\n%q\nwere\n%q", stage, b.ifaces, a.ifaces)
	}
}

// waitGone polls until name is not listed and no route leads to peer.
func waitGone(t *testing.T, name string, limit time.Duration) {
	t.Helper()
	start := time.Now()
	for {
		s := readNet(t)
		left := s.ifaces[name] != nil
		for _, r := range s.routes {
			left = left || r.netif == name || r.dest.Contains(peer) && r.dest.Bits() > 0
		}
		if !left {
			t.Logf("%s and its routes were gone after %v", name, time.Since(start).Round(time.Millisecond))
			return
		}
		if time.Since(start) > limit {
			t.Fatalf("%s or a route to %v still there after %v", name, peer, limit)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// wantRootConfigured checks the interface as Configure left it.
func wantRootConfigured(t *testing.T, name string, mtu int) {
	t.Helper()
	s := readNet(t)
	i := s.ifaces[name]
	if i == nil {
		t.Fatalf("%s is not listed", name)
	}
	if !i.up || i.mtu != mtu || !slices.Equal(i.inet, []inetAddr{{local: local, dest: peer, mask: hostMask}}) {
		t.Errorf("%s: up %v, mtu %d, inet %+v", name, i.up, i.mtu, i.inet)
	}
	if n := s.hostRoutes(name, peer); n != 1 {
		t.Errorf("%d host routes to %v via %s", n, peer, name)
	}
	for _, r := range s.routes {
		if r.netif == name {
			t.Logf("route via %s: %+v", name, r)
			if !r.scoped && r.dest != host {
				t.Errorf("unexpected route via %s: %+v", name, r)
			}
		}
	}
}

func TestRootConfigure(t *testing.T) {
	needRoot(t)
	preflight(t)
	for _, mtu := range []int{1280, 1420} {
		t.Run(fmt.Sprint(mtu), func(t *testing.T) {
			n := New(execRunner{})
			before := capture(t, "")
			dev, err := n.OpenTUN(mtu)
			if err != nil {
				t.Fatal(err)
			}
			closed := false
			defer func() {
				if !closed {
					_ = n.Reset(must(dev.Name()))
					_ = dev.Close()
				}
			}()
			name, err := dev.Name()
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("opened %s", name)
			compare(t, "after open", before, capture(t, name))
			if got, err := dev.MTU(); err != nil || got != mtu {
				t.Errorf("MTU after open = %d, %v", got, err)
			}

			if err := n.Configure(name, local, peer, host, mtu); err != nil {
				t.Fatalf("Configure: %v (cause %v)", err, port.Cause(err))
			}
			wantRootConfigured(t, name, mtu)
			if got, err := dev.MTU(); err != nil || got != mtu {
				t.Errorf("MTU = %d, %v", got, err)
			}
			compare(t, "after Configure", before, capture(t, name))
			if err := n.Configure(name, local, peer, host, mtu); err != nil {
				t.Fatalf("second Configure: %v", err)
			}
			wantRootConfigured(t, name, mtu)

			if err := n.Reset(name); err != nil {
				t.Fatalf("Reset: %v (cause %v)", err, port.Cause(err))
			}
			s := readNet(t)
			if i := s.ifaces[name]; i == nil || len(i.inet) != 0 {
				t.Errorf("%s after Reset: %+v", name, i)
			}
			for _, r := range s.routes {
				if r.dest == host {
					t.Errorf("route left after Reset: %+v", r)
				}
			}
			if err := dev.Close(); err != nil {
				t.Fatal(err)
			}
			closed = true
			waitGone(t, name, 5*time.Second)
			compare(t, "after Close", before, capture(t, ""))
			if err := n.Reset(name); err != nil {
				t.Errorf("Reset after Close: %v", err)
			}
		})
	}
}

func must[T any](v T, _ error) T { return v }

// rootOpen opens a device and closes it at the end of the test, after a
// Reset.
func rootOpen(t *testing.T, n *Net, mtu int) (tun.Device, string) {
	t.Helper()
	dev, err := n.OpenTUN(mtu)
	if err != nil {
		t.Fatal(err)
	}
	name, err := dev.Name()
	if err != nil {
		_ = dev.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = n.Reset(name)
		_ = dev.Close()
	})
	t.Logf("opened %s", name)
	return dev, name
}

// TestRootMTUChange opens with one MTU and configures another.
func TestRootMTUChange(t *testing.T) {
	needRoot(t)
	preflight(t)
	n := New(execRunner{})
	dev, name := rootOpen(t, n, 1280)
	if err := n.Configure(name, local, peer, host, 1420); err != nil {
		t.Fatalf("Configure: %v (cause %v)", err, port.Cause(err))
	}
	wantRootConfigured(t, name, 1420)
	if got, err := dev.MTU(); err != nil || got != 1420 {
		t.Errorf("MTU = %d, %v", got, err)
	}
	if err := n.Reset(name); err != nil {
		t.Fatalf("Reset: %v (cause %v)", err, port.Cause(err))
	}
}

// TestRootExplicitRoute removes the route that the kernel made for the
// address, so that Configure has to add it and Reset to delete it.
func TestRootExplicitRoute(t *testing.T) {
	needRoot(t)
	preflight(t)
	n := New(execRunner{})
	_, name := rootOpen(t, n, 1280)
	if err := n.Configure(name, local, peer, host, 1280); err != nil {
		t.Fatalf("Configure: %v (cause %v)", err, port.Cause(err))
	}
	output(t, routePath, "-n", "delete", "-host", peer.String(), "-interface", name)
	if c := readNet(t).hostRoutes(name, peer); c != 0 {
		t.Fatalf("%d host routes to %v via %s after deleting the kernel's", c, peer, name)
	}
	if err := n.Configure(name, local, peer, host, 1280); err != nil {
		t.Fatalf("second Configure: %v (cause %v)", err, port.Cause(err))
	}
	wantRootConfigured(t, name, 1280)
	r := n.lookup(name)
	r.lock()
	explicit := r.explicit
	r.unlock()
	if !explicit {
		t.Fatal("the route is not recorded as explicit")
	}
	if err := n.Reset(name); err != nil {
		t.Fatalf("Reset: %v (cause %v)", err, port.Cause(err))
	}
	s := readNet(t)
	if i := s.ifaces[name]; i == nil || len(i.inet) != 0 {
		t.Errorf("%s after Reset: %+v", name, i)
	}
	for _, rt := range s.routes {
		if rt.dest == host {
			t.Errorf("route left after Reset: %+v", rt)
		}
	}
}

// TestRootKilledHolder has a child process hold a configured device and
// kills it without a Reset; the interface and its route must go away.
func TestRootKilledHolder(t *testing.T) {
	needRoot(t)
	preflight(t)
	before := capture(t, "")
	cmd := exec.Command(os.Args[0], "-test.run=^TestRootHelperProcess$", "-test.timeout=5m")
	cmd.Env = []string{rootTestsEnv + "=1", rootHelperEnv + "=1"}
	cmd.Stderr = os.Stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()

	lines := make(chan string, 1)
	go func() {
		sc := bufio.NewScanner(stdout)
		for sc.Scan() {
			if l := sc.Text(); strings.HasPrefix(l, "holding ") {
				lines <- strings.TrimPrefix(l, "holding ")
				return
			}
		}
		close(lines)
	}()
	var name string
	select {
	case l, ok := <-lines:
		if !ok || !validName(l) {
			t.Fatalf("the child did not report an interface: %q", l)
		}
		name = l
	case <-time.After(60 * time.Second):
		t.Fatal("the child did not report an interface in time")
	}
	t.Logf("the child holds %s", name)
	wantRootConfigured(t, name, 1280)

	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = cmd.Wait()
	waitGone(t, name, 10*time.Second)
	compare(t, "after the kill", before, capture(t, ""))
}

// TestRootHelperProcess is the child of TestRootKilledHolder.
func TestRootHelperProcess(t *testing.T) {
	if os.Getenv(rootHelperEnv) != "1" {
		t.Skip("runs as the child of TestRootKilledHolder")
	}
	needRoot(t)
	n := New(execRunner{})
	dev, err := n.OpenTUN(1280)
	if err != nil {
		t.Fatal(err)
	}
	name, err := dev.Name()
	if err != nil {
		t.Fatal(err)
	}
	if err := n.Configure(name, local, peer, host, 1280); err != nil {
		t.Fatal(err)
	}
	fmt.Printf("holding %s\n", name)
	time.Sleep(time.Hour) // until killed
}
