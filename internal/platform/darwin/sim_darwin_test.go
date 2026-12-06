package darwin

import (
	"context"
	"fmt"
	"net/netip"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/blue126/remotecc-client/internal/port"
)

// sim plays the kernel and the three tools for a fake port.ProcRunner. Its
// rules follow XNU as far as Configure and Reset depend on them: a
// point-to-point address makes a host route to the other end unless the
// same unscoped route exists, removing the address removes the route it
// made, and an interface that goes away takes its addresses and routes
// with it.
type sim struct {
	mu     sync.Mutex
	order  []string // interface names in listing order
	ifaces map[string]*simIface
	routes []simRoute
	// calls has every command, as the base name of the tool and its
	// arguments.
	calls []string
	// badEnv records commands that did not get exactly toolEnv.
	badEnv []string
	// noDerived makes addresses that do not add a route.
	noDerived bool
	// keepDerived leaves the route of an address when the address goes.
	keepDerived bool
	// hook, when set, sees every command first. It returns handled true to
	// answer in place of the simulation; apply runs the simulation.
	hook func(ctx context.Context, argv string, apply func() port.Result) (res port.Result, err error, handled bool)
}

type simIface struct {
	up   bool
	mtu  int
	inet []inetAddr
}

type simRoute struct {
	dest, gateway, flags, netif string
	// from is the address whose route this is, or invalid.
	from netip.Addr
}

func newSim() *sim {
	s := &sim{ifaces: map[string]*simIface{}}
	s.addIface("lo0", true, 16384, inetAddr{local: netip.MustParseAddr("127.0.0.1"), mask: 0xff000000})
	s.addIface("en0", true, 1500, inetAddr{local: netip.MustParseAddr("198.51.100.10"), mask: 0xffffff00})
	s.addIface("utun0", true, 1380)
	s.routes = []simRoute{
		{dest: "default", gateway: "198.51.100.1", flags: "UGScg", netif: "en0"},
		{dest: "127", gateway: "127.0.0.1", flags: "UCS", netif: "lo0"},
		{dest: "127.0.0.1", gateway: "127.0.0.1", flags: "UH", netif: "lo0"},
		{dest: "198.51.100", gateway: "link#6", flags: "UCS", netif: "en0"},
		{dest: "198.51.100.1/32", gateway: "link#6", flags: "UCS", netif: "en0"},
		{dest: "198.51.100.1", gateway: "0:11:22:33:44:55", flags: "UHLWIir", netif: "en0"},
		{dest: "224.0.0/4", gateway: "link#6", flags: "UmCS", netif: "en0"},
		{dest: "255.255.255.255/32", gateway: "link#6", flags: "UCS", netif: "en0"},
	}
	return s
}

func (s *sim) addIface(name string, up bool, mtu int, inet ...inetAddr) {
	s.order = append(s.order, name)
	s.ifaces[name] = &simIface{up: up, mtu: mtu, inet: inet}
}

// removeIface takes name away with its routes, as when its device closes.
func (s *sim) removeIface(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.ifaces, name)
	s.order = slices.DeleteFunc(s.order, func(n string) bool { return n == name })
	s.routes = slices.DeleteFunc(s.routes, func(r simRoute) bool { return r.netif == name })
}

// do changes the state under the lock.
func (s *sim) do(f func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f()
}

func (s *sim) callList() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.calls)
}

// run is the Handler of a fake.ProcRunner.
func (s *sim) run(ctx context.Context, cmd port.Cmd) (port.Result, error) {
	argv := strings.Join(append([]string{path.Base(cmd.Path)}, cmd.Args...), " ")
	s.mu.Lock()
	s.calls = append(s.calls, argv)
	if cmd.InheritEnv || !slices.Equal(cmd.Env, toolEnv) {
		s.badEnv = append(s.badEnv, argv)
	}
	hook := s.hook
	s.mu.Unlock()
	apply := func() port.Result {
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.exec(cmd)
	}
	if hook != nil {
		if res, err, ok := hook(ctx, argv, apply); ok {
			return res, err
		}
	}
	return apply(), nil
}

func failed(msg string) port.Result {
	return port.Result{ExitCode: 1, Stderr: []byte(msg + "\n")}
}

// exec runs a command on the state. The caller holds s.mu.
func (s *sim) exec(cmd port.Cmd) port.Result {
	a := cmd.Args
	switch {
	case cmd.Path == ifconfigPath && slices.Equal(a, []string{"-a"}):
		return port.Result{Stdout: s.ifconfig()}
	case cmd.Path == netstatPath && slices.Equal(a, []string{"-rn", "-f", "inet"}):
		return port.Result{Stdout: s.netstat()}
	case cmd.Path == ifconfigPath && len(a) >= 2:
		i := s.ifaces[a[0]]
		if i == nil {
			return failed("ifconfig: interface " + a[0] + " does not exist")
		}
		switch {
		case len(a) == 7 && a[1] == "inet" && a[4] == "netmask" && a[5] == "255.255.255.255" && a[6] == "up":
			local, peer := netip.MustParseAddr(a[2]), netip.MustParseAddr(a[3])
			if len(i.inet) > 0 {
				s.unaddress(a[0], i, i.inet[0].local)
			}
			i.inet = append([]inetAddr{{local: local, dest: peer, mask: hostMask}}, i.inet...)
			i.up = true
			if !s.noDerived && s.unscoped(peer.String()) < 0 {
				s.routes = append(s.routes, simRoute{dest: peer.String(), gateway: local.String(), flags: "UH", netif: a[0], from: local})
			}
		case len(a) == 2 && a[1] == "up":
			i.up = true
		case len(a) == 3 && a[1] == "mtu":
			mtu, err := strconv.Atoi(a[2])
			if err != nil {
				return failed("ifconfig: bad mtu")
			}
			i.mtu = mtu
		case len(a) == 4 && a[1] == "inet" && a[3] == "-alias":
			local := netip.MustParseAddr(a[2])
			if !s.unaddress(a[0], i, local) {
				return failed("ifconfig: ioctl (SIOCDIFADDR): Can't assign requested address")
			}
		default:
			return failed("ifconfig: unknown arguments")
		}
		return port.Result{}
	case cmd.Path == routePath && len(a) == 6 && a[0] == "-n" && a[2] == "-host" && a[4] == "-interface":
		switch a[1] {
		case "add":
			if s.unscoped(a[3]) >= 0 {
				return failed("route: writing to routing socket: File exists")
			}
			s.routes = append(s.routes, simRoute{dest: a[3], gateway: a[5], flags: "UHS", netif: a[5]})
			return port.Result{Stdout: []byte("add host " + a[3] + ": gateway " + a[5] + "\n")}
		case "delete":
			k := s.unscoped(a[3])
			if k < 0 {
				return failed("route: writing to routing socket: not in table")
			}
			s.routes = slices.Delete(s.routes, k, k+1)
			return port.Result{Stdout: []byte("delete host " + a[3] + ": gateway " + a[5] + "\n")}
		}
	}
	return failed("unknown command")
}

// unaddress removes local from i and the route it made.
func (s *sim) unaddress(name string, i *simIface, local netip.Addr) bool {
	k := slices.IndexFunc(i.inet, func(a inetAddr) bool { return a.local == local })
	if k < 0 {
		return false
	}
	i.inet = slices.Delete(i.inet, k, k+1)
	if !s.keepDerived {
		s.routes = slices.DeleteFunc(s.routes, func(r simRoute) bool { return r.netif == name && r.from == local })
	}
	return true
}

// unscoped returns the index of the unscoped host route to dest, or -1.
func (s *sim) unscoped(dest string) int {
	return slices.IndexFunc(s.routes, func(r simRoute) bool {
		return r.dest == dest && strings.Contains(r.flags, "H") && !strings.Contains(r.flags, "I")
	})
}

func (s *sim) ifconfig() []byte {
	var b strings.Builder
	for _, name := range s.order {
		i := s.ifaces[name]
		flags := []string{"POINTOPOINT", "RUNNING", "MULTICAST"}
		hex := 0x8051
		if i.up {
			flags = append([]string{"UP"}, flags...)
		} else {
			hex = 0x8050
		}
		fmt.Fprintf(&b, "%s: flags=%x<%s> mtu %d\n", name, hex, strings.Join(flags, ","), i.mtu)
		fmt.Fprintf(&b, "\toptions=6460<TSO4,TSO6,CHANNEL_IO,PARTIAL_CSUM,ZEROINVERT_CSUM>\n")
		for _, a := range i.inet {
			if a.dest.IsValid() {
				fmt.Fprintf(&b, "\tinet %s --> %s netmask 0x%08x\n", a.local, a.dest, a.mask)
			} else {
				fmt.Fprintf(&b, "\tinet %s netmask 0x%08x\n", a.local, a.mask)
			}
		}
		fmt.Fprintf(&b, "\tinet6 fe80::1%%%s prefixlen 64 scopeid 0x1\n", name)
	}
	return []byte(b.String())
}

func (s *sim) netstat() []byte {
	var b strings.Builder
	b.WriteString("Routing tables\n\nInternet:\n")
	fmt.Fprintf(&b, "%-18s %-18s %-10s %8s %s\n", "Destination", "Gateway", "Flags", "Netif", "Expire")
	for _, r := range s.routes {
		fmt.Fprintf(&b, "%-18s %-18s %-10s %8s\n", r.dest, r.gateway, r.flags, r.netif)
	}
	return []byte(b.String())
}
