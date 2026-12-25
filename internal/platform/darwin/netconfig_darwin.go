package darwin

import (
	"context"
	"net/netip"
	"slices"
	"strconv"

	"github.com/blue126/remotecc-client/internal/port"
)

// The system tools, by absolute path.
const (
	ifconfigPath = "/sbin/ifconfig"
	routePath    = "/sbin/route"
	netstatPath  = "/usr/sbin/netstat"
)

// hostMask is the netmask of a point-to-point address.
const hostMask = 0xffffffff

// tool runs a system tool for the step kind, as runTool does.
func (n *Net) tool(ctx context.Context, kind error, path string, args ...string) ([]byte, error) {
	return runTool(ctx, n.run, kind, path, args...)
}

// read lists the interfaces and the IPv4 routing table.
func (n *Net) read(ctx context.Context) (*snapshot, error) { return readSnapshot(ctx, n.run) }

// readSnapshot lists the interfaces and the IPv4 routing table with run.
// Every failure is ErrRead.
func readSnapshot(ctx context.Context, run port.ProcRunner) (*snapshot, error) {
	out, err := runTool(ctx, run, ErrRead, ifconfigPath, "-a")
	if err != nil {
		return nil, err
	}
	ifaces, err := parseIfconfig(out)
	if err != nil {
		return nil, fail(ErrRead, nil)
	}
	out, err = runTool(ctx, run, ErrRead, netstatPath, "-rn", "-f", "inet")
	if err != nil {
		return nil, err
	}
	routes, err := parseNetstat(out)
	if err != nil {
		return nil, fail(ErrRead, nil)
	}
	return &snapshot{ifaces: ifaces, routes: routes}, nil
}

// occupants returns the names of the interfaces, other than those in
// exclude, that have gateway or device as their local address or as the
// address of the other end, or through which a route to gateway/32 goes, of
// any scope: what Configure of the daemon (inspect) counts as a conflict.
// Routes to device do not count. They are sorted and appear once.
func (s *snapshot) occupants(gateway, device netip.Addr, exclude []string) []string {
	found := map[string]bool{}
	for name, i := range s.ifaces {
		for _, a := range i.inet {
			if a.local == gateway || a.dest == gateway || a.local == device || a.dest == device {
				found[name] = true
			}
		}
	}
	for _, r := range s.routes {
		if r.dest == netip.PrefixFrom(gateway, 32) {
			found[r.netif] = true
		}
	}
	out := make([]string, 0, len(found))
	for name := range found {
		if !slices.Contains(exclude, name) {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}

// hostRoutes counts the host routes to peer via ifname, of any scope.
func (s *snapshot) hostRoutes(ifname string, peer netip.Addr) int {
	n := 0
	for _, r := range s.routes {
		if r.host && r.netif == ifname && r.dest == netip.PrefixFrom(peer, 32) {
			n++
		}
	}
	return n
}

// state is how a snapshot compares with what Configure wants.
type state struct {
	// conflict: another interface has local or peer as an address, or
	// there is a route to peer/32 via another interface.
	conflict bool
	// foreign: ifname has an IPv4 address other than the one wanted.
	foreign bool
	addr    bool // ifname has the address wanted
	up      bool
	mtu     bool
	routes  int // host routes to peer via ifname
}

func (st state) done() bool {
	return !st.conflict && !st.foreign && st.addr && st.up && st.mtu && st.routes == 1
}

// inspect compares s with the configuration wanted for ifname, which s must
// list.
func (s *snapshot) inspect(ifname string, local, peer netip.Addr, mtu int) state {
	own := s.ifaces[ifname]
	want := inetAddr{local: local, dest: peer, mask: hostMask}
	st := state{up: own.up, mtu: own.mtu == mtu, routes: s.hostRoutes(ifname, peer)}
	for _, a := range own.inet {
		if a == want {
			st.addr = true
		} else {
			st.foreign = true
		}
	}
	for name, i := range s.ifaces {
		if name == ifname {
			continue
		}
		for _, a := range i.inet {
			if a.local == local || a.local == peer || a.dest == local || a.dest == peer {
				st.conflict = true
			}
		}
	}
	for _, r := range s.routes {
		if r.netif != ifname && r.dest == netip.PrefixFrom(peer, 32) {
			st.conflict = true
		}
	}
	return st
}

// Configure gives ifname the point-to-point address local with peer at the
// other end, and the MTU, and makes sure that there is exactly one host
// route to peer via ifname: the one the kernel makes for the address, or
// else one that it adds itself. route must be peer/32. It touches no other
// interface, the default route or DNS.
//
// ifname has to be the interface of a device that this Net opened and that
// is still open. Configure writes nothing when the local address or the
// route to peer belongs to another interface. It records what it is about
// to change before the first write, and reads everything back after each
// one. Calling it again with the same arguments changes nothing.
//
// Each tool call has 5 s, the whole call 15 s.
func (n *Net) Configure(ifname string, local, peer netip.Addr, route netip.Prefix, mtu int) error {
	if !validName(ifname) || !local.Is4() || !peer.Is4() || local == peer ||
		route != netip.PrefixFrom(peer, 32) || mtu <= 0 || mtu > 65535 {
		return ErrInvalid
	}
	r := n.lookup(ifname)
	if r == nil {
		return ErrNotOpen
	}
	r.lock()
	defer r.unlock()
	if !r.open {
		return ErrNotOpen
	}
	if r.recorded() && (r.local != local || r.peer != peer) {
		return ErrReconfigure
	}
	ctx, cancel := context.WithTimeout(context.Background(), opTimeout)
	defer cancel()
	return n.configure(ctx, r, local, peer, mtu)
}

func (n *Net) configure(ctx context.Context, r *record, local, peer netip.Addr, mtu int) error {
	ifname := r.name
	inspect := func() (state, error) {
		s, err := n.read(ctx)
		if err != nil {
			return state{}, err
		}
		if s.ifaces[ifname] == nil {
			return state{}, fail(ErrMissing, nil)
		}
		return s.inspect(ifname, local, peer, mtu), nil
	}
	st, err := inspect()
	if err != nil {
		return err
	}
	if st.conflict {
		return ErrConflict
	}
	if st.foreign {
		return ErrOtherAddress
	}
	if st.routes > 1 {
		return ErrAddRoute
	}
	if st.done() {
		return nil
	}

	r.local, r.peer = local, peer
	// write runs a tool for the step kind and reads everything back; ok
	// says whether the result is what the step wanted.
	write := func(kind error, ok func(state) bool, path string, args ...string) error {
		if _, err := n.tool(ctx, kind, path, args...); err != nil {
			return err
		}
		if st, err = inspect(); err != nil {
			return err
		}
		if st.conflict {
			return fail(kind, ErrConflict) // it came meanwhile
		}
		if st.foreign || !ok(st) {
			return fail(kind, nil)
		}
		return nil
	}
	l, p := local.String(), peer.String()
	switch {
	case !st.addr:
		err = write(ErrSetAddress, func(st state) bool { return st.addr && st.up },
			ifconfigPath, ifname, "inet", l, p, "netmask", "255.255.255.255", "up")
	case !st.up:
		err = write(ErrSetAddress, func(st state) bool { return st.addr && st.up },
			ifconfigPath, ifname, "up")
	}
	if err != nil {
		return err
	}
	if !st.mtu {
		err = write(ErrSetMTU, func(st state) bool { return st.addr && st.up && st.mtu },
			ifconfigPath, ifname, "mtu", strconv.Itoa(mtu))
		if err != nil {
			return err
		}
	}
	switch {
	case st.routes == 0:
		r.explicit = true
		err = write(ErrAddRoute, func(st state) bool { return st.done() },
			routePath, "-n", "add", "-host", p, "-interface", ifname)
	case !st.done():
		err = fail(ErrAddRoute, nil)
	}
	return err
}

// Conflict reports whether an interface other than ifname has local or peer
// as an address, or a route to peer/32 of any scope. ifname may be empty.
// It only reads, and does not wait for a Configure or Reset. Each tool call
// has 5 s, the whole call 15 s.
func (n *Net) Conflict(ifname string, local, peer netip.Addr) (bool, error) {
	if ifname != "" && !validName(ifname) || !local.Is4() || !peer.Is4() || local == peer {
		return false, ErrInvalid
	}
	ctx, cancel := context.WithTimeout(context.Background(), opTimeout)
	defer cancel()
	s, err := n.read(ctx)
	if err != nil {
		return false, err
	}
	return len(s.occupants(peer, local, []string{ifname})) > 0, nil
}

// Reset undoes what Configure recorded for ifname, and succeeds once it has
// confirmed that it is gone. It succeeds at once when the interface does
// not exist, or when nothing was recorded for it.
//
// While the device is open, Reset removes the recorded local address, with
// which the kernel removes the route it made for it, and then removes the
// recorded explicit route if it is still there. It fails if a host route to
// the peer via the interface is left that it did not add itself. Once the device is closed
// it only reads: an interface of the same name may belong to someone else.
// It fails then if that interface has the recorded address or the explicit
// route. The record is cleared only after everything was confirmed; after a
// failure Reset can be called again.
//
// Each tool call has 5 s, the whole call 15 s.
func (n *Net) Reset(ifname string) error {
	r := n.lookup(ifname)
	if r == nil {
		return nil // nothing was ever written for it
	}
	r.lock()
	defer r.unlock()
	if r.recorded() {
		ctx, cancel := context.WithTimeout(context.Background(), opTimeout)
		defer cancel()
		if err := n.reset(ctx, r); err != nil {
			return err
		}
		r.clear()
	}
	n.forget(r)
	return nil
}

func (n *Net) reset(ctx context.Context, r *record) error {
	ifname := r.name
	s, err := n.read(ctx)
	if err != nil {
		return err
	}
	routeLeft := func() bool { return s.hostRoutes(ifname, r.peer) > 0 }
	own := s.ifaces[ifname]
	switch {
	case own == nil:
		return nil
	case !r.open:
		if own.hasLocal(r.local) || r.explicit && routeLeft() {
			return ErrLeft
		}
		return nil
	}
	if own.hasLocal(r.local) {
		if _, err := n.tool(ctx, ErrDeleteAddress, ifconfigPath, ifname, "inet", r.local.String(), "-alias"); err != nil {
			return err
		}
		if s, err = n.read(ctx); err != nil {
			return err
		}
		if own = s.ifaces[ifname]; own == nil {
			return nil
		}
		if own.hasLocal(r.local) {
			return fail(ErrDeleteAddress, nil)
		}
	}
	// No host route to peer via ifname may be left. Only one that Configure
	// added itself is deleted; one that the kernel made for the address
	// should have gone with it.
	if routeLeft() {
		if !r.explicit {
			return fail(ErrDeleteRoute, nil)
		}
		if _, err := n.tool(ctx, ErrDeleteRoute, routePath, "-n", "delete", "-host", r.peer.String(), "-interface", ifname); err != nil {
			return err
		}
		if s, err = n.read(ctx); err != nil {
			return err
		}
		if routeLeft() {
			return fail(ErrDeleteRoute, nil)
		}
	}
	return nil
}
