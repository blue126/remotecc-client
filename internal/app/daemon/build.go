package daemon

import (
	"context"
	"encoding/base64"
	"errors"
	"net/netip"
	"slices"
	"time"

	"github.com/blue126/remotecc-client/internal/core/bundle"
	"github.com/blue126/remotecc-client/internal/core/codes"
	"github.com/blue126/remotecc-client/internal/core/state"
	"github.com/blue126/remotecc-client/internal/core/tunnel"
	"github.com/blue126/remotecc-client/internal/port"
)

// outcome is the result of an attempt: a tunnel, or a fault.
type outcome struct {
	link   link
	device deviceInfo
	// endpoints are the routes of the device; gateway and local are the
	// inner addresses of the tunnel.
	endpoints      []bundle.Endpoint
	ifname         string
	gateway, local netip.Addr
	// route is the selected route, target what was dialled, and first the
	// handshake that the device started by itself.
	route  string
	target target
	first  *dial

	fault fault
	// left names an interface that still has to be reset, if not nil.
	left *tunnel.CleanupError
}

// fault is why an attempt gave no tunnel.
type fault struct {
	code codes.Code
	// reason is what the log says, along with cause. It is empty when nothing
	// went wrong but the attempt was not wanted any more.
	reason string
	cause  cause
}

// unwanted is the fault of an attempt whose generation has ended.
var unwanted = fault{code: codes.TunnelDown}

// occupied is the fault of an attempt that found the addresses of the tunnel
// in use by another interface.
var occupied = fault{code: codes.RouteConflict, reason: reasonConflict}

// plan is what a tunnel is made from, as far as the files give it.
type plan struct {
	cfg       tunnel.Config // without Endpoint and Bind
	device    deviceInfo
	route     bundle.Endpoint
	endpoints []bundle.Endpoint
}

// destination is where the packets of a tunnel go: the route, its host, and
// the address of the Hub that the host gave.
type destination struct {
	route, host string
	endpoint    netip.AddrPort
	// resolved is when the host was last looked up, or tried to be; zero
	// for a host that is an address.
	resolved time.Time
}

// literal reports whether host is an address, which is not looked up.
func literal(host string) bool {
	a, err := netip.ParseAddr(host)
	return err == nil && a.Is4()
}

// deviceInfo is what the status tells of a device.
type deviceInfo struct {
	id, vmHostname, leaf, desktopURL string
	// routes are the names of the endpoints, in the order of the device
	// file. The slice is never changed once made.
	routes []string
}

func infoOf(dev state.Device) deviceInfo {
	routes := make([]string, len(dev.Endpoints))
	for i, e := range dev.Endpoints {
		routes[i] = e.Name
	}
	return deviceInfo{id: dev.DeviceID, vmHostname: dev.VMHostname, leaf: dev.TLSCertificateSHA256, desktopURL: dev.DesktopURL, routes: routes}
}

// build makes a tunnel. It opens no interface while something is left to
// clean up or another interface occupies the addresses, nor after g has
// ended. The code of a failure depends on the step that failed alone.
func (c *controller) build(g *generation) outcome {
	if !c.cleanUp(g.ctx, false) {
		if g.ctx.Err() != nil {
			return outcome{fault: unwanted}
		}
		return outcome{fault: fault{code: codes.TunnelDown, reason: reasonPending}}
	}
	p, bad := c.plan()
	if bad.code != "" {
		return outcome{fault: bad}
	}
	// Before the lookups, which may take long or fail for the same reason, and
	// again after them.
	if c.occupied(g, p.cfg) {
		return outcome{fault: occupied}
	}
	t, bad := c.aimAt(g.ctx, p.endpoints, p.route, destination{}, p.cfg.Gateway, p.cfg.DeviceAddress)
	if bad.code != "" {
		return outcome{fault: bad}
	}
	p.cfg.Endpoint = t.dest.endpoint
	taken := c.occupied(g, p.cfg)
	switch {
	case g.ctx.Err() != nil:
		return outcome{fault: unwanted}
	case taken:
		return outcome{fault: occupied}
	}
	dev, err := c.deps.OpenTUN(p.cfg.EffectiveMTU())
	if err != nil {
		return outcome{fault: fault{codes.TunnelDown, reasonOpen, causeOf(err)}}
	}
	ifname, _ := dev.Name() // Up reports the error
	p.cfg.Event = c.log.wireGuard
	if c.deps.Bind != nil {
		p.cfg.Bind = c.deps.Bind()
	}
	from := c.deps.Clock.Now()
	l, err := c.upFunc(p.cfg, dev, c.deps.NetConfig, c.deps.Clock) // takes over dev and the bind
	if err != nil {
		stage, left := splitUp(err)
		code := codes.TunnelDown
		switch {
		case errors.Is(err, tunnel.ErrConfig):
			code = codes.InternalError
		case errors.Is(stage, tunnel.ErrConfigure) && errors.Is(stage, port.ErrRouteConflict):
			code = codes.RouteConflict // since the check
		}
		return outcome{fault: fault{code, upReason(stage), causeOf(stage)}, left: left}
	}
	// It started somewhere in upFunc, from no response. The time for it runs
	// from here: to configure the interface may have taken long.
	first := &dial{from: from, at: c.deps.Clock.Now(), sent: true}
	return outcome{
		link: l, device: p.device, endpoints: p.endpoints, ifname: ifname,
		gateway: p.cfg.Gateway, local: p.cfg.DeviceAddress, route: p.route.Name, target: t, first: first,
	}
}

// occupied reports whether another interface has the addresses of cfg, or a
// route to the gateway. When that cannot be read, the answer is that of the
// last check: a conflict goes on, and otherwise to configure the interface
// reads it again. If it is not so, the problem is over.
func (c *controller) occupied(g *generation, cfg tunnel.Config) bool {
	taken, err := c.deps.NetConfig.Conflict("", cfg.DeviceAddress, cfg.Gateway)
	c.update(func() {
		switch {
		case err != nil:
			taken = c.problem == codes.RouteConflict
		case !taken && g == c.gen:
			c.problem = ""
		}
	})
	return taken
}

// plan reads the files. The fault has no code when there is none.
func (c *controller) plan() (plan, fault) {
	refuse := func(reason string, err error) (plan, fault) {
		return plan{}, fault{codes.InternalError, reason, causeOf(err)}
	}
	dev, err := c.store.Device()
	c.update(func() {
		c.device = nil
		if err == nil {
			info := infoOf(dev)
			c.device = &info
		}
	})
	if err != nil {
		return refuse(fileReason("device", err), err)
	}
	st, err := c.store.State()
	if err != nil {
		return refuse(fileReason("state", err), err)
	}
	// autoCheck is not taken from here: the daemon is the only writer of it
	// at run time, and this read may be older than a set-auto-check.
	c.update(func() { c.stateDir = st.EmployeeStateDir })

	key, err := c.deps.FS.ReadFile(c.keyPath)
	secret := bundle.NewSecret(key)
	clear(key)
	if err != nil {
		return refuse(reasonKeyRead, err)
	}
	public, err := tunnel.PublicKey(secret)
	if err != nil {
		return refuse(reasonKeyInvalid, nil)
	}
	if base64.StdEncoding.EncodeToString(public[:]) != dev.ClientPublicKey {
		return refuse(reasonKeyMismatch, nil)
	}

	// The formats are those that core/state has checked.
	hub, errHub := base64.StdEncoding.DecodeString(dev.HubPublicKey)
	local, errLocal := netip.ParsePrefix(dev.DeviceAddress)
	gateway, errGateway := netip.ParseAddr(dev.Gateway)
	if errHub != nil || len(hub) != 32 || errLocal != nil || errGateway != nil {
		return refuse(reasonDevice, nil)
	}
	return plan{
		cfg: tunnel.Config{
			WGKeyFile:     secret,
			HubPublicKey:  [32]byte(hub),
			Gateway:       gateway,
			DeviceAddress: local.Addr(),
			MTU:           dev.MTU,
		},
		device:    infoOf(dev),
		route:     endpoint(dev, st.Route),
		endpoints: dev.Endpoints,
	}, fault{}
}

// endpoint returns the endpoint called route, or the first one.
func endpoint(dev state.Device, route string) bundle.Endpoint {
	e, ok := find(dev.Endpoints, route)
	if !ok {
		return dev.Endpoints[0]
	}
	return e
}

// find returns the endpoint called route, compared by equality alone.
func find(list []bundle.Endpoint, route string) (bundle.Endpoint, bool) {
	i := slices.IndexFunc(list, func(e bundle.Endpoint) bool { return e.Name == route })
	if i < 0 {
		return bundle.Endpoint{}, false
	}
	return list[i], true
}

// address returns the address of the Hub at host, for a tunnel to gateway
// from local. An address host is not looked up; a lookup may take as long as
// limit. The fault has no code when there is none.
func (c *controller) address(ctx context.Context, host string, gateway, local netip.Addr, limit time.Duration) (netip.Addr, fault) {
	inner := func(a netip.Addr) bool { return a == gateway || a == local }
	if literal(host) {
		a := netip.MustParseAddr(host)
		if inner(a) {
			return netip.Addr{}, fault{code: codes.InternalError, reason: reasonInside}
		}
		return a, fault{}
	}
	list, bad := c.resolve(ctx, host, limit)
	if bad.code != "" {
		return netip.Addr{}, bad
	}
	for _, a := range list {
		if a = a.Unmap(); a.Is4() && !inner(a) {
			return a, fault{}
		}
	}
	return netip.Addr{}, fault{code: codes.TunnelDown, reason: reasonNoAddress}
}

// within returns a context that ends with ctx, or once limit has passed.
func (c *controller) within(ctx context.Context, limit time.Duration) (context.Context, context.CancelFunc) {
	limited, cancel := context.WithCancel(ctx)
	timer := c.deps.Clock.NewTimer(limit)
	c.tasks.Go(func() {
		select {
		case <-timer.C():
			cancel()
		case <-limited.Done():
			timer.Stop()
		}
	})
	return limited, cancel
}

// resolve resolves host, until ctx is done or limit is over. A result that
// comes later does not count.
func (c *controller) resolve(ctx context.Context, host string, limit time.Duration) ([]netip.Addr, fault) {
	limited, cancel := c.within(ctx, limit)
	defer cancel()
	list, err := c.deps.Resolver.LookupIP(limited, host)
	switch {
	case ctx.Err() != nil:
		return nil, unwanted
	case limited.Err() != nil:
		return nil, fault{codes.TunnelDown, reasonResolve, dnsTimeout}
	case err != nil:
		return nil, fault{codes.TunnelDown, reasonResolve, resolveCause(err)}
	}
	return list, fault{}
}
