package daemon

import (
	"context"
	"encoding/base64"
	"errors"
	"net/netip"
	"slices"

	"github.com/blue126/remotecc-client/internal/core/bundle"
	"github.com/blue126/remotecc-client/internal/core/codes"
	"github.com/blue126/remotecc-client/internal/core/state"
	"github.com/blue126/remotecc-client/internal/core/tunnel"
)

// outcome is the result of an attempt: a tunnel, or a fault.
type outcome struct {
	link   link
	device deviceInfo
	route  string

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

// plan is what a tunnel is made from, as far as the files give it.
type plan struct {
	cfg    tunnel.Config // without Endpoint and Bind
	host   string
	device deviceInfo
	route  string
}

// deviceInfo is what the status tells of a device.
type deviceInfo struct {
	id, vmHostname, leaf, desktopURL string
}

func infoOf(dev state.Device) deviceInfo {
	return deviceInfo{id: dev.DeviceID, vmHostname: dev.VMHostname, leaf: dev.TLSCertificateSHA256, desktopURL: dev.DesktopURL}
}

// build makes a tunnel. It opens no interface while something is left to
// clean up, nor after g has ended. The code of a failure depends on the step
// that failed alone.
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
	addr, bad := c.address(g.ctx, p)
	if bad.code != "" {
		return outcome{fault: bad}
	}
	p.cfg.Endpoint = netip.AddrPortFrom(addr, bundle.WireGuardPort)
	if g.ctx.Err() != nil {
		return outcome{fault: unwanted}
	}
	dev, err := c.deps.OpenTUN(p.cfg.EffectiveMTU())
	if err != nil {
		return outcome{fault: fault{codes.TunnelDown, reasonOpen, causeOf(err)}}
	}
	p.cfg.Event = c.log.wireGuard
	if c.deps.Bind != nil {
		p.cfg.Bind = c.deps.Bind()
	}
	l, err := c.upFunc(p.cfg, dev, c.deps.NetConfig, c.deps.Clock) // takes over dev and the bind
	if err != nil {
		stage, left := splitUp(err)
		code := codes.TunnelDown
		if errors.Is(err, tunnel.ErrConfig) {
			code = codes.InternalError
		}
		return outcome{fault: fault{code, upReason(stage), causeOf(stage)}, left: left}
	}
	return outcome{link: l, device: p.device, route: p.route}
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
	c.update(func() { c.autoCheck, c.stateDir = st.AutoCheck, st.EmployeeStateDir })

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
	e := endpoint(dev, st.Route)
	return plan{
		cfg: tunnel.Config{
			WGKeyFile:     secret,
			HubPublicKey:  [32]byte(hub),
			Gateway:       gateway,
			DeviceAddress: local.Addr(),
			MTU:           dev.MTU,
		},
		host:   e.Host,
		device: infoOf(dev),
		route:  e.Name,
	}, fault{}
}

// endpoint returns the endpoint called route, or the first one.
func endpoint(dev state.Device, route string) bundle.Endpoint {
	i := slices.IndexFunc(dev.Endpoints, func(e bundle.Endpoint) bool { return e.Name == route })
	return dev.Endpoints[max(i, 0)]
}

// address returns the address of the Hub. The fault has no code when there
// is none.
func (c *controller) address(ctx context.Context, p plan) (netip.Addr, fault) {
	inner := func(a netip.Addr) bool { return a == p.cfg.Gateway || a == p.cfg.DeviceAddress }
	if a, err := netip.ParseAddr(p.host); err == nil && a.Is4() {
		if inner(a) {
			return netip.Addr{}, fault{code: codes.InternalError, reason: reasonInside}
		}
		return a, fault{}
	}
	list, bad := c.resolve(ctx, p.host)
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

// resolve resolves host, until ctx is done or the time is up. A result that
// comes later does not count.
func (c *controller) resolve(ctx context.Context, host string) ([]netip.Addr, fault) {
	limited, cancel := context.WithCancel(ctx)
	defer cancel()
	timer := c.deps.Clock.NewTimer(resolveTimeout)
	c.tasks.Go(func() {
		select {
		case <-timer.C():
			cancel()
		case <-limited.Done():
			timer.Stop()
		}
	})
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
