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

// outcome is the result of an attempt: a tunnel, or a code.
type outcome struct {
	link            link
	deviceID, route string

	code codes.Code
	// leftover names an interface that still has to be reset, if not empty.
	leftover string
}

// plan is what a tunnel is made from, as far as the files give it.
type plan struct {
	cfg             tunnel.Config // without Endpoint and Bind
	host            string
	deviceID, route string
}

// build makes a tunnel. It opens no interface while something is left to
// clean up, nor after g has ended. The code of a failure depends on the step
// that failed alone.
func (c *controller) build(g *generation) outcome {
	if !c.cleanUp(g.ctx, false) {
		return outcome{code: codes.TunnelDown}
	}
	p, ok := c.plan()
	if !ok {
		return outcome{code: codes.InternalError}
	}
	addr, code := c.address(g.ctx, p)
	if code != codes.OK {
		return outcome{code: code}
	}
	p.cfg.Endpoint = netip.AddrPortFrom(addr, bundle.WireGuardPort)
	if g.ctx.Err() != nil {
		return outcome{code: codes.TunnelDown}
	}
	dev, err := c.deps.OpenTUN(p.cfg.EffectiveMTU())
	if err != nil {
		return outcome{code: codes.TunnelDown}
	}
	if c.deps.Bind != nil {
		p.cfg.Bind = c.deps.Bind()
	}
	l, err := c.upFunc(p.cfg, dev, c.deps.NetConfig, c.deps.Clock) // takes over dev and the bind
	if err != nil {
		o := outcome{code: codes.TunnelDown}
		if errors.Is(err, tunnel.ErrConfig) {
			o.code = codes.InternalError
		}
		var left *tunnel.CleanupError
		if errors.As(err, &left) {
			o.leftover = left.Interface
		}
		return o
	}
	return outcome{link: l, deviceID: p.deviceID, route: p.route}
}

// plan reads the files.
func (c *controller) plan() (plan, bool) {
	dev, err := c.store.Device()
	c.update(func() {
		c.deviceID = nil
		if err == nil {
			c.deviceID = &dev.DeviceID
		}
	})
	if err != nil {
		return plan{}, false
	}
	st, err := c.store.State()
	if err != nil {
		return plan{}, false
	}
	c.update(func() { c.autoCheck = st.AutoCheck })

	key, err := c.deps.FS.ReadFile(c.keyPath)
	secret := bundle.NewSecret(key)
	clear(key)
	if err != nil {
		return plan{}, false
	}
	public, err := tunnel.PublicKey(secret)
	if err != nil || base64.StdEncoding.EncodeToString(public[:]) != dev.ClientPublicKey {
		return plan{}, false
	}

	// The formats are those that core/state has checked.
	hub, errHub := base64.StdEncoding.DecodeString(dev.HubPublicKey)
	local, errLocal := netip.ParsePrefix(dev.DeviceAddress)
	gateway, errGateway := netip.ParseAddr(dev.Gateway)
	if errHub != nil || len(hub) != 32 || errLocal != nil || errGateway != nil {
		return plan{}, false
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
		host:     e.Host,
		deviceID: dev.DeviceID,
		route:    e.Name,
	}, true
}

// endpoint returns the endpoint called route, or the first one.
func endpoint(dev state.Device, route string) bundle.Endpoint {
	i := slices.IndexFunc(dev.Endpoints, func(e bundle.Endpoint) bool { return e.Name == route })
	return dev.Endpoints[max(i, 0)]
}

// address returns the address of the Hub, or a code other than OK.
func (c *controller) address(ctx context.Context, p plan) (netip.Addr, codes.Code) {
	inner := func(a netip.Addr) bool { return a == p.cfg.Gateway || a == p.cfg.DeviceAddress }
	if a, err := netip.ParseAddr(p.host); err == nil && a.Is4() {
		if inner(a) {
			return netip.Addr{}, codes.InternalError
		}
		return a, codes.OK
	}
	list, err := c.resolve(ctx, p.host)
	if err != nil {
		return netip.Addr{}, codes.TunnelDown
	}
	for _, a := range list {
		if a = a.Unmap(); a.Is4() && !inner(a) {
			return a, codes.OK
		}
	}
	return netip.Addr{}, codes.TunnelDown
}

// resolve resolves host, until ctx is done or the time is up. A result that
// comes later does not count.
func (c *controller) resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	timer := c.deps.Clock.NewTimer(resolveTimeout)
	c.tasks.Go(func() {
		select {
		case <-timer.C():
			cancel()
		case <-ctx.Done():
			timer.Stop()
		}
	})
	list, err := c.deps.Resolver.LookupIP(ctx, host)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return list, err
}
