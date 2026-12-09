package install

import (
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"strings"

	"github.com/blue126/remotecc-client/internal/core/bundle"
	"github.com/blue126/remotecc-client/internal/core/codes"
	"github.com/blue126/remotecc-client/internal/core/paths"
	"github.com/blue126/remotecc-client/internal/port"
)

// maxLegacyFile is the largest legacy manifest.json or wg-quick
// configuration that is read, the limit of a file of a device bundle.
const maxLegacyFile = 64 << 10

// checkLegacy is step 10. When a tunnel of the bundle's tunnel name runs,
// it must be the tunnel the bootstrap script set up for this device: its
// own public key, its peer, its allowed IPs and its address must be those
// of the manifest.json in the legacy state directory of the device, whose
// device_id must be the bundle's. Only then is that directory read, as the
// employee; with no such tunnel running, whatever it holds does not matter.
// A tunnel that cannot be confirmed is TUNNEL_CONFLICT.
//
// A confirmed tunnel is taken down by the migration, so it must be one that
// can be brought back should the migration fail: its wg-quick configuration
// in the legacy state directory must hold exactly what the bootstrap script
// writes, with the keys, the address and the allowed IPs just confirmed
// (else TUNNEL_CONFLICT), and the programs that stop and restore it must be
// there (else INTERNAL_ERROR). The tunnel, its configuration and the
// programs are kept in the plan. It changes nothing.
func (p *plan) checkLegacy(deps Deps) *Result {
	name := p.bundle.Root.TunnelName
	info, found, err := deps.Legacy.Find(name)
	if err != nil {
		return p.fail(codes.InternalError, fmt.Sprintf("cannot look for a running tunnel %s: %v", name, err))
	}
	if !found {
		return nil
	}
	conflict := func(why string) *Result {
		return p.fail(codes.TunnelConflict, fmt.Sprintf("the running tunnel %s on %s cannot be confirmed as this device's: %s", name, info.Interface, why))
	}
	m, res := p.readLegacyManifest(conflict)
	if res != nil {
		return res
	}
	var differ []string
	if m.DeviceID != p.bundle.DeviceID {
		differ = append(differ, "device_id")
	}
	if info.PublicKey != m.PublicKey {
		differ = append(differ, "interface public key")
	}
	if info.PeerPublicKey != m.PeerPublicKey {
		differ = append(differ, "peer public key")
	}
	if !samePrefixes(info.AllowedIPs, netip.PrefixFrom(m.Gateway, 32)) {
		differ = append(differ, "allowed IPs")
	}
	if !samePrefixes(info.Addresses, m.Address) {
		differ = append(differ, "interface address")
	}
	if len(differ) > 0 {
		return conflict("its " + strings.Join(differ, ", ") + " differ from the legacy manifest.json of " + p.bundle.DeviceID)
	}
	conf, res := p.readLegacyConf(info, m, conflict)
	if res != nil {
		return res
	}
	tools, err := deps.Legacy.Restorable(p.user.UID)
	if err != nil {
		conf.Clear()
		return p.fail(codes.InternalError, "the legacy tunnel could not be restored should the migration fail, so nothing was changed: "+err.Error())
	}
	p.legacy, p.legacyConf, p.legacyTools = &info, &conf, tools
	p.logLines = append(p.logLines, fmt.Sprintf("legacy tunnel %s on %s is this device's and can be restored; it is stopped once the install directory is prepared", name, info.Interface))
	return nil
}

// readLegacyConf reads, as the employee, the wg-quick configuration of the
// confirmed tunnel info from the legacy state directory, checks it like the
// legacy manifest.json, parses it strictly and compares it with what was
// confirmed: the public key of its private key, its peer, its address and
// its allowed IPs. What is missing, does not qualify or differs is a
// conflict; what cannot be read is INTERNAL_ERROR. The bytes read are
// cleared; the private key stays only in the returned configuration.
func (p *plan) readLegacyConf(info port.LegacyInfo, m bundle.LegacyManifest, conflict func(string) *Result) (port.LegacyConf, *Result) {
	var none port.LegacyConf
	file, err := paths.LegacyConf(p.user.Home, p.bundle.DeviceID, p.bundle.Root.TunnelName)
	if err != nil {
		return none, conflict(fmt.Sprintf("no wg-quick configuration of %s below %q: %v", p.bundle.DeviceID, p.user.Home, err))
	}
	if res := p.inspectLegacy(file, false, conflict); res != nil {
		return none, res
	}
	raw, res := p.readLegacyFile(file, conflict)
	defer clear(raw)
	if res != nil {
		return none, res
	}
	c, err := bundle.ParseLegacyConf(raw)
	if err != nil {
		return none, conflict(file + " is not as the bootstrap script wrote it: " + err.Error())
	}
	var differ []string
	if c.PublicKey != info.PublicKey || c.PublicKey != m.PublicKey {
		differ = append(differ, "private key")
	}
	if c.PeerPublicKey != info.PeerPublicKey || c.PeerPublicKey != m.PeerPublicKey {
		differ = append(differ, "peer public key")
	}
	if c.Address != m.Address {
		differ = append(differ, "address")
	}
	if c.AllowedIPs != netip.PrefixFrom(m.Gateway, 32) {
		differ = append(differ, "allowed IPs")
	}
	if len(differ) > 0 {
		return none, conflict("the " + strings.Join(differ, ", ") + " of " + file + " differ from the running tunnel")
	}
	key := c.PrivateKey.Reveal()
	defer clear(key)
	return port.LegacyConf{
		PrivateKey:          port.NewSecret(key),
		Address:             c.Address,
		PeerPublicKey:       c.PeerPublicKey,
		Endpoint:            c.Endpoint,
		AllowedIPs:          c.AllowedIPs,
		PersistentKeepalive: c.PersistentKeepalive,
	}, nil
}

// samePrefixes reports whether got is want and nothing else.
func samePrefixes(got []netip.Prefix, want netip.Prefix) bool {
	return len(got) == 1 && got[0] == want
}

// readLegacyManifest reads, as the employee, the legacy manifest.json of
// the device. The legacy state root and the device directory must be
// directories, and the marker of the bootstrap script and manifest.json
// plain files, all owned by the employee and none of them a symbolic link
// or below one. What is missing or does not qualify is a conflict, since
// the tunnel cannot be confirmed; what cannot be read is INTERNAL_ERROR.
func (p *plan) readLegacyManifest(conflict func(string) *Result) (bundle.LegacyManifest, *Result) {
	var none bundle.LegacyManifest
	home, id := p.user.Home, p.bundle.DeviceID
	root, err := paths.LegacyStateRoot(home)
	if err != nil {
		return none, conflict(fmt.Sprintf("no legacy state directory below %q: %v", home, err))
	}
	marker, err1 := paths.LegacyMarker(home)
	dir, err2 := paths.LegacyDeviceDir(home, id)
	manifest, err3 := paths.LegacyManifest(home, id)
	if err := errors.Join(err1, err2, err3); err != nil {
		return none, conflict(fmt.Sprintf("no legacy state directory of %s below %q: %v", id, home, err))
	}
	for _, f := range []struct {
		path string
		dir  bool
	}{{root, true}, {marker, false}, {dir, true}, {manifest, false}} {
		if res := p.inspectLegacy(f.path, f.dir, conflict); res != nil {
			return none, res
		}
	}
	raw, res := p.readLegacyFile(manifest, conflict)
	if res != nil {
		return none, res
	}
	m, err := bundle.ParseLegacyManifest(raw)
	if err != nil {
		return none, conflict(manifest + ": " + err.Error())
	}
	return m, nil
}

// inspectLegacy describes path of the legacy state directory as the
// employee: it must be a directory (dir) or a plain file of at most
// maxLegacyFile bytes, owned by the employee, and neither a symbolic link
// nor below one. What is missing or does not qualify is a conflict; what
// cannot be described is INTERNAL_ERROR.
func (p *plan) inspectLegacy(path string, dir bool, conflict func(string) *Result) *Result {
	st, err := p.ufs.Inspect(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return conflict(path + " does not exist")
	case errors.Is(err, port.ErrSymlink):
		return conflict(path + " is or passes through a symbolic link")
	case err != nil:
		return p.fail(codes.InternalError, fmt.Sprintf("cannot describe %s as %s: %v", path, p.user.Name, err))
	case dir && !st.Mode.IsDir():
		return conflict(path + " is not a directory")
	case !dir && !st.Mode.IsRegular():
		return conflict(path + " is not a plain file")
	case st.UID != p.user.UID:
		return conflict(fmt.Sprintf("%s is owned by uid %d, not by %s (uid %d)", path, st.UID, p.user.Name, p.user.UID))
	case !dir && st.Size > maxLegacyFile:
		return conflict(path + " is too large")
	}
	return nil
}

// readLegacyFile reads path, a plain file of the legacy state directory
// that inspectLegacy passed, as the employee, refusing more than
// maxLegacyFile bytes.
func (p *plan) readLegacyFile(path string, conflict func(string) *Result) ([]byte, *Result) {
	raw, err := p.ufs.ReadFile(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, conflict(path + " does not exist")
	case errors.Is(err, port.ErrSymlink):
		return nil, conflict(path + " is or passes through a symbolic link")
	case err != nil:
		return nil, p.fail(codes.InternalError, fmt.Sprintf("cannot read %s as %s: %v", path, p.user.Name, err))
	case len(raw) > maxLegacyFile:
		clear(raw)
		return nil, conflict(path + " is too large")
	}
	return raw, nil
}

// checkRoutes is step 11: no interface but a confirmed legacy tunnel may
// hold the workspace or the device address, as its own address or that of
// the other end, or carry a host route to the workspace address. It returns the code
// and the detail of a failure, or "" when there is none; it changes
// nothing, and never touches the interface it finds.
func (p *plan) checkRoutes(deps Deps) (codes.Code, string) {
	gw, dev := p.bundle.Root.Gateway, p.bundle.Root.DeviceAddress.Addr()
	var exclude []string
	if p.legacy != nil {
		exclude = []string{p.legacy.Interface}
	}
	held, err := deps.Legacy.Occupants(gw, dev, exclude)
	if err != nil {
		return codes.InternalError, fmt.Sprintf("cannot read which interfaces hold the workspace address %s and the device address %s: %v", gw, dev, err)
	}
	if len(held) == 0 {
		return "", ""
	}
	return codes.RouteConflict, fmt.Sprintf("the workspace address %s or the device address %s is held by %s, not by a tunnel of this device; it was not changed",
		gw, dev, strings.Join(held, ", "))
}
