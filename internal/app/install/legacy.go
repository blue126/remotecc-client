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

// maxLegacyManifest is the largest legacy manifest.json that is read, the
// limit of a file of a device bundle.
const maxLegacyManifest = 64 << 10

// checkLegacy is step 10. When a tunnel of the bundle's tunnel name runs,
// it must be the tunnel the bootstrap script set up for this device: its
// own public key, its peer, its allowed IPs and its address must be those
// of the manifest.json in the legacy state directory of the device, whose
// device_id must be the bundle's. Only then is that directory read, as the
// employee; with no such tunnel running, whatever it holds does not matter.
// A tunnel that cannot be confirmed is TUNNEL_CONFLICT; one that is
// confirmed is kept in p.legacy for the migration (Story 3.2). It changes
// nothing.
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
	p.legacy = &info
	p.logLines = append(p.logLines, fmt.Sprintf("legacy tunnel %s on %s is this device's; it is not stopped yet", name, info.Interface))
	return nil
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
		st, err := p.ufs.Inspect(f.path)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			return none, conflict(f.path + " does not exist")
		case errors.Is(err, port.ErrSymlink):
			return none, conflict(f.path + " is or passes through a symbolic link")
		case err != nil:
			return none, p.fail(codes.InternalError, fmt.Sprintf("cannot describe %s as %s: %v", f.path, p.user.Name, err))
		case f.dir && !st.Mode.IsDir():
			return none, conflict(f.path + " is not a directory")
		case !f.dir && !st.Mode.IsRegular():
			return none, conflict(f.path + " is not a plain file")
		case st.UID != p.user.UID:
			return none, conflict(fmt.Sprintf("%s is owned by uid %d, not by %s (uid %d)", f.path, st.UID, p.user.Name, p.user.UID))
		case f.path == manifest && st.Size > maxLegacyManifest:
			return none, conflict(f.path + " is too large")
		}
	}
	raw, err := p.ufs.ReadFile(manifest)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return none, conflict(manifest + " does not exist")
	case errors.Is(err, port.ErrSymlink):
		return none, conflict(manifest + " is or passes through a symbolic link")
	case err != nil:
		return none, p.fail(codes.InternalError, fmt.Sprintf("cannot read %s as %s: %v", manifest, p.user.Name, err))
	case len(raw) > maxLegacyManifest:
		return none, conflict(manifest + " is too large")
	}
	m, err := bundle.ParseLegacyManifest(raw)
	if err != nil {
		return none, conflict(manifest + ": " + err.Error())
	}
	return m, nil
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
