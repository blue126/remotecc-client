package bundle

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
)

// ErrLegacyManifest reports a legacy manifest.json that cannot be used to
// confirm a legacy tunnel: not JSON, or a field it needs missing or
// malformed. Its text names the field, never a value from the file.
var ErrLegacyManifest = errors.New("legacy manifest")

// LegacyManifest is what install compares of the manifest.json that the
// bootstrap script kept in the legacy state directory of a device (schema
// v2). Only these fields are read; the rest of the file, whatever it holds,
// is ignored, since it is never installed from.
type LegacyManifest struct {
	DeviceID string
	// Gateway is ssh_gateway.
	Gateway netip.Addr
	// Address is wireguard_address, a /32.
	Address netip.Prefix
	// PublicKey is client_wireguard_public_key, the device's own key, in
	// canonical standard base64.
	PublicKey string
	// PeerPublicKey is wireguard_public_key, the Hub's key, in canonical
	// standard base64.
	PeerPublicKey string
}

var legacyDeviceID = regexp.MustCompile(`^[a-z][a-z0-9-]{0,27}$`)

// legacyManifestJSON holds the fields of a v2 manifest that are read.
type legacyManifestJSON struct {
	DeviceID                 *string `json:"device_id"`
	SSHGateway               *string `json:"ssh_gateway"`
	WireGuardAddress         *string `json:"wireguard_address"`
	WireGuardPublicKey       *string `json:"wireguard_public_key"`
	ClientWireGuardPublicKey *string `json:"client_wireguard_public_key"`
}

// ParseLegacyManifest reads raw, the bytes of a legacy manifest.json. It
// checks only the fields it returns: device_id has the form of a device
// ID, ssh_gateway is an IPv4 address, wireguard_address is another IPv4
// address with /32, and both keys are standard base64 of 32 bytes. A
// failure is an error that matches ErrLegacyManifest.
func ParseLegacyManifest(raw []byte) (LegacyManifest, error) {
	bad := func(field, why string) (LegacyManifest, error) {
		return LegacyManifest{}, fmt.Errorf("%w: %s: %s", ErrLegacyManifest, field, why)
	}
	var j legacyManifestJSON
	if err := json.Unmarshal(raw, &j); err != nil {
		return bad("manifest.json", "not a JSON object of strings in the fields read")
	}
	var m LegacyManifest
	switch {
	case j.DeviceID == nil:
		return bad("device_id", "missing")
	case !legacyDeviceID.MatchString(*j.DeviceID):
		return bad("device_id", "not a device ID")
	}
	m.DeviceID = *j.DeviceID
	if j.SSHGateway == nil {
		return bad("ssh_gateway", "missing")
	}
	gw, err := netip.ParseAddr(*j.SSHGateway)
	if err != nil || !gw.Is4() || gw.String() != *j.SSHGateway {
		return bad("ssh_gateway", "not an IPv4 address")
	}
	m.Gateway = gw
	if j.WireGuardAddress == nil {
		return bad("wireguard_address", "missing")
	}
	addr, err := netip.ParsePrefix(*j.WireGuardAddress)
	if err != nil || !addr.Addr().Is4() || addr.Bits() != 32 || addr.String() != *j.WireGuardAddress {
		return bad("wireguard_address", "not an IPv4 address with /32")
	}
	if addr.Addr() == gw {
		return bad("wireguard_address", "equals ssh_gateway")
	}
	m.Address = addr
	for _, k := range []struct {
		field string
		value *string
		dst   *string
	}{
		{"client_wireguard_public_key", j.ClientWireGuardPublicKey, &m.PublicKey},
		{"wireguard_public_key", j.WireGuardPublicKey, &m.PeerPublicKey},
	} {
		if k.value == nil {
			return bad(k.field, "missing")
		}
		if _, ok := decodeKey32(*k.value); !ok {
			return bad(k.field, "not a WireGuard key")
		}
		*k.dst = *k.value
	}
	return m, nil
}
