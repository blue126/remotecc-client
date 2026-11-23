package tunnel

import (
	"crypto/ecdh"
	"encoding/base64"
	"fmt"
	"net/netip"
	"strings"

	"golang.zx2c4.com/wireguard/conn"

	"github.com/blue126/remotecc-client/internal/core/bundle"
)

const (
	keySize = 32
	minMTU  = bundle.DefaultMTU
	maxMTU  = 1500
)

// Config describes a tunnel to a Hub.
type Config struct {
	// WGKeyFile is the content of wg.key.
	WGKeyFile bundle.Secret
	// HubPublicKey is the only peer.
	HubPublicKey [keySize]byte
	// Endpoint is the UDP address of the Hub.
	Endpoint netip.AddrPort
	// Gateway is the only address reachable through the tunnel.
	Gateway netip.Addr
	// DeviceAddress is the address of this end.
	DeviceAddress netip.Addr
	// MTU of the interface; 0 means bundle.DefaultMTU.
	MTU int
	// Bind carries the encrypted packets; nil means UDP sockets.
	Bind conn.Bind
}

// EffectiveMTU returns the MTU the interface has to have.
func (c Config) EffectiveMTU() int {
	if c.MTU == 0 {
		return bundle.DefaultMTU
	}
	return c.MTU
}

// route is the only route and the only allowed IP.
func (c Config) route() netip.Prefix { return netip.PrefixFrom(c.Gateway, c.Gateway.BitLen()) }

func (c Config) validate() error {
	bad := func(reason string) error { return fmt.Errorf("%w: %s", ErrConfig, reason) }
	key, ok := decodeKeyFile(c.WGKeyFile)
	if !ok {
		return bad("wg.key is not a WireGuard private key")
	}
	defer clear(key[:])
	// wireguard-go takes a zero private key for "no identity", and ignores
	// a peer that has the device's own public key.
	if key == ([keySize]byte{}) {
		return bad("wg.key is all zero")
	}
	private, err := ecdh.X25519().NewPrivateKey(key[:])
	if err != nil {
		return bad("wg.key is not a WireGuard private key")
	}
	switch mtu := c.EffectiveMTU(); {
	case c.HubPublicKey == [keySize]byte{}:
		return bad("the Hub public key is all zero")
	case c.HubPublicKey == [keySize]byte(private.PublicKey().Bytes()):
		return bad("the Hub public key is the device's own")
	case !c.Endpoint.Addr().Is4():
		return bad("the endpoint is not an IPv4 address")
	case c.Endpoint.Port() == 0:
		return bad("the endpoint has no port")
	case !c.Gateway.Is4():
		return bad("the gateway is not an IPv4 address")
	case !c.DeviceAddress.Is4():
		return bad("the device address is not an IPv4 address")
	case c.Endpoint.Addr() == c.Gateway:
		return bad("the endpoint is the gateway")
	case c.Endpoint.Addr() == c.DeviceAddress:
		return bad("the endpoint is the device address")
	case mtu < minMTU || mtu > maxMTU:
		return bad("the MTU is out of range")
	}
	return nil
}

// decodeKeyFile decodes wg.key: 32 bytes in canonical base64 and LF.
func decodeKeyFile(file bundle.Secret) (key [keySize]byte, ok bool) {
	content := file.Reveal()
	defer clear(content)
	text, ok := strings.CutSuffix(string(content), "\n")
	if !ok {
		return key, false
	}
	raw, err := base64.StdEncoding.DecodeString(text)
	defer clear(raw)
	// DecodeString skips line breaks; only the canonical text is accepted.
	if err != nil || len(raw) != keySize || base64.StdEncoding.EncodeToString(raw) != text {
		return key, false
	}
	return [keySize]byte(raw), true
}
