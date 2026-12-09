package bundle

import (
	"bytes"
	"crypto/ecdh"
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
)

// ErrLegacyConf reports a wg-quick configuration of a legacy tunnel that
// is not one the bootstrap script wrote: a line, a section or a key it does
// not write, a key twice or missing, or a value of the wrong form. Its text
// names the key, never a value from the file.
var ErrLegacyConf = errors.New("legacy tunnel configuration")

// LegacyConf is the wg-quick configuration that the bootstrap script kept
// for a device, <tunnel>.conf in its legacy state directory. It holds the
// six keys the script writes, and nothing else: the file is in a directory
// the employee can write, and wg-quick runs as root, so whatever else a
// file holds (PostUp, DNS, SaveConfig and the like) is refused, not
// dropped.
type LegacyConf struct {
	// PrivateKey is the 32 bytes of the private key of the interface.
	PrivateKey Secret
	// PublicKey is the public key of PrivateKey, in canonical standard
	// base64.
	PublicKey string
	// Address is the address of the interface, an IPv4 address with /32.
	Address netip.Prefix
	// PeerPublicKey is the public key of the peer, in canonical standard
	// base64.
	PeerPublicKey string
	// Endpoint is host:port, the host an IPv4 address or a lowercase DNS
	// name.
	Endpoint string
	// AllowedIPs is the one allowed IP prefix of the peer, an IPv4 address
	// with /32.
	AllowedIPs netip.Prefix
	// PersistentKeepalive is the keepalive interval of the peer in seconds.
	PersistentKeepalive int
}

// legacyConfKeys are the keys of each section, the only ones accepted.
var legacyConfKeys = map[string][]string{
	"Interface": {"PrivateKey", "Address"},
	"Peer":      {"PublicKey", "Endpoint", "AllowedIPs", "PersistentKeepalive"},
}

// keyNameRE is a key name that may be named in an error.
var keyNameRE = regexp.MustCompile(`^[A-Za-z]{1,32}$`)

// dnsNameRE is a lowercase DNS name, as the bootstrap script accepts it for
// an endpoint.
var dnsNameRE = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?$`)

// ParseLegacyConf reads raw, the bytes of a legacy <tunnel>.conf, strictly:
// an [Interface] section with PrivateKey and Address, then a [Peer]
// section with PublicKey, Endpoint, AllowedIPs and PersistentKeepalive,
// each key exactly once as "Key = value", with empty lines between. Any
// other line, comments included, is refused. A failure is an error that
// matches ErrLegacyConf. The private key is decoded into a buffer of its
// own, kept only in the Secret and cleared otherwise.
func ParseLegacyConf(raw []byte) (LegacyConf, error) {
	bad := func(what, why string) (LegacyConf, error) {
		return LegacyConf{}, fmt.Errorf("%w: %s: %s", ErrLegacyConf, what, why)
	}
	if bytes.IndexByte(raw, '\r') >= 0 || bytes.IndexByte(raw, 0) >= 0 {
		return bad("file", "holds a carriage return or a NUL byte")
	}
	values := map[string][]byte{}
	sections := map[string]bool{}
	section := ""
	for line := range bytes.SplitSeq(raw, []byte("\n")) {
		line = bytes.Trim(line, " \t")
		if len(line) == 0 {
			continue
		}
		if line[0] == '[' {
			name, ok := bytes.CutPrefix(line, []byte("["))
			if name, ok = bytes.CutSuffix(name, []byte("]")); !ok {
				return bad("a section line", "malformed")
			}
			s := string(name)
			switch {
			case legacyConfKeys[s] == nil:
				return bad("a section", "not [Interface] or [Peer]")
			case sections[s]:
				return bad("["+s+"]", "appears twice")
			case s == "Peer" && !sections["Interface"]:
				return bad("[Peer]", "comes before [Interface]")
			}
			sections[s], section = true, s
			continue
		}
		k, v, ok := bytes.Cut(line, []byte("="))
		key := string(bytes.TrimRight(k, " \t"))
		value := bytes.TrimLeft(v, " \t")
		if !ok || !keyNameRE.MatchString(key) {
			return bad("a line", "not a key and a value")
		}
		switch {
		case section == "":
			return bad(key, "outside a section")
		case !contains(legacyConfKeys[section], key):
			return bad(key, "not a key the bootstrap script writes in ["+section+"]")
		case values[key] != nil:
			return bad(key, "appears twice")
		case len(value) == 0:
			return bad(key, "empty")
		}
		values[key] = value
	}
	for _, s := range []string{"Interface", "Peer"} {
		for _, k := range legacyConfKeys[s] {
			if values[k] == nil {
				return bad(k, "missing")
			}
		}
	}

	var c LegacyConf
	priv, ok := decodeSecretKey(values["PrivateKey"])
	defer clear(priv)
	if !ok {
		return bad("PrivateKey", "not a WireGuard key")
	}
	k, err := ecdh.X25519().NewPrivateKey(priv)
	if err != nil {
		return bad("PrivateKey", "not a WireGuard key")
	}
	c.PublicKey = base64.StdEncoding.EncodeToString(k.PublicKey().Bytes())
	var res error
	if c.Address, res = hostPrefix(values["Address"]); res != nil {
		return bad("Address", "not an IPv4 address with /32")
	}
	if c.AllowedIPs, res = hostPrefix(values["AllowedIPs"]); res != nil {
		return bad("AllowedIPs", "not one IPv4 address with /32")
	}
	if c.Address.Addr() == c.AllowedIPs.Addr() {
		return bad("Address", "equals AllowedIPs")
	}
	peer := string(values["PublicKey"])
	if _, ok := decodeKey32(peer); !ok {
		return bad("PublicKey", "not a WireGuard key")
	}
	c.PeerPublicKey = peer
	if c.Endpoint, ok = validEndpoint(string(values["Endpoint"])); !ok {
		return bad("Endpoint", "not host:port")
	}
	ka := string(values["PersistentKeepalive"])
	n, err := strconv.Atoi(ka)
	if err != nil || n < 0 || n > 65535 || strconv.Itoa(n) != ka {
		return bad("PersistentKeepalive", "not a number of seconds")
	}
	c.PersistentKeepalive = n
	c.PrivateKey = NewSecret(priv)
	return c, nil
}

// decodeSecretKey decodes text, canonical standard base64 of 32 bytes,
// without making a string of it, so that every copy can be cleared. The
// caller clears the result.
func decodeSecretKey(text []byte) ([]byte, bool) {
	buf := make([]byte, base64.StdEncoding.DecodedLen(len(text)))
	n, err := base64.StdEncoding.Decode(buf, text)
	if err != nil || n != key32Size {
		clear(buf)
		return nil, false
	}
	again := make([]byte, base64.StdEncoding.EncodedLen(n))
	defer clear(again)
	base64.StdEncoding.Encode(again, buf[:n])
	if !bytes.Equal(again, text) {
		clear(buf)
		return nil, false
	}
	return buf[:n], true
}

// hostPrefix parses an IPv4 address with /32 in its canonical form.
func hostPrefix(v []byte) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(string(v))
	if err != nil || !p.Addr().Is4() || p.Bits() != 32 || p.String() != string(v) {
		return netip.Prefix{}, ErrLegacyConf
	}
	return p, nil
}

// validEndpoint reports whether v is host:port with a host that is an
// IPv4 address in canonical form or a lowercase DNS name of at most 253
// characters, and a port from 1 to 65535 in canonical form.
func validEndpoint(v string) (string, bool) {
	i := bytes.LastIndexByte([]byte(v), ':')
	if i < 0 {
		return "", false
	}
	host, port := v[:i], v[i+1:]
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
		return "", false
	}
	if a, err := netip.ParseAddr(host); err == nil {
		if !a.Is4() || a.String() != host {
			return "", false
		}
		return v, true
	}
	if len(host) > 253 || !dnsNameRE.MatchString(host) {
		return "", false
	}
	return v, true
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
