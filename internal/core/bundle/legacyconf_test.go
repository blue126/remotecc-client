package bundle

import (
	"bytes"
	"crypto/ecdh"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"
)

// confPrivate is the private key of the legacy configurations here.
var confPrivate = bytes.Repeat([]byte{0x11}, 32)

func confPrivateText() string { return base64.StdEncoding.EncodeToString(confPrivate) }

// confText is a configuration as the bootstrap script writes it.
func confText() string {
	return "[Interface]\nPrivateKey = " + confPrivateText() + "\nAddress = 198.51.100.20/32\n\n" +
		"[Peer]\nPublicKey = " + legacyHub + "\nEndpoint = hub.example.net:51824\nAllowedIPs = 198.51.100.10/32\nPersistentKeepalive = 15\n"
}

func TestParseLegacyConf(t *testing.T) {
	c, err := ParseLegacyConf([]byte(confText()))
	if err != nil {
		t.Fatal(err)
	}
	k, err := ecdh.X25519().NewPrivateKey(confPrivate)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(c.PrivateKey.Reveal(), confPrivate) || c.PublicKey != base64.StdEncoding.EncodeToString(k.PublicKey().Bytes()) ||
		c.Address != netip.MustParsePrefix("198.51.100.20/32") || c.PeerPublicKey != legacyHub ||
		c.Endpoint != "hub.example.net:51824" || c.AllowedIPs != netip.MustParsePrefix("198.51.100.10/32") || c.PersistentKeepalive != 15 {
		t.Errorf("got %+v", c)
	}
	// The key never shows.
	j, _ := json.Marshal(c)
	for _, s := range []string{fmt.Sprintf("%v", c), fmt.Sprintf("%+v", c), fmt.Sprintf("%#v", c), string(j)} {
		if strings.Contains(s, confPrivateText()[:16]) {
			t.Errorf("shows the key: %s", s)
		}
	}
	// Other spacing, an IPv4 endpoint and keys in another order pass.
	alt := "[Interface]\nAddress=198.51.100.20/32\n\tPrivateKey =  " + confPrivateText() + "\n[Peer]\nPersistentKeepalive = 0\nAllowedIPs = 198.51.100.10/32\nEndpoint = 203.0.113.5:51824\nPublicKey = " + legacyHub
	if c, err := ParseLegacyConf([]byte(alt)); err != nil || c.Endpoint != "203.0.113.5:51824" || c.PersistentKeepalive != 0 {
		t.Errorf("alt: %+v, %v", c, err)
	}
}

func TestParseLegacyConfRefuses(t *testing.T) {
	base := confText()
	for name, tc := range map[string]struct {
		text, what string
	}{
		"PostUp":                   {strings.Replace(base, "[Peer]", "PostUp = touch /tmp/x\n[Peer]", 1), "PostUp"},
		"DNS":                      {strings.Replace(base, "\n\n[Peer]", "\nDNS = 1.1.1.1\n\n[Peer]", 1), "DNS"},
		"SaveConfig":               {base + "SaveConfig = true\n", "SaveConfig"},
		"key twice":                {base + "Endpoint = hub.example.net:51824\n", "Endpoint"},
		"missing":                  {strings.Replace(base, "PersistentKeepalive = 15\n", "", 1), "PersistentKeepalive"},
		"key in the other section": {strings.Replace(strings.Replace(base, "Address = 198.51.100.20/32\n", "", 1), "[Peer]\n", "[Peer]\nAddress = 198.51.100.20/32\n", 1), "Address"},
		"second peer":              {base + "[Peer]\n", "[Peer]"},
		"peer first":               {"[Peer]\n" + base, "[Peer]"},
		"other section":            {strings.Replace(base, "[Peer]", "[Other]", 1), "section"},
		"outside":                  {"Address = 198.51.100.20/32\n" + base, "Address"},
		"comment":                  {"# hello\n" + base, "a line"},
		"bare line":                {base + "garbage\n", "a line"},
		"carriage return":          {strings.ReplaceAll(base, "\n", "\r\n"), "carriage return"},
		"private key":              {strings.Replace(base, confPrivateText(), "AAAA", 1), "PrivateKey"},
		"non-canonical key":        {strings.Replace(base, confPrivateText(), confPrivateText()[:42]+"F=", 1), "PrivateKey"},
		"address mask":             {strings.Replace(base, "198.51.100.20/32", "198.51.100.20/24", 1), "Address"},
		"allowed ips list":         {strings.Replace(base, "198.51.100.10/32", "198.51.100.10/32, 0.0.0.0/0", 1), "AllowedIPs"},
		"allowed all":              {strings.Replace(base, "198.51.100.10/32", "0.0.0.0/0", 1), "AllowedIPs"},
		"peer key":                 {strings.Replace(base, legacyHub, "x", 1), "PublicKey"},
		"endpoint port":            {strings.Replace(base, ":51824", ":0", 1), "Endpoint"},
		"endpoint no port":         {strings.Replace(base, ":51824", "", 1), "Endpoint"},
		"endpoint upper":           {strings.Replace(base, "hub.example.net", "Hub.example.net", 1), "Endpoint"},
		"endpoint ipv6":            {strings.Replace(base, "hub.example.net", "[2001:db8::1]", 1), "Endpoint"},
		"endpoint space":           {strings.Replace(base, "hub.example.net:51824", "hub.example.net:51824 x", 1), "Endpoint"},
		"keepalive":                {strings.Replace(base, "= 15", "= 015", 1), "PersistentKeepalive"},
		"empty value":              {strings.Replace(base, "= 15", "=", 1), "PersistentKeepalive"},
		"empty":                    {"", "missing"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ParseLegacyConf([]byte(tc.text))
			if !errors.Is(err, ErrLegacyConf) || !strings.Contains(err.Error(), tc.what) {
				t.Errorf("err %v, want %q", err, tc.what)
			}
			if err != nil && strings.Contains(err.Error(), confPrivateText()[:16]) {
				t.Errorf("err shows the key: %v", err)
			}
		})
	}
}
