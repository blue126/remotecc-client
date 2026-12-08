package bundle

import (
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"testing"
)

const (
	legacyClient = "AAb/3Jq8KwmenCuiityg7yVKexyXabi7gBVBSQpGpXU="
	legacyHub    = "uZwXbVz9mV1k+fYQ3e2jJ0b0z9X6l4c2gk8nKqfQGxA="
)

// legacyRaw is a v2 manifest with edits applied: a value of nil removes the
// field.
func legacyRaw(t *testing.T, edits map[string]any) []byte {
	t.Helper()
	m := map[string]any{
		"schema_version":              2,
		"tool_version":                "1.6.0",
		"profile":                     "oci-hub",
		"device_id":                   "demo",
		"ssh_gateway":                 "198.51.100.10",
		"wireguard_address":           "198.51.100.20/32",
		"wireguard_public_key":        legacyHub,
		"client_wireguard_public_key": legacyClient,
		"wireguard_endpoint":          "hub.example.net:51824",
		"tunnel_name":                 "wh-12345678",
		"unknown_field":               []int{1, 2},
	}
	for k, v := range edits {
		if v == nil {
			delete(m, k)
		} else {
			m[k] = v
		}
	}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestParseLegacyManifest(t *testing.T) {
	m, err := ParseLegacyManifest(legacyRaw(t, nil))
	if err != nil {
		t.Fatal(err)
	}
	want := LegacyManifest{
		DeviceID:      "demo",
		Gateway:       netip.MustParseAddr("198.51.100.10"),
		Address:       netip.MustParsePrefix("198.51.100.20/32"),
		PublicKey:     legacyClient,
		PeerPublicKey: legacyHub,
	}
	if m != want {
		t.Errorf("got %+v, want %+v", m, want)
	}
}

func TestParseLegacyManifestRejects(t *testing.T) {
	for name, tc := range map[string]struct {
		raw   []byte
		field string
	}{
		"not json":            {[]byte("{"), "manifest.json"},
		"an array":            {[]byte("[]"), "manifest.json"},
		"device id missing":   {legacyRaw(t, map[string]any{"device_id": nil}), "device_id"},
		"device id a number":  {legacyRaw(t, map[string]any{"device_id": 7}), "manifest.json"},
		"device id a path":    {legacyRaw(t, map[string]any{"device_id": "../x"}), "device_id"},
		"gateway missing":     {legacyRaw(t, map[string]any{"ssh_gateway": nil}), "ssh_gateway"},
		"gateway ipv6":        {legacyRaw(t, map[string]any{"ssh_gateway": "2001:db8::1"}), "ssh_gateway"},
		"gateway a name":      {legacyRaw(t, map[string]any{"ssh_gateway": "hub.example.net"}), "ssh_gateway"},
		"address missing":     {legacyRaw(t, map[string]any{"wireguard_address": nil}), "wireguard_address"},
		"address without /32": {legacyRaw(t, map[string]any{"wireguard_address": "198.51.100.20"}), "wireguard_address"},
		"address /24":         {legacyRaw(t, map[string]any{"wireguard_address": "198.51.100.0/24"}), "wireguard_address"},
		"address is gateway":  {legacyRaw(t, map[string]any{"wireguard_address": "198.51.100.10/32"}), "wireguard_address"},
		"client key missing":  {legacyRaw(t, map[string]any{"client_wireguard_public_key": nil}), "client_wireguard_public_key"},
		"client key short":    {legacyRaw(t, map[string]any{"client_wireguard_public_key": "AAAA"}), "client_wireguard_public_key"},
		"client key not canonical": {legacyRaw(t, map[string]any{"client_wireguard_public_key": strings.TrimSuffix(legacyClient, "=")}),
			"client_wireguard_public_key"},
		"hub key missing": {legacyRaw(t, map[string]any{"wireguard_public_key": nil}), "wireguard_public_key"},
		"hub key hex":     {legacyRaw(t, map[string]any{"wireguard_public_key": strings.Repeat("ab", 32)}), "wireguard_public_key"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ParseLegacyManifest(tc.raw)
			if !errors.Is(err, ErrLegacyManifest) {
				t.Fatalf("err %v", err)
			}
			if !strings.Contains(err.Error(), tc.field) {
				t.Errorf("%q does not name %s", err, tc.field)
			}
			if strings.Contains(err.Error(), "198.51") || strings.Contains(err.Error(), legacyClient[:8]) {
				t.Errorf("%q holds a value of the file", err)
			}
		})
	}
}
