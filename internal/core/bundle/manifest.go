package bundle

import (
	"crypto/sha256"
	"encoding/hex"
)

// SchemaVersion is the manifest schema version this client accepts.
const SchemaVersion = 3

// Names of the outer files of a delivered device bundle.
const (
	OuterZipName    = "device-bundle.zip"
	OuterDigestName = "device-bundle.sha256"
)

// Names of the files inside the bundle zip.
const (
	FileManifest   = "manifest.json"
	FileSignature  = "manifest.json.minisig"
	FileClientKey  = "client-key"
	FileKnownHosts = "known_hosts"
	FileWGKey      = "wg.key"
)

// InnerFileNames returns the names of the inner files; a bundle holds each
// of them exactly once and nothing else.
func InnerFileNames() []string {
	return []string{FileManifest, FileSignature, FileClientKey, FileKnownHosts, FileWGKey}
}

// Size limits. Sizes equal to a limit are legal. File sizes are counted in
// decompressed bytes.
const (
	MaxFileSize  = 64 << 10
	MaxTotalSize = 128 << 10
	MaxZipSize   = 160 << 10
)

const (
	// WireGuardPort is the Hub's UDP port; endpoints carry no port.
	WireGuardPort = 51824
	// DefaultMTU applies when the manifest omits mtu.
	DefaultMTU = 1280
	// MaxEndpointNameRunes is the longest endpoint name in code points.
	MaxEndpointNameRunes = 32
	// MaxEndpoints is the most endpoints (routes) a device bundle has.
	MaxEndpoints = 8
)

// Names of the two routes between which the client falls back by itself, as
// wsctl signs them (ROUTE_ACCELERATED and ROUTE_DIRECT). A device bundle may
// have others, or only one of these.
const (
	// RouteAccelerated reaches the Hub only from a registered network.
	RouteAccelerated = "加速"
	// RouteDirect reaches it from any network.
	RouteDirect = "普通"
)

// Prefixes of derived identifiers.
const (
	tunnelPrefix   = "wh-"
	tunnelHashSalt = "oci-hub:"
	tunnelHashLen  = 8
	// SSHAliasPrefix precedes the device id in ssh_alias.
	SSHAliasPrefix = "oci-hub-"
)

// ManifestV3 is manifest.json of a device bundle. The Go types in this file
// and the table in constraints.go are the only definition of the manifest;
// docs/contracts/bundle-v3.schema.json is generated from them. Every field
// is required unless it is a pointer with omitempty.
type ManifestV3 struct {
	SchemaVersion            int         `json:"schema_version"`
	ToolVersion              string      `json:"tool_version"`
	Profile                  string      `json:"profile"`
	DeviceID                 string      `json:"device_id"`
	VMHostname               string      `json:"vm_hostname"`
	SSHUser                  string      `json:"ssh_user"`
	SSHAlias                 string      `json:"ssh_alias"`
	SSHGateway               string      `json:"ssh_gateway"`
	AccessMode               string      `json:"access_mode"`
	MoshPorts                string      `json:"mosh_ports"`
	WireGuardAddress         string      `json:"wireguard_address"`
	TunnelName               string      `json:"tunnel_name"`
	WireGuardPublicKey       string      `json:"wireguard_public_key"`
	ClientWireGuardPublicKey string      `json:"client_wireguard_public_key"`
	DesktopURL               string      `json:"desktop_url"`
	TLSCertificateSHA256     string      `json:"tls_certificate_sha256"`
	Endpoints                []Endpoint  `json:"endpoints"`
	IssuedAt                 string      `json:"issued_at"`
	FilesSHA256              FilesSHA256 `json:"files_sha256"`
	MTU                      *int        `json:"mtu,omitempty"`
}

// Endpoint is one line to the Hub. The first endpoint is the default.
type Endpoint struct {
	Name string `json:"name"`
	Host string `json:"host"`
}

// FilesSHA256 binds the other inner files to the signed manifest: each value
// is the lower-case hex SHA-256 of the raw bytes of the file it is named
// after.
type FilesSHA256 struct {
	ClientKey  string `json:"client-key"`
	KnownHosts string `json:"known_hosts"`
	WGKey      string `json:"wg.key"`
}

// TunnelName derives tunnel_name from a device id: "wh-" and the first 8
// lower-case hex digits of SHA-256("oci-hub:" + deviceID).
func TunnelName(deviceID string) string {
	sum := sha256.Sum256([]byte(tunnelHashSalt + deviceID))
	return tunnelPrefix + hex.EncodeToString(sum[:])[:tunnelHashLen]
}
