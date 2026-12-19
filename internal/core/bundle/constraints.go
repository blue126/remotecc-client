package bundle

import "regexp"

// Constraint adds to one struct field what its Go type cannot express. The
// JSON name, type, optionality and nesting come from the type itself.
type Constraint struct {
	// Object is the Go type name, Field the JSON name of one of its fields.
	Object, Field string
	// Description is the Chinese text published in the schema.
	Description string
	// Const is the only legal value (string or int), or nil.
	Const any
	// Pattern is a fully anchored regular expression for a string field. It
	// uses only syntax shared by RE2, ECMA-262 and Python.
	Pattern string
	// MaxLength limits a string field, in code points; 0 is no limit.
	MaxLength int
	// Minimum and Maximum bound an integer field when not nil.
	Minimum, Maximum *int
	// MinItems and MaxItems bound an array field when not nil.
	MinItems, MaxItems *int
	// Enum lists the legal values of a string field, or is nil.
	Enum []string
	// Types lists the JSON types ("object", "null", ...) a json.RawMessage
	// field may hold. Such a field must have them; no other field may.
	Types []string
}

const (
	octet       = `(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])`
	ipv4        = octet + `(?:\.` + octet + `){3}`
	dnsLabel    = `[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?`
	sha256Hex   = `^[0-9a-f]{64}$`
	key32Base64 = `^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$`
	semverIdent = `(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)`
	semverNum   = `(?:0|[1-9][0-9]*)`
	// deviceIDForm is the form of a device ID, without anchors.
	deviceIDForm = `[a-z][a-z0-9-]{0,27}`
	// deviceIDPattern is the pattern of device_id: in the manifest, in a
	// legacy manifest, and wherever a device ID is read back.
	deviceIDPattern = `^` + deviceIDForm + `$`
)

var deviceIDRegexp = regexp.MustCompile(deviceIDPattern)

// ValidDeviceID reports whether id has the form of device_id, the device
// identifier of a manifest.
func ValidDeviceID(id string) bool { return deviceIDRegexp.MatchString(id) }

// Constraints returns the constraint table: exactly one entry for every
// field of ManifestV3, Endpoint and FilesSHA256.
func Constraints() []Constraint {
	const root, endpoint, files = "ManifestV3", "Endpoint", "FilesSHA256"
	n := func(v int) *int { return &v }
	return []Constraint{
		{Object: root, Field: "schema_version", Const: SchemaVersion,
			Description: "Manifest format version."},
		{Object: root, Field: "tool_version",
			Pattern:     `^` + semverNum + `\.` + semverNum + `\.` + semverNum + `(?:-` + semverIdent + `(?:\.` + semverIdent + `)*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$`,
			Description: "Version of the issuing tool, SemVer 2.0.0, without a v prefix."},
		{Object: root, Field: "profile", Const: "oci-hub",
			Description: "Workspace type."},
		{Object: root, Field: "device_id", Pattern: deviceIDPattern,
			Description: "Device identifier."},
		{Object: root, Field: "vm_hostname", Pattern: `^oci-hub-[a-z][a-z0-9-]{0,19}$`,
			Description: "Host name of the workspace VM."},
		{Object: root, Field: "ssh_user", Const: "employee",
			Description: "Login user of the workspace."},
		{Object: root, Field: "ssh_alias", Pattern: `^` + SSHAliasPrefix + deviceIDForm + `$`,
			Description: "ssh alias: oci-hub- followed by device_id."},
		{Object: root, Field: "ssh_gateway", Pattern: `^` + ipv4 + `$`,
			Description: "IPv4 address of the workspace; the tunnel routes to this one address only."},
		{Object: root, Field: "access_mode", Const: "mosh",
			Description: "How the workspace is entered."},
		{Object: root, Field: "mosh_ports", Const: "60000:61000",
			Description: "UDP port range of mosh."},
		{Object: root, Field: "wireguard_address", Pattern: `^` + ipv4 + `/32$`,
			Description: "Address of the device inside the tunnel, IPv4 followed by /32; must not equal ssh_gateway and must not be a loopback, link-local, multicast or unspecified address."},
		{Object: root, Field: "tunnel_name", Pattern: `^` + tunnelPrefix + `[0-9a-f]{8}$`,
			Description: "Tunnel name, derived from device_id."},
		{Object: root, Field: "wireguard_public_key", Pattern: key32Base64,
			Description: "WireGuard public key of the Hub: standard base64 of 32 bytes, with padding."},
		{Object: root, Field: "client_wireguard_public_key", Pattern: key32Base64,
			Description: "WireGuard public key of the device: standard base64 of 32 bytes, with padding; derived from wg.key."},
		{Object: root, Field: "desktop_url", Pattern: `^https://` + ipv4 + `:8443/$`,
			Description: "Desktop entry of the workspace: https:// followed by ssh_gateway followed by :8443/."},
		{Object: root, Field: "tls_certificate_sha256", Pattern: sha256Hex,
			Description: "sha256 of the DER of the desktop entry's leaf certificate, 64 lower-case hex digits."},
		{Object: root, Field: "endpoints", MinItems: n(1), MaxItems: n(MaxEndpoints),
			Description: "Hub routes; the first is the default. The port is fixed and not written in the manifest."},
		{Object: root, Field: "issued_at", Pattern: `^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$`,
			Description: "Issue time, UTC, without fractional seconds; must be a real date and time."},
		{Object: root, Field: "files_sha256",
			Description: "sha256 of the raw bytes of the other three inner files."},
		{Object: root, Field: "mtu", Minimum: n(1280), Maximum: n(1500),
			Description: "Tunnel MTU, optional; when it is omitted the client uses 1280."},

		// Length, white space and uniqueness of a name need code point
		// semantics and are checked after the schema.
		{Object: endpoint, Field: "name",
			Description: "Route name: 1 to 32 code points, no white space or control characters, unique among the items (compared by bytes); may be Chinese."},
		{Object: endpoint, Field: "host", MaxLength: 253,
			Pattern:     `^` + dnsLabel + `(?:\.` + dnsLabel + `)+$`,
			Description: "Route host: dotted IPv4 without leading zeros, or a lower-case DNS name (at least two labels, the last label not all digits); no port, no trailing dot."},

		{Object: files, Field: "client-key", Pattern: sha256Hex,
			Description: "sha256 of the raw bytes of client-key, 64 lower-case hex digits."},
		{Object: files, Field: "known_hosts", Pattern: sha256Hex,
			Description: "sha256 of the raw bytes of known_hosts, 64 lower-case hex digits."},
		{Object: files, Field: "wg.key", Pattern: sha256Hex,
			Description: "sha256 of the raw bytes of wg.key, 64 lower-case hex digits."},
	}
}
