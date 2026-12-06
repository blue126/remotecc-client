package bundle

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
)

// Constraints returns the constraint table: exactly one entry for every
// field of ManifestV3, Endpoint and FilesSHA256.
func Constraints() []Constraint {
	const root, endpoint, files = "ManifestV3", "Endpoint", "FilesSHA256"
	n := func(v int) *int { return &v }
	return []Constraint{
		{Object: root, Field: "schema_version", Const: SchemaVersion,
			Description: "清单格式版本。"},
		{Object: root, Field: "tool_version",
			Pattern:     `^` + semverNum + `\.` + semverNum + `\.` + semverNum + `(?:-` + semverIdent + `(?:\.` + semverIdent + `)*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$`,
			Description: "签发工具版本，SemVer 2.0.0，无 v 前缀。"},
		{Object: root, Field: "profile", Const: "oci-hub",
			Description: "工作区类型。"},
		{Object: root, Field: "device_id", Pattern: `^[a-z][a-z0-9-]{0,27}$`,
			Description: "设备标识。"},
		{Object: root, Field: "vm_hostname", Pattern: `^oci-hub-[a-z][a-z0-9-]{0,19}$`,
			Description: "工作区 VM 的主机名。"},
		{Object: root, Field: "ssh_user", Const: "employee",
			Description: "工作区登录用户。"},
		{Object: root, Field: "ssh_alias", Pattern: `^` + SSHAliasPrefix + `[a-z][a-z0-9-]{0,27}$`,
			Description: "ssh 别名，等于 oci-hub- 加 device_id。"},
		{Object: root, Field: "ssh_gateway", Pattern: `^` + ipv4 + `$`,
			Description: "工作区的 IPv4 地址，隧道只路由到这一个地址。"},
		{Object: root, Field: "access_mode", Const: "mosh",
			Description: "进入工作区的方式。"},
		{Object: root, Field: "mosh_ports", Const: "60000:61000",
			Description: "mosh 的 UDP 端口范围。"},
		{Object: root, Field: "wireguard_address", Pattern: `^` + ipv4 + `/32$`,
			Description: "设备的隧道内地址，IPv4 加 /32；不得等于 ssh_gateway，不得为回环、链路本地、组播或未指定地址。"},
		{Object: root, Field: "tunnel_name", Pattern: `^` + tunnelPrefix + `[0-9a-f]{8}$`,
			Description: "隧道名，由 device_id 派生。"},
		{Object: root, Field: "wireguard_public_key", Pattern: key32Base64,
			Description: "Hub 的 WireGuard 公钥，32 字节的标准 base64，带填充。"},
		{Object: root, Field: "client_wireguard_public_key", Pattern: key32Base64,
			Description: "设备的 WireGuard 公钥，32 字节的标准 base64，带填充；由 wg.key 推出。"},
		{Object: root, Field: "desktop_url", Pattern: `^https://` + ipv4 + `:8443/$`,
			Description: "工作区桌面入口，等于 https:// 加 ssh_gateway 加 :8443/。"},
		{Object: root, Field: "tls_certificate_sha256", Pattern: sha256Hex,
			Description: "桌面入口叶证书 DER 的 sha256，64 位小写 hex。"},
		{Object: root, Field: "endpoints", MinItems: n(1), MaxItems: n(8),
			Description: "Hub 线路，第一项为默认；端口固定，不写在清单里。"},
		{Object: root, Field: "issued_at", Pattern: `^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$`,
			Description: "签发时间，UTC，无小数秒，须为真实日期时间。"},
		{Object: root, Field: "files_sha256",
			Description: "其余三个内层文件原始字节的 sha256。"},
		{Object: root, Field: "mtu", Minimum: n(1280), Maximum: n(1500),
			Description: "隧道 MTU，可省略；省略时客户端用 1280。"},

		// Length, white space and uniqueness of a name need code point
		// semantics and are checked after the schema.
		{Object: endpoint, Field: "name",
			Description: "线路名，1 到 32 个码点，不含空白与控制字符，各项不重复（按字节比较），可为中文。"},
		{Object: endpoint, Field: "host", MaxLength: 253,
			Pattern:     `^` + dnsLabel + `(?:\.` + dnsLabel + `)+$`,
			Description: "线路主机：无前导零的点分 IPv4，或小写 DNS 名（至少两个标签、末标签不全为数字）；不带端口、无尾点。"},

		{Object: files, Field: "client-key", Pattern: sha256Hex,
			Description: "client-key 原始字节的 sha256，64 位小写 hex。"},
		{Object: files, Field: "known_hosts", Pattern: sha256Hex,
			Description: "known_hosts 原始字节的 sha256，64 位小写 hex。"},
		{Object: files, Field: "wg.key", Pattern: sha256Hex,
			Description: "wg.key 原始字节的 sha256，64 位小写 hex。"},
	}
}
