package state

import (
	"fmt"
	"strings"

	"github.com/blue126/remotecc-client/internal/core/bundle"
	"github.com/blue126/remotecc-client/internal/port"
)

// Table is what the JSON Schema of one state file under docs/contracts adds
// to its Go type. JSON names, types, optionality and nesting come from the
// types; the table only adds restrictions and Chinese descriptions.
//
// Every rule accepts at least what the checks of this package accept: a value
// the schema refuses but the client takes would mislead. What a portable rule
// cannot express (numeric limits of account IDs, byte limits, the file size,
// conditions between fields) is only described, and checked by the code.
type Table struct {
	// Description describes the file as a whole, in English.
	Description string
	// Fields has exactly one entry for every field of the struct types the
	// file holds.
	Fields []bundle.Constraint
	// Maps has exactly one entry for every map field: the rules of its keys
	// and values.
	Maps []MapConstraint
	// Kinds has exactly one entry for every kind of account, and only in the
	// table of the file that records the employee.
	Kinds []KindConstraint
}

// MapConstraint gives the rules of the keys and values of a map field, which
// a schema holds as an object.
type MapConstraint struct {
	// Object is the Go type name, Field the JSON name of its map field.
	Object, Field string
	// Key and Value are the rules of every key and every value; their Object
	// and Field are unused.
	Key, Value bundle.Constraint
}

// KindConstraint gives the rules that hold for one kind of account: kind
// decides the shape of the account ID and of the employee state directory.
type KindConstraint struct {
	Kind port.IdentityKind
	// Value is the rule of Employee.Value, StateDir that of
	// State.EmployeeStateDir; their Object and Field are unused.
	Value, StateDir bundle.Constraint
}

// Patterns of the tables. They follow ECMA-262, as JSON Schema requires: a
// pattern is anchored to match the whole value, and a trailing line feed
// never matches. They use only syntax RE2 shares, so the Go tests apply them
// as they are.
const (
	// routePattern is validRoute but for the length: no control character,
	// which is exactly unicode.IsControl. Other white space is allowed.
	routePattern = `^[^\x00-\x1f\x7f-\x9f]+$`
	// uidPattern is a decimal number without leading zeros and at most as
	// many digits as maxUID has; the value is left to the code.
	uidPattern = `^(?:0|[1-9][0-9]{0,9})$`
	// sidPattern is the shape of a SID: the authority has at most as many
	// digits as 2^48-1, and 1 to 15 subauthorities at most as many as
	// 2^32-1. The values are left to the code.
	sidPattern = `^S-1-(?:0|[1-9][0-9]{0,14})(?:-(?:0|[1-9][0-9]{0,9})){1,15}$`
	// unixDirPattern is validStateDir of a uid but for the byte limit.
	unixDirPattern = `^/[^\x00]*$`
	// windowsDirPattern is validStateDir of a SID but for the byte limit:
	// paths.IsWindowsAbs, a drive and a separator, or a UNC path whose
	// server is neither "." nor "?" and whose share does not start with a
	// separator.
	windowsDirPattern = `^(?:[A-Za-z]:[\\/][^\x00]*|[\\/][\\/](?:[^\\/.?\x00][^\\/\x00]*|[.?][^\\/\x00]+)[\\/][^\\/\x00][^\x00]*)$`
)

// fromManifest returns the rules of the manifest field that r checks as the
// entry of object.field. The rules are those the checks use, so the state
// files never hold their own copy.
func fromManifest(r rule, object, field, description string) bundle.Constraint {
	c := r.Constraint
	c.Object, c.Field, c.Description = object, field, description
	return c
}

func versionEntry(object string) bundle.Constraint {
	minimum := schemaVersion
	return bundle.Constraint{Object: object, Field: "schema_version", Minimum: &minimum,
		Description: fmt.Sprintf("文件格式的主版本，整数，至少 %d；缺失或更小即文件损坏。本版本写 %d。更高版本的文件仍按本版本认识的字段读取，但只读、不覆盖。", schemaVersion, schemaVersion)}
}

// fileDescription returns the description of a state file: what it is and
// what becomes of unknown members, then what holds for every state file.
func fileDescription(what, unknown string) string {
	return what + " " + unknown + " " + fmt.Sprintf("A state file of the remotecc client, in its install directory: one JSON object of valid UTF-8, at most %d bytes; "+
		"the last of repeated members counts. Only the client writes it. Every object is open: unknown members are ignored. "+
		"Integers are plain decimal digits without a fraction or an exponent; the client treats a file with 1.0 or 1e0 as corrupt, which a validator may accept. "+
		"A file of a higher schema_version is read by the members this version knows, and never written. "+
		"Rules a schema cannot express are in the descriptions and are checked by the client. "+
		"Patterns are ECMA-262 regular expressions, as JSON Schema requires, and match the whole value; a trailing line feed never matches.", maxFileSize)
}

// StateConstraints returns the constraint table of state.json.
func StateConstraints() Table {
	const state, employee = "State", "Employee"
	return Table{
		Description: fileDescription("What the daemon and install remember about the installation. While the daemon runs, only the daemon writes it.",
			"Changes of the route or of auto_check keep unknown members; install replaces the whole file with the members this version knows."),
		Fields: []bundle.Constraint{
			versionEntry(state),
			{Object: state, Field: "route", Pattern: routePattern, MaxLength: maxRouteRunes,
				Description: fmt.Sprintf("所选线路的名称，1 到 %d 个码点，不含控制字符，可含空格等空白；不必是当前设备的线路。", maxRouteRunes)},
			{Object: state, Field: "auto_check",
				Description: "守护进程是否自动检查更新。"},
			{Object: state, Field: "employee",
				Description: "登记员工的账号。"},
			{Object: state, Field: "employee_state_dir",
				Description: fmt.Sprintf("员工状态目录的绝对路径，install 时算出并记录；不含 NUL，UTF-8 不超过 %d 字节（schema 不表达，由客户端检查）。形状由 employee.kind 决定，见 allOf。", maxStateDirLen)},

			{Object: employee, Field: "kind", Enum: []string{string(port.IdentityUID), string(port.IdentitySID)},
				Description: "账号 ID 的写法：uid 为 Unix 数字用户 ID，sid 为 Windows 安全标识符。"},
			{Object: employee, Field: "value",
				Description: "账号 ID，写法由 kind 决定，见 allOf。"},
		},
		Kinds: []KindConstraint{
			{Kind: port.IdentityUID,
				Value: bundle.Constraint{Pattern: uidPattern,
					Description: "Unix 用户 ID：无前导零的十进制数，不超过 4294967294（schema 只限位数，数值由客户端检查）。"},
				StateDir: bundle.Constraint{Pattern: unixDirPattern,
					Description: "以 / 开头的绝对路径。"}},
			{Kind: port.IdentitySID,
				Value: bundle.Constraint{Pattern: sidPattern,
					Description: "SID 的字符串形式 S-1-<标识机构>-<子机构>…，各段为无前导零的十进制数：标识机构不超过 2^48-1，子机构 1 到 15 个、各不超过 2^32-1（schema 只限位数与段数，数值由客户端检查）。"},
				StateDir: bundle.Constraint{Pattern: windowsDirPattern,
					Description: `Windows 绝对路径：盘符、冒号与分隔符开头（如 C:\Users\e），或 UNC 路径 \\服务器\共享…（服务器不为 . 或 ?，即不接受 \\?\ 与 \\.\ 设备路径）。分隔符为 \ 或 /。`}},
		},
	}
}

// DeviceConstraints returns the constraint table of device.json. Its rules
// are those of the manifest fields the values come from.
func DeviceConstraints() Table {
	const device = "Device"
	var endpoint []bundle.Constraint
	for _, c := range bundle.Constraints() {
		if c.Object == "Endpoint" {
			endpoint = append(endpoint, c)
		}
	}
	return Table{
		Description: fileDescription("The parameters of the device that the daemon needs from the device bundle besides wg.key, without secrets. "+
			"Install writes it from a verified bundle and uninstall removes it; the daemon only reads it.",
			"Install replaces the whole file with the members this version knows, so unknown members do not survive it."),
		Fields: append([]bundle.Constraint{
			versionEntry(device),
			fromManifest(deviceIDRule, device, "device_id",
				"设备标识，同设备包的 device_id。"),
			fromManifest(vmHostnameRule, device, "vm_hostname",
				"工作区 VM 的主机名，同设备包的 vm_hostname。"),
			fromManifest(hubKeyRule, device, "hub_public_key",
				"Hub 的 WireGuard 公钥，32 字节的标准 base64，带填充；不得全为零（由客户端检查）。"),
			fromManifest(clientKeyRule, device, "client_public_key",
				"wg.key 的公钥，格式同 hub_public_key，用来判断 wg.key 与本文件是否配套；不得全为零，不得等于 hub_public_key（由客户端检查）。"),
			fromManifest(addressRule, device, "device_address",
				"设备的隧道内地址，IPv4 加 /32；不得等于 gateway 加 /32（由客户端检查）。"),
			fromManifest(gatewayRule, device, "gateway",
				"工作区的 IPv4 地址，隧道只路由到这一个地址。"),
			fromManifest(endpointsRule, device, "endpoints",
				"Hub 线路，顺序同设备包，第一项为默认；线路名不重复（由客户端检查）。"),
			fromManifest(mtuRule, device, "mtu",
				"隧道 MTU。设备包省略时为 1280。"),
			fromManifest(desktopRule, device, "desktop_url",
				"工作区桌面入口，同设备包的 desktop_url。"),
			fromManifest(leafRule, device, "tls_certificate_sha256",
				"桌面入口叶证书 DER 的 sha256，64 位小写 hex，同设备包；verify 用它比对证书指纹。"),
		}, endpoint...),
	}
}

// AntiRollbackConstraints returns the constraint table of antirollback.json.
func AntiRollbackConstraints() Table {
	const record = "AntiRollback"
	return Table{
		Description: fileDescription("The anti-rollback record: changed only after a signature has been verified, never lowered, and kept across uninstalls.",
			"Changes keep unknown members."),
		Fields: []bundle.Constraint{
			versionEntry(record),
			{Object: record, Field: "highest_release",
				Description: "已验证的最高发布版本，没有时为空字符串。"},
			{Object: record, Field: "rejected_releases",
				Description: "不得安装的发布版本，可为空数组。"},
			{Object: record, Field: "issued_at",
				Description: "每个设备见过的最高签发时间，用来拒绝更旧的设备包；可为空对象。"},
		},
		Maps: []MapConstraint{{Object: record, Field: "issued_at",
			Key: fromManifest(deviceIDRule, "", "",
				"设备标识，规则同设备包的 device_id。"),
			Value: fromManifest(issuedAtRule, "", "",
				"签发时间，UTC RFC 3339，精确到秒，无小数秒；须为真实的日期时间，年份不小于 1（由客户端检查）。"),
		}},
	}
}

// Examples returns the three files as this version writes them, for the
// schemas. They use documentation values only.
func Examples() (State, Device, AntiRollback) {
	const id = "demo"
	s := State{
		SchemaVersion:    schemaVersion,
		Route:            "主线路",
		AutoCheck:        true,
		Employee:         Employee{Kind: port.IdentityUID, Value: "501"},
		EmployeeStateDir: "/Users/employee/EmployeeWorkspace/remotecc/" + id,
	}
	d := Device{
		SchemaVersion:   schemaVersion,
		DeviceID:        id,
		VMHostname:      "oci-hub-" + id,
		HubPublicKey:    strings.Repeat("A", 42) + "E=",
		ClientPublicKey: strings.Repeat("A", 42) + "I=",
		DeviceAddress:   "198.51.100.20/32",
		Gateway:         "192.0.2.10",
		Endpoints: []bundle.Endpoint{
			{Name: "主线路", Host: "hub.example.com"},
			{Name: "备用线路", Host: "203.0.113.30"},
		},
		MTU:                  bundle.DefaultMTU,
		DesktopURL:           "https://192.0.2.10:8443/",
		TLSCertificateSHA256: strings.Repeat("0a", 32),
	}
	a := AntiRollback{
		SchemaVersion:    schemaVersion,
		HighestRelease:   "1.2.3",
		RejectedReleases: []string{"1.2.4"},
		IssuedAt:         map[string]string{id: "2026-11-20T08:00:00Z"},
	}
	return s, d, a
}
