package control

import (
	"encoding/json"
	"strings"

	"github.com/blue126/remotecc-client/internal/core/bundle"
	"github.com/blue126/remotecc-client/internal/core/codes"
)

// ConstraintTable is what docs/contracts/control-v1.schema.json adds to the
// message types and to Commands(). JSON names, types, optionality and
// nesting come from the types; the table only adds restrictions and Chinese
// descriptions.
//
// Every rule accepts at least what the code accepts: a value the schema
// refuses but the daemon takes would mislead. What a portable rule cannot
// express is only described, and checked by the code.
type ConstraintTable struct {
	// Fields has exactly one entry for every field of Hello, Request,
	// Response, StatusData and the argument types of the commands.
	Fields []bundle.Constraint
	// Commands has exactly one entry for every command.
	Commands []CommandConstraint
}

// CommandConstraint describes one command in the schema.
type CommandConstraint struct {
	// Name is the name of the command.
	Name string
	// Description is the Chinese text published in the schema.
	Description string
}

// Patterns of the table. They follow ECMA-262, as JSON Schema requires: a
// pattern is anchored to match the whole value, and a trailing line feed
// never matches. They use only syntax RE2 shares, so the Go tests apply
// them as they are, and they count only ASCII characters, which every
// engine counts alike.
const (
	// idPattern is exactly validID: 1 to 64 visible ASCII characters.
	idPattern = `^[!-~]{1,64}$`
	// versionPattern is the shape parseHello accepts, whatever the major
	// version.
	versionPattern = `^(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)$`
	// routeNamePattern refuses only control characters and the space, which
	// validRouteName refuses too; other white space is left to the code.
	routeNamePattern = `^[^\x00-\x20\x7f-\x9f]+$`
	// cursorPattern is exactly validCursor.
	cursorPattern = `^[A-Za-z0-9_-]{1,64}$`
	// codePattern is the shape of every result code; the list of codes is in
	// result-codes.md and may grow.
	codePattern = `^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)*$`
)

// Constraints returns the constraint table of the control schema.
func Constraints() ConstraintTable {
	const hello, request, response, status = "Hello", "Request", "Response", "StatusData"
	return ConstraintTable{
		Fields: []bundle.Constraint{
			{Object: hello, Field: "v", Pattern: versionPattern,
				Description: "协议版本，主版本.次版本，均为无前导零的十进制数。主版本不同即拒绝连接，次版本更高仍兼容；本版本为 " + Version + "。"},

			{Object: request, Field: "id", Pattern: idPattern,
				Description: "请求标识，1 到 64 个可见 ASCII 字符（不含空格），原样出现在响应中。"},
			{Object: request, Field: "cmd",
				Description: "命令名。未知命令得到 COMMAND_REJECTED。"},
			{Object: request, Field: "args", Types: []string{"object", "null"},
				Description: "命令参数。缺省或为 null 时等于空对象。各命令的参数见 $defs 中的 args.<命令名>：参数封闭，值都是字符串；未知参数与重复参数（schema 无法表达，由守护进程另行检查）都得到 COMMAND_REJECTED。"},

			{Object: response, Field: "id", Pattern: idPattern,
				Description: "所答请求的标识；没有合法标识时（如请求无法解析、连接被拒绝）为 null。"},
			{Object: response, Field: "code", Pattern: codePattern,
				Description: "结果码，含义与下一步见 result-codes.md；新增结果码是兼容变化。"},
			{Object: response, Field: "data", Types: []string{"object", "null"},
				Description: "结果数据，对象或 null；status 的数据见 $defs/status_data。"},
			{Object: response, Field: "next",
				Description: "下一页的游标，作为 logs 的 cursor 原样发回；没有下一页时为 null。"},

			{Object: status, Field: "version",
				Description: "守护进程的版本，SemVer。"},
			{Object: status, Field: "device_id",
				Description: "隧道所属的设备；没有隧道时为最近读到的设备；读取失败或尚未读取时为 null。"},
			{Object: status, Field: "auto_check",
				Description: "守护进程是否自动检查更新。"},
			{Object: status, Field: "tunnel",
				Description: "隧道状态：down（按要求断开）、connecting（应有隧道但尚未建立）、up（隧道在，不代表有握手）。取值可增。"},
			{Object: status, Field: "route",
				Description: "隧道所用线路的名称；没有隧道时为 null。"},
			{Object: status, Field: "last_handshake",
				Description: "隧道最近一次握手的时间，UTC RFC 3339，精确到秒；没有或未知时为 null。"},
			{Object: status, Field: "employee_state_dir",
				Description: "员工状态目录的绝对路径，同 state.json；默认布局下最后一级目录名是 device_id，verify 据此判断守护进程是否属于本设备。"},
			{Object: status, Field: "vm_hostname",
				Description: "device_id 所指设备的工作区主机名，同设备包的 vm_hostname；device_id 为 null 时为 null。"},
			{Object: status, Field: "tls_certificate_sha256",
				Description: "device_id 所指设备的桌面入口叶证书 DER 的 sha256，64 位小写 hex，同设备包；device_id 为 null 时为 null。"},
			{Object: status, Field: "desktop_url",
				Description: "device_id 所指设备的桌面入口，同设备包的 desktop_url；device_id 为 null 时为 null。"},

			{Object: "RouteArgs", Field: "name", Pattern: routeNamePattern, MaxLength: bundle.MaxEndpointNameRunes,
				Description: "线路名，1 到 32 个码点，不含空白与控制字符（空格以外的空白由守护进程另行检查）；只按相等查找当前设备的线路。"},
			{Object: "AutoCheckArgs", Field: "state", Enum: []string{string(SwitchOn), string(SwitchOff)},
				Description: "打开或关闭自动检查更新。"},
			{Object: "LogsArgs", Field: "cursor", Pattern: cursorPattern,
				Description: "上一页响应的 next，1 到 64 个 A-Z、a-z、0-9、_ 与 - 字符；第一页不带。"},
		},
		Commands: []CommandConstraint{
			{CmdStatus, "查询守护进程的状态，数据见 status_data。"},
			{CmdUp, "连接隧道，并等待握手。"},
			{CmdDown, "断开隧道。"},
			{CmdRoute, "选择线路。"},
			{CmdCheckUpdate, "检查更新。"},
			{CmdApplyUpdate, "安装更新。"},
			{CmdSetAutoCheck, "打开或关闭自动检查更新。"},
			{CmdLogs, "取一页日志。"},
		},
	}
}

// Examples returns lines of both sides as this version writes them, newline
// excluded, for the schema. They use documentation values only.
func Examples() []json.RawMessage {
	route := "主线路"
	device := "demo"
	handshake := "2026-11-20T08:00:00Z"
	vmHostname := "oci-hub-" + device
	leaf := strings.Repeat("0a", 32)
	desktop := "https://192.0.2.10:8443/"
	status, ok := success("3", Result{Code: codes.OK, Data: StatusData{
		Version:              "1.2.3",
		DeviceID:             &device,
		AutoCheck:            true,
		Tunnel:               TunnelStateUp,
		Route:                &route,
		LastHandshake:        &handshake,
		EmployeeStateDir:     "/Users/employee/EmployeeWorkspace/remotecc/" + device,
		VMHostname:           &vmHostname,
		TLSCertificateSHA256: &leaf,
		DesktopURL:           &desktop,
	}})
	if !ok {
		panic("control: the status example does not encode")
	}
	lines := [][]byte{
		mustEncode(Hello{V: Version}),
		mustEncode(Request{ID: "1", Cmd: CmdStatus}),
		mustEncode(Request{ID: "2", Cmd: CmdRoute, Args: encodeArgs(RouteArgs{Name: route})}),
		status,
		mustEncode(Request{ID: "4", Cmd: CmdSetAutoCheck, Args: encodeArgs(AutoCheckArgs{State: SwitchOff})}),
		mustEncode(Request{ID: "5", Cmd: CmdLogs, Args: encodeArgs(LogsArgs{})}),
		failure(nil, codes.CommandRejected),
	}
	out := make([]json.RawMessage, len(lines))
	for i, l := range lines {
		out[i] = json.RawMessage(l[:len(l)-1])
	}
	return out
}

// encodeArgs returns the JSON object of typed arguments.
func encodeArgs[A Args](args A) json.RawMessage {
	line := mustEncode(args)
	return json.RawMessage(line[:len(line)-1])
}

func mustEncode(v any) []byte {
	line, err := encode(v)
	if err != nil {
		panic("control: " + err.Error())
	}
	return line
}
