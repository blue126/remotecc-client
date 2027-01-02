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
	// Response, StatusData, LogsData and the argument types of the commands.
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
	const hello, request, response, status, logs = "Hello", "Request", "Response", "StatusData", "LogsData"
	maxRoutes := bundle.MaxEndpoints
	return ConstraintTable{
		Fields: []bundle.Constraint{
			{Object: hello, Field: "v", Pattern: versionPattern,
				Description: "Protocol version, major.minor, both decimal numbers without leading zeros. A different major version refuses the connection; a higher minor version is still compatible. This version is " + Version + "."},

			{Object: request, Field: "id", Pattern: idPattern,
				Description: "Request identifier: 1 to 64 visible ASCII characters (no space), echoed unchanged in the response."},
			{Object: request, Field: "cmd",
				Description: "Command name. An unknown command gets COMMAND_REJECTED."},
			{Object: request, Field: "args", Types: []string{"object", "null"},
				Description: "Command arguments. Missing or null means the empty object. The arguments of each command are in args.<command name> under $defs: they are closed and every value is a string; unknown arguments and repeated arguments (which a schema cannot express; the daemon checks them separately) both get COMMAND_REJECTED."},

			{Object: response, Field: "id", Pattern: idPattern,
				Description: "Identifier of the request answered; null when there is no valid identifier (for example the request cannot be parsed or the connection is refused)."},
			{Object: response, Field: "code", Pattern: codePattern,
				Description: "Result code; its meaning and next step are in result-codes.md. Adding result codes is a compatible change."},
			{Object: response, Field: "data", Types: []string{"object", "null"},
				Description: "Result data, an object or null; the data of status is $defs/status_data, that of logs $defs/logs_data."},
			{Object: response, Field: "next",
				Description: "Cursor of the next page, sent back unchanged as the cursor of logs; null when there is no next page."},

			{Object: status, Field: "version",
				Description: "Version of the daemon, SemVer."},
			{Object: status, Field: "device_id",
				Description: "The device the tunnel belongs to; without a tunnel, the device read most recently; null when reading failed or nothing has been read yet."},
			{Object: status, Field: "auto_check",
				Description: "Whether the daemon checks for updates automatically."},
			{Object: status, Field: "tunnel",
				Description: "Tunnel state: down (disconnected as requested), connecting (a tunnel is wanted but not yet up), up (the tunnel exists, which does not imply a handshake). More values may be added."},
			{Object: status, Field: "route",
				Description: "Name of the selected route; null without a tunnel. The route that carries the traffic is route_active."},
			{Object: status, Field: "last_handshake",
				Description: "Time of the tunnel's latest handshake, UTC RFC 3339, to the second; null when there is none or it is unknown."},
			{Object: status, Field: "employee_state_dir",
				Description: "Absolute path of the employee state directory, as in state.json; in the default layout its last component is the device_id, by which verify tells whether the daemon belongs to this device."},
			{Object: status, Field: "vm_hostname",
				Description: "Workspace host name of the device named by device_id, as vm_hostname in the device bundle; null when device_id is null."},
			{Object: status, Field: "tls_certificate_sha256",
				Description: "sha256 of the DER of the desktop entry's leaf certificate of the device named by device_id, 64 lower-case hex digits, as in the device bundle; null when device_id is null."},
			{Object: status, Field: "desktop_url",
				Description: "Desktop entry of the device named by device_id, as desktop_url in the device bundle; null when device_id is null."},
			{Object: status, Field: "pending_update",
				Description: "Version (SemVer) of an update that waits to be installed; null when there is none."},
			{Object: status, Field: "routes", MaxItems: &maxRoutes,
				Description: "Names of the routes of the device named by device_id, in the order of the device bundle (the first is the default); null when device_id is null. A client switches routes with route and one of these names."},
			{Object: status, Field: "route_active",
				Description: "Name of the route that carries the traffic of the tunnel; null without a tunnel. It differs from route while the daemon falls back from 加速 to 普通, and stays 普通 while it probes 加速. Absent from a daemon before Story 7.3."},
			{Object: status, Field: "accel_join",
				Description: "State of joining the route 加速: joining (dialled, neither joined nor failed yet), joined (a handshake over 加速 completed), failed (probing failed for 10 minutes; the daemon stays on 普通 and goes on probing), none (another route is selected, there is no tunnel, or the device does not have both routes). Absent from a daemon before Story 7.3. More values may be added."},
			{Object: status, Field: "problem", Pattern: codePattern,
				Description: "Result code for why there is no tunnel although one is wanted, when the employee can do something about it: ROUTE_CONFLICT (another network interface holds the workspace or device address; the daemon connects again by itself once it is free). null otherwise. Absent from a daemon before Story 2.2. More codes may be added."},
			{Object: status, Field: "update_problem", Pattern: codePattern,
				Description: "Result code for what went wrong with the last update: UPDATE_ROLLED_BACK (the new version did not connect after the switch, and the previous one runs again), until an update waits to be installed, which may be the same version again. It does not depend on the tunnel. null otherwise. Absent from a daemon before Story 4.4. More codes may be added."},

			{Object: logs, Field: "lines",
				Description: "Whole lines of the daemon's log, oldest first, without their newlines; each is a JSON object as the daemon wrote it. Empty when there is no log."},
			{Object: logs, Field: "truncated",
				Description: "true when the only line of this page is longer than a page and just its beginning is given; the next page goes on with the line after it."},

			{Object: "RouteArgs", Field: "name", Pattern: routeNamePattern, MaxLength: bundle.MaxEndpointNameRunes,
				Description: "Route name: 1 to 32 code points, no white space or control characters (white space other than the space is checked separately by the daemon); looked up among the current device's routes by equality only."},
			{Object: "AutoCheckArgs", Field: "state", Enum: []string{string(SwitchOn), string(SwitchOff)},
				Description: "Turns automatic update checks on or off."},
			{Object: "LogsArgs", Field: "cursor", Pattern: cursorPattern,
				Description: "The next of the previous page's response: 1 to 64 characters from A-Z, a-z, 0-9, _ and -; absent for the first page."},
		},
		Commands: []CommandConstraint{
			{CmdStatus, "Queries the daemon's status; the data is status_data."},
			{CmdUp, "Connects the tunnel and waits for the handshake."},
			{CmdDown, "Disconnects the tunnel."},
			{CmdRoute, "Selects a route."},
			{CmdCheckUpdate, "Checks for updates."},
			{CmdApplyUpdate, "Installs an update."},
			{CmdSetAutoCheck, "Turns automatic update checks on or off."},
			{CmdLogs, "Fetches one page of the daemon's recent log, oldest first; the data is logs_data. Without a cursor it starts with the first whole line of the last 256 KiB; following next leads to the end the log had at that request. A cursor that is invalid, of an earlier run of the daemon, or whose file has been rotated away gets COMMAND_REJECTED."},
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
	routes := []string{route, "备用线路"}
	status, ok := success("3", Result{Code: codes.OK, Data: StatusData{
		Version:              "1.2.3",
		DeviceID:             &device,
		AutoCheck:            true,
		Tunnel:               TunnelStateUp,
		Route:                &route,
		LastHandshake:        &handshake,
		EmployeeStateDir:     "/Users/employee/.remotecc/" + device,
		VMHostname:           &vmHostname,
		TLSCertificateSHA256: &leaf,
		DesktopURL:           &desktop,
		Routes:               &routes,
		RouteActive:          &route,
		AccelJoin:            AccelJoinNone,
	}})
	if !ok {
		panic("control: the status example does not encode")
	}
	logs, ok := success("5", Result{Code: codes.OK, Data: LogsData{
		Lines: []string{`{"time":"2026-11-20T08:00:00Z","level":"INFO","msg":"tunnel_up"}`},
	}})
	if !ok {
		panic("control: the logs example does not encode")
	}
	lines := [][]byte{
		mustEncode(Hello{V: Version}),
		mustEncode(Request{ID: "1", Cmd: CmdStatus}),
		mustEncode(Request{ID: "2", Cmd: CmdRoute, Args: encodeArgs(RouteArgs{Name: route})}),
		status,
		mustEncode(Request{ID: "4", Cmd: CmdSetAutoCheck, Args: encodeArgs(AutoCheckArgs{State: SwitchOff})}),
		mustEncode(Request{ID: "5", Cmd: CmdLogs, Args: encodeArgs(LogsArgs{})}),
		logs,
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
