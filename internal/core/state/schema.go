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
		Description: fmt.Sprintf("Major version of the file format, an integer, at least %d; missing or lower means the file is corrupt. This version writes %d. A file of a higher version is still read by the fields this version knows, but only read, never overwritten.", schemaVersion, schemaVersion)}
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
	const state, employee, record = "State", "Employee", "Switch"
	return Table{
		Description: fileDescription("What the daemon and install remember about the installation. While the daemon runs, only the daemon writes it.",
			"Changes of the route, of auto_check or of update_switch keep unknown members; install replaces the whole file with the members this version knows."),
		Fields: []bundle.Constraint{
			versionEntry(state),
			{Object: state, Field: "route", Pattern: routePattern, MaxLength: maxRouteRunes,
				Description: fmt.Sprintf("Name of the selected route: 1 to %d code points, no control characters; may contain the space and other white space. It need not be a route of the current device.", maxRouteRunes)},
			{Object: state, Field: "auto_check",
				Description: "Whether the daemon checks for updates automatically."},
			{Object: state, Field: "employee",
				Description: "Account of the registered employee."},
			{Object: state, Field: "employee_state_dir",
				Description: fmt.Sprintf("Absolute path of the employee state directory, computed and recorded by install; no NUL, at most %d bytes of UTF-8 (not expressed by the schema; the client checks it). Its shape depends on employee.kind, see allOf.", maxStateDirLen)},
			{Object: state, Field: "update_switch",
				Description: "Record of an update that has replaced the running version, or was undone; absent when there is nothing left to do or to show about it. Written before the link current changes, each way. One that a version does not understand (another phase, a member of another type) counts as absent for it, and does not make the file corrupt. See releases.md."},

			{Object: record, Field: "phase",
				Description: "trying: current points at the new version, or is about to, and that version has not passed its self-check; returned: current points at the previous version again, or is about to. Later versions may add others."},
			{Object: record, Field: "from",
				Description: "The previous version, SemVer; the one to return to."},
			{Object: record, Field: "to",
				Description: "The new version, SemVer; not equal to from (checked by the client)."},
			{Object: record, Field: "starts",
				Description: "How often the new version has started without passing its self-check, at least 0. The 4th start returns to the previous version."},
			{Object: record, Field: "upset",
				Description: "true when the network or the route changed during the self-check, which then says nothing about the new version. Absent means false."},
			{Object: record, Field: "judged",
				Description: "true once the previous version, running again, has begun to find out whether the new one is to blame; it does so once. Absent means false."},

			{Object: employee, Field: "kind", Enum: []string{string(port.IdentityUID), string(port.IdentitySID)},
				Description: "Form of the account ID: uid is a numeric Unix user ID, sid a Windows security identifier."},
			{Object: employee, Field: "value",
				Description: "Account ID; its form depends on kind, see allOf."},
		},
		Kinds: []KindConstraint{
			{Kind: port.IdentityUID,
				Value: bundle.Constraint{Pattern: uidPattern,
					Description: "Unix user ID: a decimal number without leading zeros, at most 4294967294 (the schema limits only the number of digits; the client checks the value)."},
				StateDir: bundle.Constraint{Pattern: unixDirPattern,
					Description: "Absolute path starting with /."}},
			{Kind: port.IdentitySID,
				Value: bundle.Constraint{Pattern: sidPattern,
					Description: "String form of a SID, S-1-<identifier authority>-<subauthority>…, every part a decimal number without leading zeros: the identifier authority at most 2^48-1, 1 to 15 subauthorities, each at most 2^32-1 (the schema limits only the number of digits and parts; the client checks the values)."},
				StateDir: bundle.Constraint{Pattern: windowsDirPattern,
					Description: `Windows absolute path: starting with a drive letter, a colon and a separator (such as C:\Users\e), or a UNC path \\server\share… (the server is not . or ?, so \\?\ and \\.\ device paths are refused). The separator is \ or /.`}},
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
				"Device identifier, as device_id in the device bundle."),
			fromManifest(vmHostnameRule, device, "vm_hostname",
				"Host name of the workspace VM, as vm_hostname in the device bundle."),
			fromManifest(hubKeyRule, device, "hub_public_key",
				"WireGuard public key of the Hub: standard base64 of 32 bytes, with padding; must not be all zeros (checked by the client)."),
			fromManifest(clientKeyRule, device, "client_public_key",
				"Public key of wg.key, in the format of hub_public_key, used to tell whether wg.key and this file belong together; must not be all zeros and must not equal hub_public_key (checked by the client)."),
			fromManifest(addressRule, device, "device_address",
				"Address of the device inside the tunnel, IPv4 followed by /32; must not equal gateway followed by /32 (checked by the client)."),
			fromManifest(gatewayRule, device, "gateway",
				"IPv4 address of the workspace; the tunnel routes to this one address only."),
			fromManifest(endpointsRule, device, "endpoints",
				"Hub routes, in the order of the device bundle; the first is the default. Route names are unique (checked by the client)."),
			fromManifest(mtuRule, device, "mtu",
				"Tunnel MTU. 1280 when the device bundle omits it."),
			fromManifest(desktopRule, device, "desktop_url",
				"Desktop entry of the workspace, as desktop_url in the device bundle."),
			fromManifest(leafRule, device, "tls_certificate_sha256",
				"sha256 of the DER of the desktop entry's leaf certificate, 64 lower-case hex digits, as in the device bundle; verify compares the certificate fingerprint with it."),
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
				Description: "Highest verified release version; the empty string when there is none."},
			{Object: record, Field: "rejected_releases",
				Description: "Release versions that must not be installed; may be an empty array."},
			{Object: record, Field: "failed_releases",
				Description: "Release versions that could not connect once, in a trial run or a self-check, although the version before could. The next time, such a version is added to rejected_releases. Absent means an empty array."},
			{Object: record, Field: "issued_at",
				Description: "Highest issue time seen for each device, used to refuse older device bundles; may be an empty object."},
		},
		Maps: []MapConstraint{{Object: record, Field: "issued_at",
			Key: fromManifest(deviceIDRule, "", "",
				"Device identifier, with the rules of device_id in the device bundle."),
			Value: fromManifest(issuedAtRule, "", "",
				"Issue time, UTC RFC 3339, to the second, without fractional seconds; must be a real date and time with a year of at least 1 (checked by the client)."),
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
		EmployeeStateDir: "/Users/employee/.remotecc/" + id,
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
		FailedReleases:   []string{"1.2.5"},
		IssuedAt:         map[string]string{id: "2026-11-20T08:00:00Z"},
	}
	return s, d, a
}
