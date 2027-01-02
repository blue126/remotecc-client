package state

import (
	"crypto/ecdh"
	"encoding/base64"
	"encoding/hex"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/blue126/remotecc-client/internal/core/bundle"
	"github.com/blue126/remotecc-client/internal/core/paths"
	"github.com/blue126/remotecc-client/internal/port"
)

// The Go types in this file are the definition of the state files. Every
// field without omitempty is required, and no field but schema_version is in
// two files. The
// SchemaVersion of a value that was read is the one of the file, at most the
// largest int; on writing it is ignored.

// State is what the daemon and install remember about the installation.
type State struct {
	SchemaVersion int `json:"schema_version"`
	// Route is the name of the chosen endpoint. It need not be one of the
	// current device.
	Route string `json:"route"`
	// AutoCheck says whether the daemon looks for updates by itself.
	AutoCheck bool `json:"auto_check"`
	// Employee is the registered employee.
	Employee Employee `json:"employee"`
	// EmployeeStateDir is the employee state directory.
	EmployeeStateDir string `json:"employee_state_dir"`
	// Switch is the last change of the running version by an update, as far
	// as something is still to be done or shown about it; nil without one. A
	// record that this version does not understand counts as none.
	Switch *Switch `json:"update_switch,omitempty"`
}

// SwitchPhase is how far a Switch is.
type SwitchPhase string

const (
	// SwitchTrying: current is about to point, or points, at the new version,
	// which has not passed its self-check.
	SwitchTrying SwitchPhase = "trying"
	// SwitchReturned: current is about to point, or points, at the previous
	// version again.
	SwitchReturned SwitchPhase = "returned"
)

// Switch is the record of an update that replaces the running version. It is
// written before current changes, each way, so that it and the version that
// starts say together what comes next.
type Switch struct {
	Phase SwitchPhase `json:"phase"`
	// From is the previous version and To the new one.
	From string `json:"from"`
	To   string `json:"to"`
	// Starts is how often To has started without passing its self-check.
	Starts int `json:"starts"`
	// Upset: the network or the route changed during the self-check, so that
	// it says nothing about To.
	Upset bool `json:"upset,omitempty"`
	// Judged: From, running again, has begun to find out whether To is to
	// blame. It does so once.
	Judged bool `json:"judged,omitempty"`
}

func (s Switch) valid() bool {
	name := func(v string) bool { return v != "" && utf8.ValidString(v) }
	return (s.Phase == SwitchTrying || s.Phase == SwitchReturned) && name(s.From) && name(s.To) && s.From != s.To && s.Starts >= 0
}

// Employee is a port.Identity in a file.
type Employee struct {
	Kind  port.IdentityKind `json:"kind"`
	Value string            `json:"value"`
}

// Identity returns the account.
func (e Employee) Identity() port.Identity { return port.Identity{Kind: e.Kind, Value: e.Value} }

// Device is what the daemon needs from the device bundle besides wg.key. It
// has no secrets. The formats are those of the bundle manifest.
type Device struct {
	SchemaVersion int    `json:"schema_version"`
	DeviceID      string `json:"device_id"`
	VMHostname    string `json:"vm_hostname"`
	HubPublicKey  string `json:"hub_public_key"`
	// ClientPublicKey belongs to wg.key. It shows whether wg.key and this
	// file belong together.
	ClientPublicKey string `json:"client_public_key"`
	// DeviceAddress is an IPv4 address with /32.
	DeviceAddress string `json:"device_address"`
	Gateway       string `json:"gateway"`
	// Endpoints are in the order of the manifest; the first is the default.
	Endpoints []bundle.Endpoint `json:"endpoints"`
	MTU       int               `json:"mtu"`
	// DesktopURL is the desktop entry of the workspace.
	DesktopURL string `json:"desktop_url"`
	// TLSCertificateSHA256 is the lower-case hex sha256 of the DER of the
	// leaf certificate of the desktop entry.
	TLSCertificateSHA256 string `json:"tls_certificate_sha256"`
}

// AntiRollback is what survives an uninstall.
type AntiRollback struct {
	SchemaVersion int `json:"schema_version"`
	// HighestRelease is the highest verified release, or empty.
	HighestRelease string `json:"highest_release"`
	// RejectedReleases are releases that must not be installed.
	RejectedReleases []string `json:"rejected_releases"`
	// FailedReleases are releases that could not connect once although the
	// version before could. The next time they are rejected.
	FailedReleases []string `json:"failed_releases,omitempty"`
	// IssuedAt is the highest issue time seen per device ID, as UTC RFC 3339
	// with seconds.
	IssuedAt map[string]string `json:"issued_at"`
}

const (
	maxRouteRunes  = 32
	maxStateDirLen = 1024
	keySize        = 32
	issuedLayout   = "2006-01-02T15:04:05Z"
)

// rule is a manifest constraint in the form the checks need it.
type rule struct {
	bundle.Constraint
	pattern *regexp.Regexp
}

func (r rule) matches(s string) bool {
	return r.pattern.MatchString(s) && (r.MaxLength == 0 || utf8.RuneCountInString(s) <= r.MaxLength)
}

// manifestRule returns the rule of a manifest field.
func manifestRule(object, field string) rule {
	for _, c := range bundle.Constraints() {
		if c.Object == object && c.Field == field {
			return rule{Constraint: c, pattern: regexp.MustCompile(c.Pattern)}
		}
	}
	panic("state: no constraint for " + object + "." + field)
}

var (
	deviceIDRule   = manifestRule("ManifestV3", "device_id")
	vmHostnameRule = manifestRule("ManifestV3", "vm_hostname")
	hubKeyRule     = manifestRule("ManifestV3", "wireguard_public_key")
	clientKeyRule  = manifestRule("ManifestV3", "client_wireguard_public_key")
	addressRule    = manifestRule("ManifestV3", "wireguard_address")
	gatewayRule    = manifestRule("ManifestV3", "ssh_gateway")
	endpointsRule  = manifestRule("ManifestV3", "endpoints")
	mtuRule        = manifestRule("ManifestV3", "mtu")
	issuedAtRule   = manifestRule("ManifestV3", "issued_at")
	desktopRule    = manifestRule("ManifestV3", "desktop_url")
	leafRule       = manifestRule("ManifestV3", "tls_certificate_sha256")
	hostRule       = manifestRule("Endpoint", "host")
)

// ---- state.json ----

func validRoute(s string) bool {
	n := utf8.RuneCountInString(s)
	return utf8.ValidString(s) && n >= 1 && n <= maxRouteRunes && !strings.ContainsFunc(s, unicode.IsControl)
}

func validStateDir(kind port.IdentityKind, dir string) bool {
	if !utf8.ValidString(dir) || len(dir) > maxStateDirLen || strings.ContainsRune(dir, 0) {
		return false
	}
	if kind == port.IdentitySID {
		return paths.IsWindowsAbs(dir)
	}
	return strings.HasPrefix(dir, "/")
}

func (s State) valid() bool {
	return validRoute(s.Route) && s.Employee.Identity().WellFormed() && validStateDir(s.Employee.Kind, s.EmployeeStateDir)
}

func (s State) encode() ([]byte, error) {
	s.SchemaVersion = schemaVersion
	return marshal(s)
}

// decodeState returns false when d is corrupt.
func decodeState(d document) (State, bool) {
	if !d.readable() {
		return State{}, false
	}
	s := State{SchemaVersion: d.version}
	employee, okEmployee := d.fields.object("employee")
	kind, okKind := employee.text("kind")
	s.Employee.Kind = port.IdentityKind(kind)
	var okValue, okRoute, okCheck, okDir bool
	s.Employee.Value, okValue = employee.text("value")
	s.Route, okRoute = d.fields.text("route")
	s.AutoCheck, okCheck = d.fields.flag("auto_check")
	s.EmployeeStateDir, okDir = d.fields.text("employee_state_dir")
	if !okEmployee || !okKind || !okValue || !okRoute || !okCheck || !okDir || !s.valid() {
		return State{}, false
	}
	s.Switch = decodeSwitch(d.fields)
	return s, true
}

// decodeSwitch returns the record of an update in fields, those of
// state.json; nil without one that this version understands.
func decodeSwitch(fields object) *Switch {
	o, ok := fields.object("update_switch")
	if !ok {
		return nil
	}
	phase, okPhase := o.text("phase")
	s := Switch{Phase: SwitchPhase(phase)}
	var okFrom, okTo, okStarts bool
	s.From, okFrom = o.text("from")
	s.To, okTo = o.text("to")
	s.Starts, okStarts = o.integer("starts")
	optional := func(name string) (value, ok bool) {
		if _, there := o[name]; !there {
			return false, true
		}
		return o.flag(name)
	}
	var okUpset, okJudged bool
	s.Upset, okUpset = optional("upset")
	s.Judged, okJudged = optional("judged")
	if !okPhase || !okFrom || !okTo || !okStarts || !okUpset || !okJudged || !s.valid() {
		return nil
	}
	return &s
}

// ---- device.json ----

// decodeKey decodes 32 bytes in canonical base64; encoding/base64 alone
// would skip line breaks.
func decodeKey(text string) (key [keySize]byte, ok bool) {
	raw, err := base64.StdEncoding.DecodeString(text)
	defer clear(raw)
	if err != nil || len(raw) != keySize || base64.StdEncoding.EncodeToString(raw) != text {
		return key, false
	}
	return [keySize]byte(raw), true
}

func validPublicKey(r rule, text string) bool {
	key, ok := decodeKey(text)
	return ok && r.matches(text) && key != [keySize]byte{}
}

func validEndpointName(name string) bool { return bundle.ValidEndpointName(name) }

// validHost reports whether host is an IPv4 address or a DNS name. When the
// last label is all digits, it has to be an address.
func validHost(host string) bool {
	if !hostRule.matches(host) {
		return false
	}
	last := host[strings.LastIndexByte(host, '.')+1:]
	if strings.Trim(last, "0123456789") != "" {
		return true
	}
	a, err := netip.ParseAddr(host)
	return err == nil && a.Is4()
}

func validEndpoints(list []bundle.Endpoint) bool {
	if len(list) < *endpointsRule.MinItems || len(list) > *endpointsRule.MaxItems {
		return false
	}
	names := map[string]bool{}
	for _, e := range list {
		if !validEndpointName(e.Name) || names[e.Name] || !validHost(e.Host) {
			return false
		}
		names[e.Name] = true
	}
	return true
}

func (d Device) valid() bool {
	return deviceIDRule.matches(d.DeviceID) && vmHostnameRule.matches(d.VMHostname) &&
		validPublicKey(hubKeyRule, d.HubPublicKey) && validPublicKey(clientKeyRule, d.ClientPublicKey) &&
		d.HubPublicKey != d.ClientPublicKey &&
		addressRule.matches(d.DeviceAddress) && gatewayRule.matches(d.Gateway) &&
		d.DeviceAddress != d.Gateway+"/32" &&
		validEndpoints(d.Endpoints) &&
		d.MTU >= *mtuRule.Minimum && d.MTU <= *mtuRule.Maximum &&
		desktopRule.matches(d.DesktopURL) && leafRule.matches(d.TLSCertificateSHA256)
}

func (d Device) encode() ([]byte, error) {
	d.SchemaVersion = schemaVersion
	return marshal(d)
}

// decodeDevice returns false when doc is corrupt.
func decodeDevice(doc document) (Device, bool) {
	if !doc.readable() {
		return Device{}, false
	}
	d := Device{SchemaVersion: doc.version}
	for name, field := range map[string]*string{
		"device_id":              &d.DeviceID,
		"vm_hostname":            &d.VMHostname,
		"hub_public_key":         &d.HubPublicKey,
		"client_public_key":      &d.ClientPublicKey,
		"device_address":         &d.DeviceAddress,
		"gateway":                &d.Gateway,
		"desktop_url":            &d.DesktopURL,
		"tls_certificate_sha256": &d.TLSCertificateSHA256,
	} {
		var ok bool
		if *field, ok = doc.fields.text(name); !ok {
			return Device{}, false
		}
	}
	var ok bool
	if d.MTU, ok = doc.fields.integer("mtu"); !ok {
		return Device{}, false
	}
	items, ok := doc.fields.array("endpoints")
	if !ok {
		return Device{}, false
	}
	for _, item := range items {
		o, ok := parseObject(item)
		name, okName := o.text("name")
		host, okHost := o.text("host")
		if !ok || !okName || !okHost {
			return Device{}, false
		}
		d.Endpoints = append(d.Endpoints, bundle.Endpoint{Name: name, Host: host})
	}
	if !d.valid() {
		return Device{}, false
	}
	return d, true
}

// DeviceFromBundle returns the device that b describes, or ErrInvalid. It
// keeps nothing of wg.key but its public key.
func DeviceFromBundle(b *bundle.Bundle) (Device, error) {
	if b == nil {
		return Device{}, ErrInvalid
	}
	client, ok := publicKeyOf(b.Root.WGKeyFile)
	if !ok {
		return Device{}, ErrInvalid
	}
	d := Device{
		SchemaVersion:        schemaVersion,
		DeviceID:             b.DeviceID,
		VMHostname:           b.VMHostname,
		HubPublicKey:         base64.StdEncoding.EncodeToString(b.Root.HubPublicKey[:]),
		ClientPublicKey:      base64.StdEncoding.EncodeToString(client),
		DeviceAddress:        b.Root.DeviceAddress.String(),
		Gateway:              b.Root.Gateway.String(),
		Endpoints:            slices.Clone(b.Root.Endpoints),
		MTU:                  b.Root.MTU,
		DesktopURL:           b.DesktopURL,
		TLSCertificateSHA256: hex.EncodeToString(b.TLSCertificateSHA256[:]),
	}
	if !d.valid() {
		return Device{}, ErrInvalid
	}
	return d, nil
}

// publicKeyOf returns the public key of a wg.key file.
func publicKeyOf(file bundle.Secret) ([]byte, bool) {
	content := file.Reveal()
	defer clear(content)
	text, ok := strings.CutSuffix(string(content), "\n")
	if !ok {
		return nil, false
	}
	key, ok := decodeKey(text)
	defer clear(key[:])
	if !ok {
		return nil, false
	}
	private, err := ecdh.X25519().NewPrivateKey(key[:])
	if err != nil {
		return nil, false
	}
	return private.PublicKey().Bytes(), true
}

// ---- antirollback.json ----

func parseIssuedAt(s string) (time.Time, bool) {
	t, err := time.Parse(issuedLayout, s)
	// The pattern is what excludes fractions of a second.
	return t, err == nil && issuedAtRule.matches(s) && t.Year() >= 1
}

func formatIssuedAt(t time.Time) (string, bool) {
	t = t.UTC()
	return t.Format(issuedLayout), t.Nanosecond() == 0 && t.Year() >= 1 && t.Year() <= 9999
}

func (a AntiRollback) valid() bool {
	for id, at := range a.IssuedAt {
		if _, ok := parseIssuedAt(at); !ok || !deviceIDRule.matches(id) {
			return false
		}
	}
	return true
}

// emptyAntiRollback is the record of a machine without one.
func emptyAntiRollback() document {
	return document{version: schemaVersion, fields: object{
		"schema_version":    []byte(strconv.Itoa(schemaVersion)),
		"highest_release":   quote(""),
		"rejected_releases": []byte("[]"),
		"issued_at":         []byte("{}"),
	}}
}

// decodeAntiRollback returns false when d is corrupt.
func decodeAntiRollback(d document) (AntiRollback, bool) {
	if !d.readable() {
		return AntiRollback{}, false
	}
	a := AntiRollback{SchemaVersion: d.version, IssuedAt: map[string]string{}}
	var ok bool
	if a.HighestRelease, ok = d.fields.text("highest_release"); !ok {
		return AntiRollback{}, false
	}
	if a.RejectedReleases, ok = d.fields.texts("rejected_releases"); !ok {
		return AntiRollback{}, false
	}
	if _, there := d.fields["failed_releases"]; there {
		if a.FailedReleases, ok = d.fields.texts("failed_releases"); !ok {
			return AntiRollback{}, false
		}
	}
	times, ok := d.fields.object("issued_at")
	if !ok {
		return AntiRollback{}, false
	}
	for id := range times {
		if a.IssuedAt[id], ok = times.text(id); !ok {
			return AntiRollback{}, false
		}
	}
	if !a.valid() {
		return AntiRollback{}, false
	}
	return a, true
}
