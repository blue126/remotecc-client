package bundle

import (
	"archive/zip"
	"crypto/sha256"
	"io"
	"net/netip"
	"time"

	"github.com/blue126/remotecc-client/internal/core/codes"
	"github.com/blue126/remotecc-client/internal/core/trust"
)

// Layer is a validation layer of the device bundle contract. The first one
// that fails decides the result code.
type Layer int

// Validation layers in the order they run.
const (
	LayerOuterDigest Layer = 1 + iota
	LayerZip
	LayerSignature
	LayerRawJSON
	LayerSchema
	LayerContent
)

// String returns the layer's name in the contract vectors.
func (l Layer) String() string {
	switch l {
	case LayerOuterDigest:
		return "outer-digest"
	case LayerZip:
		return "zip-structure"
	case LayerSignature:
		return "signature"
	case LayerRawJSON:
		return "raw-json"
	case LayerSchema:
		return "schema"
	case LayerContent:
		return "content"
	}
	return "unknown"
}

// Error is why a bundle was rejected. All of its text is fixed or a name
// from the contract; nothing in it comes from the bundle.
type Error struct {
	Code  codes.Code
	Layer Layer
	// Where is the contract name of the offending file or manifest field.
	Where string
	// Reason is a fixed explanation.
	Reason string
}

func (e *Error) Error() string {
	return "device bundle: " + e.Layer.String() + ": " + e.Where + ": " + e.Reason
}

func invalidBundle(l Layer, where, reason string) *Error {
	return &Error{Code: codes.BundleInvalid, Layer: l, Where: where, Reason: reason}
}

func invalidManifest(l Layer, where, reason string) *Error {
	return &Error{Code: codes.ManifestInvalid, Layer: l, Where: where, Reason: reason}
}

func unsupportedManifest(where string) *Error {
	return &Error{Code: codes.ManifestUnsupported, Layer: LayerRawJSON, Where: where, Reason: "unsupported version"}
}

// Bundle is an accepted device bundle.
type Bundle struct {
	DeviceID             string
	IssuedAt             time.Time
	VMHostname           string
	DesktopURL           string
	TLSCertificateSHA256 [sha256.Size]byte
	Root                 RootPart
	Employee             EmployeePart
}

// RootPart is what only root may hold. It has no ssh private key.
type RootPart struct {
	// WGKeyFile is wg.key, byte for byte.
	WGKeyFile    Secret
	HubPublicKey [key32Size]byte
	// DeviceAddress is the device's address in the tunnel, a /32.
	DeviceAddress netip.Prefix
	Gateway       netip.Addr
	TunnelName    string
	// Endpoints has at least one entry; the first is the default.
	Endpoints []Endpoint
	MTU       int
}

// EmployeePart is what goes to the employee's account. It has no WireGuard
// private key.
type EmployeePart struct {
	// SSHKeyFile is client-key, byte for byte.
	SSHKeyFile Secret
	// KnownHosts is known_hosts, byte for byte.
	KnownHosts []byte
	DeviceID   string
	SSHAlias   string
	SSHUser    string
	Gateway    netip.Addr
	VMHostname string
	MoshPorts  string
}

// opener runs the layers. Its fields are the steps tests observe.
type opener struct {
	openEntry func(*zip.File) (io.ReadCloser, error)
	verify    func(keys trust.BundleKeys, manifest, signature []byte) error
	// parse is the first step that reads the manifest as JSON.
	parse func(manifest []byte) (*value, *Error)
}

func newOpener() opener {
	return opener{openEntry: (*zip.File).Open, verify: trust.BundleKeys.Verify, parse: parseJSON}
}

// Open checks a delivered device bundle and splits it into its two parts.
// zipData and digest are the contents of device-bundle.zip and
// device-bundle.sha256; keys are the keys a bundle may be signed with. It
// has no side effects. A rejected bundle is a nil *Bundle and an *Error.
func Open(zipData, digest []byte, keys trust.BundleKeys) (*Bundle, error) {
	b, err := newOpener().open(zipData, digest, keys)
	if err != nil {
		return nil, err
	}
	return b, nil
}

func (o opener) open(zipData, digest []byte, keys trust.BundleKeys) (*Bundle, *Error) {
	if err := checkOuter(zipData, digest); err != nil {
		return nil, err
	}
	files, err := readContainer(zipData, o.openEntry)
	if err != nil {
		return nil, err
	}
	// The bytes that were verified are the bytes that get parsed.
	raw := files[FileManifest]
	if o.verify(keys, raw, files[FileSignature]) != nil {
		return nil, &Error{Code: codes.BundleSignatureInvalid, Layer: LayerSignature, Where: FileSignature, Reason: "signature is not valid"}
	}
	root, err := o.parse(raw)
	if err != nil {
		return nil, err
	}
	if err := checkVersion(root); err != nil {
		return nil, err
	}
	m, err := decodeManifest(root)
	if err != nil {
		return nil, err
	}
	return checkContent(m, files)
}
