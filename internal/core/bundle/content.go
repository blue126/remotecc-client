package bundle

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"net/netip"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	sshKeyType = "ssh-ed25519"
	pemType    = "OPENSSH PRIVATE KEY"
	pemBegin   = "-----BEGIN " + pemType + "-----\n"
	pemEnd     = "\n-----END " + pemType + "-----\n"

	// Layout of the openssh-key-v1 structure of one unencrypted ed25519
	// key: every field before the comment has a fixed size.
	sshKeyMagic  = "openssh-key-v1\x00"
	sshCheckAt   = 98
	sshSeedAt    = 161
	sshCommentAt = 229 // after its 4-byte length
	sshBlockSize = 8

	desktopPort  = "8443"
	issuedLayout = "2006-01-02T15:04:05Z"
	key32Size    = 32
)

// checkContent is layer 6, in contract order: digests of the inner files,
// the files themselves, then the rules a schema cannot express. It returns
// the accepted bundle.
func checkContent(m *ManifestV3, files map[string][]byte) (*Bundle, *Error) {
	for _, f := range []struct{ name, want string }{
		{FileClientKey, m.FilesSHA256.ClientKey},
		{FileKnownHosts, m.FilesSHA256.KnownHosts},
		{FileWGKey, m.FilesSHA256.WGKey},
	} {
		if sum := sha256.Sum256(files[f.name]); hex.EncodeToString(sum[:]) != f.want {
			return nil, invalidBundle(LayerContent, f.name, "does not match files_sha256")
		}
	}

	if !validKnownHosts(files[FileKnownHosts], m.SSHGateway) {
		return nil, invalidBundle(LayerContent, FileKnownHosts, "not one ssh-ed25519 line for ssh_gateway")
	}
	wgPublic, ok := wgPublicKey(files[FileWGKey])
	if !ok {
		return nil, invalidBundle(LayerContent, FileWGKey, "not a WireGuard private key")
	}
	if !validClientKey(files[FileClientKey]) {
		return nil, invalidBundle(LayerContent, FileClientKey, "not an unencrypted OpenSSH ed25519 private key")
	}

	bad := func(field, reason string) (*Bundle, *Error) {
		return nil, invalidManifest(LayerContent, field, reason)
	}
	issuedAt, err := time.Parse(issuedLayout, m.IssuedAt)
	if err != nil || issuedAt.Year() < 1 {
		return bad("issued_at", "not a real date and time")
	}
	names := map[string]bool{}
	for _, e := range m.Endpoints {
		if !validEndpointName(e.Name) {
			return bad("endpoints.name", "wrong length or characters")
		}
		if names[e.Name] {
			return bad("endpoints.name", "not unique")
		}
		names[e.Name] = true
		if !validHost(e.Host) {
			return bad("endpoints.host", "numeric last label outside an IPv4 address")
		}
	}
	if m.SSHAlias != SSHAliasPrefix+m.DeviceID {
		return bad("ssh_alias", "not derived from device_id")
	}
	if m.TunnelName != TunnelName(m.DeviceID) {
		return bad("tunnel_name", "not derived from device_id")
	}
	if m.DesktopURL != "https://"+m.SSHGateway+":"+desktopPort+"/" {
		return bad("desktop_url", "not derived from ssh_gateway")
	}
	gateway, err := netip.ParseAddr(m.SSHGateway)
	if err != nil {
		return bad("ssh_gateway", "not an IPv4 address")
	}
	device, err := netip.ParsePrefix(m.WireGuardAddress)
	if err != nil {
		return bad("wireguard_address", "not an IPv4 address with /32")
	}
	if a := device.Addr(); a == gateway || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsMulticast() || a.IsUnspecified() {
		return bad("wireguard_address", "not usable as a device address")
	}
	hubKey, ok := decodeKey32(m.WireGuardPublicKey)
	if !ok {
		return bad("wireguard_public_key", "not a WireGuard key")
	}
	if m.ClientWireGuardPublicKey != base64.StdEncoding.EncodeToString(wgPublic) {
		return bad("client_wireguard_public_key", "does not belong to wg.key")
	}
	leaf, err := hex.DecodeString(m.TLSCertificateSHA256)
	if err != nil || len(leaf) != sha256.Size {
		return bad("tls_certificate_sha256", "not a sha256")
	}

	mtu := DefaultMTU
	if m.MTU != nil {
		mtu = *m.MTU
	}
	return &Bundle{
		DeviceID:             m.DeviceID,
		IssuedAt:             issuedAt,
		VMHostname:           m.VMHostname,
		DesktopURL:           m.DesktopURL,
		TLSCertificateSHA256: [sha256.Size]byte(leaf),
		Root: RootPart{
			WGKeyFile:     NewSecret(files[FileWGKey]),
			HubPublicKey:  [key32Size]byte(hubKey),
			DeviceAddress: device,
			Gateway:       gateway,
			TunnelName:    m.TunnelName,
			Endpoints:     m.Endpoints,
			MTU:           mtu,
		},
		Employee: EmployeePart{
			SSHKeyFile: NewSecret(files[FileClientKey]),
			KnownHosts: bytes.Clone(files[FileKnownHosts]),
			DeviceID:   m.DeviceID,
			SSHAlias:   m.SSHAlias,
			SSHUser:    m.SSHUser,
			Gateway:    gateway,
			VMHostname: m.VMHostname,
			MoshPorts:  m.MoshPorts,
		},
	}, nil
}

// decodeBase64 decodes standard padded base64 in its canonical encoding
// only; encoding/base64 alone would skip line breaks.
func decodeBase64(text string) ([]byte, bool) {
	raw, err := base64.StdEncoding.DecodeString(text)
	if err != nil || base64.StdEncoding.EncodeToString(raw) != text {
		return nil, false
	}
	return raw, true
}

func decodeKey32(text string) ([]byte, bool) {
	raw, ok := decodeBase64(text)
	return raw, ok && len(raw) == key32Size
}

// validKnownHosts accepts exactly "<gateway> ssh-ed25519 <base64>" and LF.
func validKnownHosts(data []byte, gateway string) bool {
	text, ok := strings.CutPrefix(string(data), gateway+" "+sshKeyType+" ")
	if !ok {
		return false
	}
	if text, ok = strings.CutSuffix(text, "\n"); !ok {
		return false
	}
	blob, ok := decodeBase64(text)
	prefix := appendSSHString(nil, []byte(sshKeyType))
	prefix = binary.BigEndian.AppendUint32(prefix, ed25519.PublicKeySize)
	return ok && len(blob) == len(prefix)+ed25519.PublicKeySize && bytes.HasPrefix(blob, prefix)
}

// wgPublicKey returns the public key of a wg.key file.
func wgPublicKey(data []byte) ([]byte, bool) {
	text, ok := strings.CutSuffix(string(data), "\n")
	if !ok {
		return nil, false
	}
	raw, ok := decodeKey32(text)
	if !ok {
		return nil, false
	}
	priv, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return nil, false
	}
	return priv.PublicKey().Bytes(), true
}

// validClientKey accepts one OpenSSH ed25519 private key without passphrase
// and nothing around it.
func validClientKey(data []byte) bool {
	// Four markers: pem.Decode skips what it cannot parse, so a second
	// BEGIN or END line has to be counted.
	if !bytes.HasPrefix(data, []byte(pemBegin)) || !bytes.HasSuffix(data, []byte(pemEnd)) ||
		bytes.Count(data, []byte("-----")) != 4 || bytes.IndexByte(data, '\r') >= 0 {
		return false
	}
	block, rest := pem.Decode(data)
	if block == nil || block.Type != pemType || len(block.Headers) != 0 || len(rest) != 0 ||
		len(data) < len(pemBegin)+len(pemEnd) {
		return false
	}
	// pem.Decode does not decode strictly: it accepts set unused bits in the
	// last base64 quantum, which OpenSSH refuses. Line feeds are ignored.
	body := data[len(pemBegin) : len(data)-len(pemEnd)]
	if _, err := base64.StdEncoding.Strict().DecodeString(string(body)); err != nil {
		return false
	}
	// Rebuild the whole structure from what may vary and compare: OpenSSH
	// refuses public keys that do not fit the seed, bytes after the
	// structure and wrong padding.
	blob := block.Bytes
	if len(blob) < sshCommentAt {
		return false
	}
	n := binary.BigEndian.Uint32(blob[sshCommentAt-4:])
	if uint64(n) > uint64(len(blob)-sshCommentAt) {
		return false
	}
	check, seed := blob[sshCheckAt:sshCheckAt+4], blob[sshSeedAt:sshSeedAt+ed25519.SeedSize]
	comment := blob[sshCommentAt : sshCommentAt+int(n)]
	return bytes.Equal(blob, sshKeyBlob(check, seed, comment))
}

// sshKeyBlob builds the openssh-key-v1 structure of one ed25519 key without
// passphrase, as ssh-keygen does.
func sshKeyBlob(check, seed, comment []byte) []byte {
	key := ed25519.NewKeyFromSeed(seed)
	pub := key[ed25519.SeedSize:]

	private := append(bytes.Clone(check), check...) // both must be the same
	private = appendSSHString(private, []byte(sshKeyType))
	private = appendSSHString(private, pub)
	private = appendSSHString(private, key)
	private = appendSSHString(private, comment)
	for pad := byte(1); len(private)%sshBlockSize != 0; pad++ {
		private = append(private, pad)
	}

	blob := []byte(sshKeyMagic)
	blob = appendSSHString(blob, []byte("none")) // cipher
	blob = appendSSHString(blob, []byte("none")) // kdf
	blob = appendSSHString(blob, nil)            // kdf options
	blob = binary.BigEndian.AppendUint32(blob, 1)
	blob = appendSSHString(blob, appendSSHString(appendSSHString(nil, []byte(sshKeyType)), pub))
	return appendSSHString(blob, private)
}

// appendSSHString appends s with its 4-byte length.
func appendSSHString(b, s []byte) []byte {
	return append(binary.BigEndian.AppendUint32(b, uint32(len(s))), s...)
}

func validEndpointName(name string) bool { return ValidEndpointName(name) }

// ValidEndpointName reports whether name can name a route (an endpoint of the
// bundle): valid UTF-8, 1 to MaxEndpointNameRunes code points, no white
// space and no control character. core/state and core/control use it too,
// so that the bundle, the state files and the control protocol agree.
func ValidEndpointName(name string) bool {
	n := utf8.RuneCountInString(name)
	return utf8.ValidString(name) && n >= 1 && n <= MaxEndpointNameRunes && !strings.ContainsFunc(name, func(r rune) bool {
		return unicode.Is(unicode.White_Space, r) || unicode.Is(unicode.Cc, r)
	})
}

// validHost completes the host pattern: when the last label is all digits,
// the whole value has to be an IPv4 address.
func validHost(host string) bool {
	last := host[strings.LastIndexByte(host, '.')+1:]
	if strings.Trim(last, "0123456789") != "" {
		return true
	}
	a, err := netip.ParseAddr(host)
	return err == nil && a.Is4()
}
