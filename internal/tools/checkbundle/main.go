// Command checkbundle checks a device bundle from the issuer against what the
// issuer declares it put in, for the compatibility acceptance of the bundle
// contract (docs/contracts/handoff.md).
//
//	checkbundle <dir>
//
// dir holds device-bundle.zip, device-bundle.sha256 and expected.json (see
// README.md). The bundle goes through install.VerifyBundle, the same check
// install runs, so a development build trusts the keys injected with
// DEV_BUNDLE_KEYS. The output holds only the result code, the failing layer,
// field names and whether each field matches; never a value, a key or bundle
// content.
//
// Exit codes: 0 accepted and every field matches; 1 bundle rejected; 2
// accepted but a field differs; 3 unusable input (usage, unreadable file,
// malformed expected.json); 4 the injected keys are malformed.
//
// It is a tool for acceptance and is not part of the remotecc binary.
package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/blue126/remotecc-client/internal/app/install"
	"github.com/blue126/remotecc-client/internal/core/bundle"
	"github.com/blue126/remotecc-client/internal/core/codes"
)

// Exit codes.
const (
	exitMatch       = 0
	exitRejected    = 1
	exitMismatch    = 2
	exitInput       = 3
	exitBadInjected = 4
)

// The files of a check directory.
const (
	zipFile      = "device-bundle.zip"
	digestFile   = "device-bundle.sha256"
	expectedFile = "expected.json"
)

// Read limits. A larger bundle is still read up to one byte past the
// contract's limit, so that VerifyBundle rejects it.
const (
	zipLimit      = 160*1024 + 1
	digestLimit   = 4096
	expectedLimit = 64 * 1024
)

// defaultMTU is what the client uses when the manifest has no mtu.
const defaultMTU = 1280

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: checkbundle <dir>")
		os.Exit(exitInput)
	}
	os.Exit(run(os.Args[1], os.Stdout, os.Stderr))
}

// endpoint is one entry of endpoints in expected.json.
type endpoint struct {
	Name string `json:"name"`
	Host string `json:"host"`
}

// field is one declared field: its name in expected.json and the value or
// values in the accepted bundle that must equal it. A field that the bundle
// holds twice (in both parts) has two values.
type field struct {
	name     string
	optional bool
	actual   []any
}

// fields returns the declared fields in the order of the output, with their
// values from b. The private keys are compared by sha256 only.
func fields(b *bundle.Bundle) ([]field, error) {
	wgKey := b.Root.WGKeyFile.Reveal()
	clientPub, err := wgPublicKey(wgKey)
	if err != nil {
		return nil, err
	}
	endpoints := make([]endpoint, 0, len(b.Root.Endpoints))
	for _, e := range b.Root.Endpoints {
		endpoints = append(endpoints, endpoint{Name: e.Name, Host: e.Host})
	}
	hex32 := func(sum [32]byte) string { return hex.EncodeToString(sum[:]) }
	return []field{
		{name: "device_id", actual: []any{b.DeviceID, b.Employee.DeviceID}},
		{name: "vm_hostname", actual: []any{b.VMHostname, b.Employee.VMHostname}},
		{name: "ssh_user", actual: []any{b.Employee.SSHUser}},
		{name: "ssh_alias", actual: []any{b.Employee.SSHAlias}},
		{name: "ssh_gateway", actual: []any{b.Root.Gateway.String(), b.Employee.Gateway.String()}},
		{name: "mosh_ports", actual: []any{b.Employee.MoshPorts}},
		{name: "wireguard_address", actual: []any{b.Root.DeviceAddress.String()}},
		{name: "tunnel_name", actual: []any{b.Root.TunnelName}},
		{name: "wireguard_public_key", actual: []any{base64.StdEncoding.EncodeToString(b.Root.HubPublicKey[:])}},
		{name: "client_wireguard_public_key", actual: []any{clientPub}},
		{name: "desktop_url", actual: []any{b.DesktopURL}},
		{name: "tls_certificate_sha256", actual: []any{hex32(b.TLSCertificateSHA256)}},
		{name: "endpoints", actual: []any{endpoints}},
		{name: "issued_at", actual: []any{b.IssuedAt.UTC().Format(time.RFC3339)}},
		{name: "mtu", optional: true, actual: []any{b.Root.MTU}},
		{name: "client_key_sha256", actual: []any{hex32(sha256.Sum256(b.Employee.SSHKeyFile.Reveal()))}},
		{name: "known_hosts_sha256", actual: []any{hex32(sha256.Sum256(b.Employee.KnownHosts))}},
		{name: "wg_key_sha256", actual: []any{hex32(sha256.Sum256(wgKey))}},
	}, nil
}

// wgPublicKey derives the device's WireGuard public key from wg.key, which
// the bundle check has already parsed.
func wgPublicKey(file []byte) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(string(bytes.TrimSuffix(file, []byte("\n"))))
	if err != nil {
		return "", errors.New("wg.key cannot be decoded")
	}
	key, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return "", errors.New("wg.key is not an X25519 key")
	}
	return base64.StdEncoding.EncodeToString(key.PublicKey().Bytes()), nil
}

// readLimited reads the file name of dir, failing when it is larger than
// limit. Errors name the file, not the directory.
func readLimited(dir, name string, limit int64, allowOver bool) ([]byte, error) {
	f, err := os.Open(filepath.Join(dir, name))
	if err != nil {
		return nil, fmt.Errorf("cannot open %s", name)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, fmt.Errorf("cannot read %s", name)
	}
	if int64(len(data)) > limit {
		if !allowOver {
			return nil, fmt.Errorf("%s is larger than %d bytes", name, limit)
		}
		data = data[:limit]
	}
	return data, nil
}

// declaration reads expected.json: one JSON object with every field of
// specs, mtu optional, and nothing else. Errors name fields, never values.
func declaration(data []byte, specs []field) (map[string]any, error) {
	if err := strictJSON(data); err != nil {
		return nil, errors.New("expected.json: " + err.Error())
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil || raw == nil {
		return nil, errors.New("expected.json is not a JSON object")
	}
	known := map[string]bool{}
	out := map[string]any{}
	var problems []string
	for _, s := range specs {
		known[s.name] = true
		r, ok := raw[s.name]
		if !ok {
			if !s.optional {
				problems = append(problems, "missing field "+s.name)
			}
			continue
		}
		v := reflect.New(reflect.TypeOf(s.actual[0]))
		dec := json.NewDecoder(bytes.NewReader(r))
		dec.DisallowUnknownFields()
		if err := dec.Decode(v.Interface()); err != nil || bytes.Equal(bytes.TrimSpace(r), []byte("null")) {
			problems = append(problems, "field "+s.name+" has the wrong type")
			continue
		}
		out[s.name] = v.Elem().Interface()
	}
	unknown := 0
	for name := range raw {
		if !known[name] {
			unknown++
		}
	}
	if unknown > 0 {
		problems = append(problems, fmt.Sprintf("%d undefined field(s)", unknown))
	}
	if len(problems) > 0 {
		return nil, errors.New("expected.json: " + strings.Join(problems, "; "))
	}
	if _, ok := out["mtu"]; !ok {
		out["mtu"] = defaultMTU
	}
	return out, nil
}

// strictJSON applies the contract's JSON rules that encoding/json does not:
// no null anywhere, no duplicate keys in any object, and an endpoint item
// (an object inside an array) has exactly the keys name and host, spelled
// in lower case. Errors never quote values.
func strictJSON(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var walk func(inArray bool) error
	walk = func(inArray bool) error {
		tok, err := dec.Token()
		if err != nil {
			return errors.New("is not valid JSON")
		}
		switch tok {
		case nil:
			return errors.New("contains null")
		case json.Delim('['):
			for dec.More() {
				if err := walk(true); err != nil {
					return err
				}
			}
			_, err = dec.Token()
		case json.Delim('{'):
			seen := map[string]bool{}
			for dec.More() {
				k, err := dec.Token()
				if err != nil {
					return errors.New("is not valid JSON")
				}
				key := k.(string)
				if seen[key] {
					return errors.New("has a duplicate key")
				}
				seen[key] = true
				if inArray && key != "name" && key != "host" {
					return errors.New("has an endpoint item with a key other than name and host")
				}
				if err := walk(false); err != nil {
					return err
				}
			}
			if inArray && len(seen) != 2 {
				return errors.New("has an endpoint item without both name and host")
			}
			_, err = dec.Token()
		}
		if err != nil {
			return errors.New("is not valid JSON")
		}
		return nil
	}
	if err := walk(false); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("has content after the object")
	}
	return nil
}

// run checks dir and returns the exit code.
func run(dir string, stdout, stderr io.Writer) int {
	zipData, err := readLimited(dir, zipFile, zipLimit, true)
	if err == nil {
		var digest, expected []byte
		if digest, err = readLimited(dir, digestFile, digestLimit, true); err == nil { // VerifyBundle rejects an oversized digest as install would
			if expected, err = readLimited(dir, expectedFile, expectedLimit, false); err == nil {
				return check(zipData, digest, expected, stdout, stderr)
			}
		}
	}
	fmt.Fprintln(stderr, "checkbundle:", err)
	return exitInput
}

func check(zipData, digest, expected []byte, stdout, stderr io.Writer) int {
	// A malformed declaration is reported before the bundle is judged; the
	// per-field check needs the opened bundle and comes after.
	if err := strictJSON(expected); err != nil {
		fmt.Fprintln(stderr, "checkbundle: expected.json", err)
		return exitInput
	}
	b, err := install.VerifyBundle(zipData, digest)
	if errors.Is(err, install.ErrDevBundleKeys) {
		fmt.Fprintln(stderr, "checkbundle: the injected development keys (DEV_BUNDLE_KEYS) are malformed; no bundle was checked")
		return exitBadInjected
	}
	var be *bundle.Error
	if errors.As(err, &be) {
		fmt.Fprintf(stdout, "result: %s\nlayer: %s\nwhere: %s\n", be.Code, be.Layer, be.Where)
		return exitRejected
	}
	if err != nil {
		fmt.Fprintln(stderr, "checkbundle: unexpected failure")
		return exitInput
	}
	specs, err := fields(b)
	if err != nil {
		fmt.Fprintln(stderr, "checkbundle:", err)
		return exitInput
	}
	want, err := declaration(expected, specs)
	if err != nil {
		fmt.Fprintln(stderr, "checkbundle:", err)
		return exitInput
	}
	fmt.Fprintf(stdout, "result: %s\n", codes.OK)
	var differ []string
	for _, s := range specs {
		same := !slices.ContainsFunc(s.actual, func(a any) bool { return !reflect.DeepEqual(a, want[s.name]) })
		verdict := "一致"
		if !same {
			verdict = "不一致"
			differ = append(differ, s.name)
		}
		fmt.Fprintf(stdout, "field %s: %s\n", s.name, verdict)
	}
	if len(differ) > 0 {
		fmt.Fprintf(stdout, "summary: %d 个字段不一致\n", len(differ))
		return exitMismatch
	}
	fmt.Fprintln(stdout, "summary: 全部一致")
	return exitMatch
}
