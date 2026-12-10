// Package sshconfig renders the ssh configuration of the employee: the
// ssh_config of the device in the employee state directory, and the managed
// block at the top of ~/.ssh/config that includes it. It only builds bytes;
// install writes them through UserFS.
package sshconfig

import (
	"bytes"
	"errors"
	"fmt"
	"strings"

	"github.com/blue126/remotecc-client/internal/core/bundle"
	"github.com/blue126/remotecc-client/internal/core/paths"
)

// ErrPath reports a path that ssh would not read as it is: one holding a
// double quote, a backslash, a control character, or a character that ssh
// expands in these options, such as % (tokens), $ (environment variables),
// or the wildcards of Include.
var ErrPath = errors.New("sshconfig: the path holds characters ssh would expand or misread")

// ErrBlockChanged reports a ~/.ssh/config that starts with the begin
// marker of the managed block but not with the managed block itself: it was
// edited, and what to remove is no longer known.
var ErrBlockChanged = errors.New("sshconfig: the managed block at the top was changed")

// ErrHostname reports a vm_hostname without the prefix of the workspace.
var ErrHostname = errors.New("sshconfig: vm_hostname does not start with " + bundle.SSHAliasPrefix)

// The lines that enclose the managed block of ~/.ssh/config.
const (
	BlockBegin = "# BEGIN remotecc (managed, do not edit)"
	BlockEnd   = "# END remotecc"
)

// VMSuffix follows the employee ID in the second name of the host.
const VMSuffix = "-vm"

// Device renders the ssh_config of the device: one Host entry for
// "oci-hub-<employee ID>" and "<employee ID>-vm", where the employee ID is
// vm_hostname without "oci-hub-", with the options that pin the host key,
// the key and the user and that turn off everything else (addendum A).
// files are the files of the employee state directory.
func Device(e bundle.EmployeePart, files paths.EmployeeFileSet) ([]byte, error) {
	id, ok := strings.CutPrefix(e.VMHostname, bundle.SSHAliasPrefix)
	if !ok || id == "" {
		return nil, ErrHostname
	}
	key, err := quote(files.ClientKey)
	if err != nil {
		return nil, err
	}
	known, err := quote(files.KnownHosts)
	if err != nil {
		return nil, err
	}
	var b bytes.Buffer
	fmt.Fprintf(&b, "Host %s%s %s%s\n", bundle.SSHAliasPrefix, id, id, VMSuffix)
	for _, kv := range [][2]string{
		{"HostName", e.Gateway.String()},
		{"User", e.SSHUser},
		{"Port", "22"},
		{"IdentityFile", key},
		{"UserKnownHostsFile", known},
		{"GlobalKnownHostsFile", "/dev/null"},
		{"StrictHostKeyChecking", "yes"},
		{"HostKeyAlgorithms", "ssh-ed25519"},
		{"UpdateHostKeys", "no"},
		{"IdentitiesOnly", "yes"},
		{"IdentityAgent", "none"},
		{"BatchMode", "yes"},
		{"PasswordAuthentication", "no"},
		{"KbdInteractiveAuthentication", "no"},
		{"ForwardAgent", "no"},
		{"ClearAllForwardings", "yes"},
		{"ProxyCommand", "none"},
		{"ProxyJump", "none"},
		{"PermitLocalCommand", "no"},
		{"EscapeChar", "none"},
		{"ConnectTimeout", "10"},
		{"ServerAliveInterval", "15"},
		{"ServerAliveCountMax", "3"},
		{"SetEnv", "LANG=C.UTF-8 LC_ALL=C.UTF-8"},
	} {
		fmt.Fprintf(&b, "  %s %s\n", kv[0], kv[1])
	}
	return b.Bytes(), nil
}

// Block renders the managed block that includes the ssh_config of the
// device at deviceConfig:
//
//	# BEGIN remotecc (managed, do not edit)
//	Include "<deviceConfig>"
//	# END remotecc
func Block(deviceConfig string) ([]byte, error) {
	if err := check(deviceConfig); err != nil {
		return nil, err
	}
	return []byte(BlockBegin + "\nInclude \"" + deviceConfig + "\"\n" + BlockEnd + "\n"), nil
}

// Prepend returns config with block as its first lines, and whether that
// changed it. When config starts with exactly block, it is returned as it
// is. Otherwise block goes before the whole of config, which follows byte
// for byte; a block elsewhere in config stays where it is.
func Prepend(config, block []byte) ([]byte, bool) {
	if bytes.HasPrefix(config, block) {
		return config, false
	}
	out := make([]byte, 0, len(block)+len(config))
	out = append(out, block...)
	return append(out, config...), true
}

// RemoveBlock returns config without block, the managed block, when config
// starts with exactly those bytes, and true; every byte after it follows as
// it is. When config starts with BlockBegin but not with block, it returns
// ErrBlockChanged. Otherwise config does not start with a managed block: it
// is returned as it is, with false.
func RemoveBlock(config, block []byte) ([]byte, bool, error) {
	switch {
	case len(block) > 0 && bytes.HasPrefix(config, block):
		return append([]byte(nil), config[len(block):]...), true, nil
	case bytes.HasPrefix(config, []byte(BlockBegin)):
		return config, false, ErrBlockChanged
	}
	return config, false, nil
}

// RemoveIncludeLine returns config without each line that is exactly
// Include "<target>", the form the bootstrap script wrote, and whether there
// was one. A line ends with LF or CRLF, which go with it, or is the last of
// config. Every other byte follows as it is; a line that differs in any
// way, even by a space, stays.
func RemoveIncludeLine(config []byte, target string) ([]byte, bool) {
	if target == "" {
		return config, false
	}
	want := []byte("Include \"" + target + "\"")
	out := make([]byte, 0, len(config))
	removed := false
	for rest := config; len(rest) > 0; {
		line, next := rest, []byte(nil)
		if i := bytes.IndexByte(rest, '\n'); i >= 0 {
			line, next = rest[:i+1], rest[i+1:]
		}
		rest = next
		body := bytes.TrimSuffix(line, []byte("\n"))
		body = bytes.TrimSuffix(body, []byte("\r"))
		if bytes.Equal(body, want) {
			removed = true
			continue
		}
		out = append(out, line...)
	}
	if !removed {
		return config, false
	}
	return out, true
}

// quote returns p as an argument of ssh_config: in double quotes when it
// holds a space.
func quote(p string) (string, error) {
	if err := check(p); err != nil {
		return "", err
	}
	if strings.ContainsAny(p, " ") {
		return `"` + p + `"`, nil
	}
	return p, nil
}

// check refuses a path that ssh would expand or misread, or that is not
// absolute.
func check(p string) error {
	if !strings.HasPrefix(p, "/") {
		return ErrPath
	}
	for _, r := range p {
		if r < 0x20 || r == 0x7f || strings.ContainsRune(`"\%$*?[]#'`+"`", r) {
			return ErrPath
		}
	}
	return nil
}
