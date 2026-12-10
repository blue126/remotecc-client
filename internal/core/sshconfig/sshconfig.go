// Package sshconfig renders the ssh configuration of the employee: the
// ssh_config of the device in the employee state directory, and the managed
// block at the top of ~/.ssh/config that includes it; it also finds the
// managed blocks in ~/.ssh/config, and takes them out. It only works on
// bytes; install and uninstall read and write them through UserFS.
package sshconfig

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/blue126/remotecc-client/internal/core/bundle"
	"github.com/blue126/remotecc-client/internal/core/paths"
)

// ErrPath reports a path that ssh would not read as it is: one holding a
// double quote, a backslash, a control character, or a character that ssh
// expands in these options, such as % (tokens), $ (environment variables),
// or the wildcards of Include.
var ErrPath = errors.New("sshconfig: the path holds characters ssh would expand or misread")

// ErrBlockShape reports a line of ~/.ssh/config that is the begin marker of
// a managed block but does not start the three lines of one: the block was
// edited, and what to remove is no longer known. Blocks returns it as a
// *ShapeError.
var ErrBlockShape = errors.New("sshconfig: a managed block is not the three lines remotecc writes")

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

// Found is a managed block that Blocks found in a config.
type Found struct {
	// Start and End delimit its bytes in the config, line ends included:
	// config[Start:End].
	Start, End int
	// Line is the number of its first line, from 1.
	Line int
	// Config is the path its Include line names, the ssh_config of a
	// device.
	Config string
}

// ShapeError is the error of Blocks for a begin marker that does not start
// a managed block. It matches ErrBlockShape.
type ShapeError struct {
	// Line is the number of the line of the marker, from 1.
	Line int
}

func (e *ShapeError) Error() string {
	return fmt.Sprintf("%v: the one at line %d", ErrBlockShape, e.Line)
}

// Is reports whether target is ErrBlockShape.
func (e *ShapeError) Is(target error) bool { return target == ErrBlockShape }

// Blocks returns every managed block of config, in their order. A managed
// block is three whole lines: BlockBegin, Include "<path>" as Block writes
// it, and BlockEnd. Each line ends with LF or CRLF, or is the last of config
// without a line end. A line that is BlockBegin and does not start such
// three lines, because a line was edited, added or removed, is a
// *ShapeError: then which bytes belong to remotecc is not known, and none
// may be removed. Lines that only contain a marker, after white space for
// instance, are not markers and belong to the employee.
func Blocks(config []byte) ([]Found, error) {
	type line struct {
		start, end int
		body       string
	}
	var lines []line
	for at := 0; at < len(config); {
		end := len(config)
		if i := bytes.IndexByte(config[at:], '\n'); i >= 0 {
			end = at + i + 1
		}
		body := bytes.TrimSuffix(bytes.TrimSuffix(config[at:end], []byte("\n")), []byte("\r"))
		lines = append(lines, line{at, end, string(body)})
		at = end
	}
	var out []Found
	for i := 0; i < len(lines); i++ {
		if lines[i].body != BlockBegin {
			continue
		}
		if i+2 >= len(lines) || lines[i+2].body != BlockEnd {
			return nil, &ShapeError{Line: i + 1}
		}
		p, ok := includePath(lines[i+1].body)
		if !ok {
			return nil, &ShapeError{Line: i + 1}
		}
		out = append(out, Found{Start: lines[i].start, End: lines[i+2].end, Line: i + 1, Config: p})
		i += 2
	}
	return out, nil
}

// includePath returns the path of line when it is Include "<path>" as Block
// writes it.
func includePath(line string) (string, bool) {
	p, ok := strings.CutPrefix(line, `Include "`)
	if !ok {
		return "", false
	}
	p, ok = strings.CutSuffix(p, `"`)
	if !ok || check(p) != nil {
		return "", false
	}
	return p, true
}

// RemoveBlocks returns config without the bytes of drop, blocks that Blocks
// found in config; every other byte follows as it is.
func RemoveBlocks(config []byte, drop []Found) []byte {
	drop = slices.Clone(drop)
	slices.SortFunc(drop, func(a, b Found) int { return a.Start - b.Start })
	out := make([]byte, 0, len(config))
	at := 0
	for _, b := range drop {
		if b.Start < at || b.End > len(config) || b.End < b.Start {
			continue // not a block of config
		}
		out = append(out, config[at:b.Start]...)
		at = b.End
	}
	return append(out, config[at:]...)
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
