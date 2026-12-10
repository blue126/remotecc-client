package darwin

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/blue126/remotecc-client/internal/port"
)

// bashVersionRE finds the major version in the first line of bash
// --version.
var bashVersionRE = regexp.MustCompile(`^GNU bash, version ([0-9]+)\.`)

// endpointRE is an endpoint as the bootstrap script writes it: an IPv4
// address or a lowercase DNS name, and a port.
var endpointRE = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{0,252}:[0-9]{1,5}$`)

// Restorable implements port.LegacyTunnel. It looks for wg, wg-quick,
// wireguard-go and bash in the directories of Homebrew, in their order; the
// first directory that has an entry of the name decides. The entry is
// resolved through its links to a plain file, which must be executable,
// owned by root or by employeeUID, and writable by neither its group nor
// others. The bash must be version 4 or later, by what bash --version
// prints. The paths returned are the resolved files.
func (l *LegacyTunnel) Restorable(employeeUID uint32) (port.LegacyTools, error) {
	var t port.LegacyTools
	for _, x := range []struct {
		name string
		dst  *string
	}{{"wg", &t.WG}, {"wg-quick", &t.WGQuick}, {"wireguard-go", &t.WireGuardGo}, {"bash", &t.Bash}} {
		p, err := l.findTool(x.name, employeeUID)
		if err != nil {
			return port.LegacyTools{}, err
		}
		*x.dst = p
	}
	ctx, cancel := context.WithTimeout(context.Background(), opTimeout)
	defer cancel()
	out, err := runTool(ctx, l.run, ErrLegacyTool, t.Bash, "--version")
	if err != nil {
		return port.LegacyTools{}, fmt.Errorf("%w: %s --version did not run: %w", ErrLegacyTool, t.Bash, err)
	}
	first, _, _ := bytes.Cut(out, []byte("\n"))
	m := bashVersionRE.FindSubmatch(first)
	if m == nil {
		return port.LegacyTools{}, fmt.Errorf("%w: %s is not a GNU bash", ErrLegacyTool, t.Bash)
	}
	if major, err := strconv.Atoi(string(m[1])); err != nil || major < minBashMajor {
		return port.LegacyTools{}, fmt.Errorf("%w: %s is bash %s, older than %d", ErrLegacyTool, t.Bash, m[1], minBashMajor)
	}
	return t, nil
}

// findTool returns the resolved path of the program name, as Restorable
// describes it.
func (l *LegacyTunnel) findTool(name string, employeeUID uint32) (string, error) {
	for _, dir := range l.toolDirs {
		p := filepath.Join(dir, name)
		if _, err := os.Lstat(p); errors.Is(err, fs.ErrNotExist) {
			continue
		} else if err != nil {
			return "", fmt.Errorf("%w: %s cannot be described: %w", ErrLegacyTool, p, err)
		}
		resolved, err := filepath.EvalSymlinks(p)
		if err != nil {
			return "", fmt.Errorf("%w: %s cannot be resolved: %w", ErrLegacyTool, p, err)
		}
		info, err := os.Lstat(resolved)
		if err != nil {
			return "", fmt.Errorf("%w: %s cannot be described: %w", ErrLegacyTool, resolved, err)
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		switch {
		case !info.Mode().IsRegular():
			return "", fmt.Errorf("%w: %s is not a plain file", ErrLegacyTool, resolved)
		case info.Mode().Perm()&0o111 == 0:
			return "", fmt.Errorf("%w: %s is not executable", ErrLegacyTool, resolved)
		case !ok || st.Uid != 0 && st.Uid != employeeUID:
			return "", fmt.Errorf("%w: %s is owned by neither root nor the employee", ErrLegacyTool, resolved)
		case info.Mode().Perm()&0o022 != 0:
			return "", fmt.Errorf("%w: %s is writable by its group or others", ErrLegacyTool, resolved)
		}
		return resolved, nil
	}
	return "", fmt.Errorf("%w: %s is in none of %s", ErrLegacyTool, name, strings.Join(l.toolDirs, ", "))
}

// Stop implements port.LegacyTunnel: it runs wg-quick down on a
// configuration rendered from conf, then waits until no interface holds the
// address of conf or that of its allowed IPs.
func (l *LegacyTunnel) Stop(info port.LegacyInfo, conf port.LegacyConf, tools port.LegacyTools) error {
	if err := l.wgQuick("down", info.Name, conf, tools); err != nil {
		return err
	}
	return l.waitFree(conf.AllowedIPs.Addr(), conf.Address.Addr())
}

// Restore implements port.LegacyTunnel: when the tunnel of the name runs
// as info describes it, it does nothing; else it runs wg-quick up on a
// configuration rendered from conf and checks that the tunnel then runs as
// info describes it.
func (l *LegacyTunnel) Restore(info port.LegacyInfo, conf port.LegacyConf, tools port.LegacyTools) error {
	cur, found, err := l.Find(info.Name)
	switch {
	case err != nil:
		return fmt.Errorf("%w: cannot look for it before wg-quick up: %w", ErrLegacyNotRestored, err)
	case found && sameTunnel(cur, info):
		return nil
	case found:
		return fmt.Errorf("%w: a tunnel of the name runs with other keys, allowed IPs or addresses", ErrLegacyNotRestored)
	}
	if err := l.wgQuick("up", info.Name, conf, tools); err != nil {
		return err
	}
	cur, found, err = l.Find(info.Name)
	switch {
	case err != nil:
		return fmt.Errorf("%w: cannot look for it after wg-quick up: %w", ErrLegacyNotRestored, err)
	case !found:
		return fmt.Errorf("%w: it does not run after wg-quick up", ErrLegacyNotRestored)
	case !sameTunnel(cur, info):
		return fmt.Errorf("%w: it runs with other keys, allowed IPs or addresses after wg-quick up", ErrLegacyNotRestored)
	}
	return nil
}

// sameTunnel reports whether got has the keys, allowed IPs and addresses of
// want. The interface may differ: wg-quick takes the next free utun.
func sameTunnel(got, want port.LegacyInfo) bool {
	return got.PublicKey == want.PublicKey && got.PeerPublicKey == want.PeerPublicKey &&
		slices.Equal(got.AllowedIPs, want.AllowedIPs) && slices.Equal(got.Addresses, want.Addresses)
}

// waitFree waits up to l.addrWait until no interface holds gateway or
// device.
func (l *LegacyTunnel) waitFree(gateway, device netip.Addr) error {
	deadline := time.Now().Add(l.addrWait)
	for {
		held, err := l.Occupants(gateway, device, nil)
		if err != nil {
			return fmt.Errorf("%w: %w", ErrLegacyHeld, err)
		}
		if len(held) == 0 {
			return nil
		}
		if !time.Now().Before(deadline) {
			return fmt.Errorf("%w: by %s after %s", ErrLegacyHeld, strings.Join(held, ", "), l.addrWait)
		}
		time.Sleep(l.addrPoll)
	}
}

// wgQuickEnv is the whole environment of wg-quick: a PATH of the
// directories of the tools and the system, the userspace implementation,
// and few retries for an endpoint name.
func wgQuickEnv(tools port.LegacyTools) []string {
	var dirs []string
	for _, p := range []string{tools.WG, tools.WGQuick, tools.WireGuardGo, tools.Bash} {
		if d := filepath.Dir(p); !slices.Contains(dirs, d) {
			dirs = append(dirs, d)
		}
	}
	return []string{
		"PATH=" + strings.Join(dirs, ":") + ":" + systemPATH,
		envUserspace + "=" + tools.WireGuardGo,
		envRetries + "=" + endpointRetries,
	}
}

// wgQuick runs bash wg-quick verb <file> on a configuration rendered from
// conf into a file of its own, named after the tunnel, in a new directory
// below l.tmpParent that only root can enter. The file is removed when
// wg-quick returns; what a killed run left is removed first
// (RemoveStaleConfigs, whose failure does not stop the run: it goes on in a
// directory of its own). The run is detached, so that the wireguard-go and
// the route monitor that wg-quick up leaves running survive it.
func (l *LegacyTunnel) wgQuick(verb, name string, conf port.LegacyConf, tools port.LegacyTools) error {
	if !tunnelNameRE.MatchString(name) || name == "." || name == ".." {
		return ErrLegacyName
	}
	for _, p := range []string{tools.WG, tools.WGQuick, tools.WireGuardGo, tools.Bash} {
		if !filepath.IsAbs(p) {
			return fmt.Errorf("%w: the programs were not found", ErrLegacyTool)
		}
	}
	text, err := renderConf(conf)
	if err != nil {
		return err
	}
	defer clear(text)
	_, _ = l.RemoveStaleConfigs()
	dir, err := os.MkdirTemp(l.tmpParent, tmpPrefix)
	if err != nil {
		return fmt.Errorf("%w: cannot make a directory for the configuration: %w", ErrWGQuick, err)
	}
	defer os.RemoveAll(dir)
	if err := os.Chmod(dir, 0o700); err != nil {
		return fmt.Errorf("%w: cannot make a directory for the configuration: %w", ErrWGQuick, err)
	}
	file := filepath.Join(dir, name+".conf")
	if err := writeExclusive(file, text); err != nil {
		return fmt.Errorf("%w: cannot write the configuration: %w", ErrWGQuick, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), l.wgQuickTimeout)
	defer cancel()
	res, err := l.run.Run(ctx, port.Cmd{
		Path:     tools.Bash,
		Args:     []string{tools.WGQuick, verb, file},
		Env:      wgQuickEnv(tools),
		Detached: true,
	})
	if err != nil {
		return fmt.Errorf("%w: wg-quick %s: %w", ErrWGQuick, verb, err)
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("%w: wg-quick %s exited with %d", ErrWGQuick, verb, res.ExitCode)
	}
	return nil
}

// tmpPrefix starts the name of each directory that wgQuick makes below
// l.tmpParent.
const tmpPrefix = "remotecc-legacy-"

// RemoveStaleConfigs implements port.LegacyTunnel: it removes what an
// earlier run that was killed during wg-quick left below l.tmpParent: the
// entries named tmpPrefix* that are directories, not links, owned by
// l.owner (root), and so hold a configuration with a private key. Anything
// else of the name is left alone, and so is an entry gone meanwhile. It
// returns the directories it removed, in the order of their names; the
// error, a *port.StaleConfigsError, lists in Left and names in its text each
// directory that could not be described or removed, which may then be
// partly removed.
func (l *LegacyTunnel) RemoveStaleConfigs() ([]string, error) {
	matches, err := filepath.Glob(filepath.Join(l.tmpParent, tmpPrefix+"*"))
	if err != nil {
		return nil, &port.StaleConfigsError{Err: fmt.Errorf("%w: %w", ErrLegacyStale, err)}
	}
	var removed, left []string
	var errs []error
	for _, m := range matches {
		info, err := os.Lstat(m)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			continue
		case err != nil:
			errs = append(errs, fmt.Errorf("%w: %s cannot be described: %w", ErrLegacyStale, m, err))
			left = append(left, m)
			continue
		case !info.IsDir():
			continue
		}
		if st, ok := info.Sys().(*syscall.Stat_t); !ok || st.Uid != l.owner {
			continue
		}
		if err := os.RemoveAll(m); err != nil {
			errs = append(errs, fmt.Errorf("%w: %s: %w", ErrLegacyStale, m, err))
			left = append(left, m)
			continue
		}
		removed = append(removed, m)
	}
	if len(errs) > 0 {
		return removed, &port.StaleConfigsError{Left: left, Err: errors.Join(errs...)}
	}
	return removed, nil
}

// writeExclusive creates file, which must not exist, with mode 0600 and
// writes data to it.
func writeExclusive(file string, data []byte) error {
	f, err := os.OpenFile(file, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// renderConf renders the configuration of wg-quick from the fields of conf
// alone, in the form the bootstrap script wrote. The caller clears the
// result: it holds the private key.
func renderConf(conf port.LegacyConf) ([]byte, error) {
	key := conf.PrivateKey.Reveal()
	defer clear(key)
	switch {
	case len(key) != 32:
		return nil, fmt.Errorf("%w: no private key", ErrLegacyConf)
	case !conf.Address.IsValid() || !conf.Address.Addr().Is4() || conf.Address.Bits() != 32:
		return nil, fmt.Errorf("%w: the address is not an IPv4 address with /32", ErrLegacyConf)
	case !conf.AllowedIPs.IsValid() || !conf.AllowedIPs.Addr().Is4() || conf.AllowedIPs.Bits() != 32:
		return nil, fmt.Errorf("%w: the allowed IPs are not an IPv4 address with /32", ErrLegacyConf)
	case !validKey(conf.PeerPublicKey):
		return nil, fmt.Errorf("%w: the peer public key is not a WireGuard key", ErrLegacyConf)
	case !endpointRE.MatchString(conf.Endpoint):
		return nil, fmt.Errorf("%w: the endpoint is not host:port", ErrLegacyConf)
	case conf.PersistentKeepalive < 0 || conf.PersistentKeepalive > 65535:
		return nil, fmt.Errorf("%w: the keepalive is out of range", ErrLegacyConf)
	}
	encoded := make([]byte, base64.StdEncoding.EncodedLen(len(key)))
	defer clear(encoded)
	base64.StdEncoding.Encode(encoded, key)
	var b bytes.Buffer
	b.Grow(512)
	b.WriteString("[Interface]\nPrivateKey = ")
	b.Write(encoded)
	b.WriteString("\nAddress = " + conf.Address.String() + "\n\n[Peer]\n")
	b.WriteString("PublicKey = " + conf.PeerPublicKey + "\n")
	b.WriteString("Endpoint = " + conf.Endpoint + "\n")
	b.WriteString("AllowedIPs = " + conf.AllowedIPs.String() + "\n")
	b.WriteString("PersistentKeepalive = " + strconv.Itoa(conf.PersistentKeepalive) + "\n")
	return b.Bytes(), nil
}

// validKey reports whether s is standard base64 of 32 bytes.
func validKey(s string) bool {
	raw, err := base64.StdEncoding.DecodeString(s)
	return err == nil && len(raw) == 32 && base64.StdEncoding.EncodeToString(raw) == s
}
