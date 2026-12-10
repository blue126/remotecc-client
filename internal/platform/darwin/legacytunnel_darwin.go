package darwin

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"math/bits"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"syscall"
	"time"

	"golang.org/x/crypto/curve25519"

	"github.com/blue126/remotecc-client/internal/port"
)

// Errors of LegacyTunnel. Their texts are fixed and hold nothing that was
// read; errors.As reaches the system error when there was one.
var (
	// ErrLegacyName reports a tunnel name that cannot be the name of a
	// wg-quick tunnel.
	ErrLegacyName = errors.New("darwin: not a tunnel name")
	// ErrLegacyDir reports a run directory of wg-quick that is not a
	// directory of root that only root can change, or cannot be described.
	ErrLegacyDir = errors.New("darwin: the wireguard run directory is unsafe or unreadable")
	// ErrLegacyNameFile reports an interface name file that is not a plain
	// file of root that only root can change, cannot be read, or does not
	// hold the name of a utun interface.
	ErrLegacyNameFile = errors.New("darwin: the interface name file of the tunnel is unsafe or malformed")
	// ErrLegacySocket reports a control socket of the tunnel that is not a
	// socket or cannot be reached for another reason than that nothing
	// listens on it.
	ErrLegacySocket = errors.New("darwin: the control socket of the tunnel cannot be reached")
	// ErrUAPI reports an answer on the control socket that did not come in
	// time, is too long, reports an error or lacks what is needed.
	ErrUAPI = errors.New("darwin: the answer of the tunnel on its control socket is not usable")
	// ErrLegacyTool reports a program needed to stop and restore a legacy
	// tunnel that is missing or does not qualify. Its text names the
	// program and why.
	ErrLegacyTool = errors.New("darwin: a program needed to restore the legacy tunnel is missing or unsafe")
	// ErrLegacyConf reports a configuration that cannot be rendered for
	// wg-quick.
	ErrLegacyConf = errors.New("darwin: the legacy tunnel configuration is not usable")
	// ErrWGQuick reports a run of wg-quick that failed or did not finish in
	// time.
	ErrWGQuick = errors.New("darwin: wg-quick failed")
	// ErrLegacyHeld reports that the addresses of the legacy tunnel were
	// still held by an interface some time after it was taken down.
	ErrLegacyHeld = errors.New("darwin: the addresses of the legacy tunnel are still held")
	// ErrLegacyNotRestored reports that, after wg-quick up, no tunnel of
	// the name runs as it ran before, or one runs that differs.
	ErrLegacyNotRestored = errors.New("darwin: the legacy tunnel does not run as before")
	// ErrLegacyStale reports a temporary configuration of wg-quick, left
	// by a killed run, that could not be removed. Its text names the
	// directory.
	ErrLegacyStale = errors.New("darwin: a temporary configuration of the legacy tunnel could not be removed")
)

const (
	// wireguardRunDir is where wg-quick keeps, for each tunnel, the file
	// with the name of its utun interface, and wireguard-go the control
	// socket of each interface.
	wireguardRunDir = "/var/run/wireguard"
	// uapiTimeout is the time limit of the exchange on the control socket.
	uapiTimeout = 5 * time.Second
	// maxUAPIReply is the longest answer on the control socket that is read.
	maxUAPIReply = 64 << 10
	// maxNameFile is the longest interface name file that is read.
	maxNameFile = 64
	// wgQuickTimeout is the time limit of one run of wg-quick.
	wgQuickTimeout = 60 * time.Second
	// addrWait is how long Stop waits for the addresses of the tunnel to
	// be free, and addrPoll the time between two looks.
	addrWait = 10 * time.Second
	addrPoll = 250 * time.Millisecond
	// legacyTmpParent is where the configuration handed to wg-quick is
	// written, in a directory of its own.
	legacyTmpParent = "/private/tmp"
	// endpointRetries is WG_ENDPOINT_RESOLUTION_RETRIES for wg: few tries
	// on a name that does not resolve, so that a run ends in time.
	endpointRetries = "2"
	// minBashMajor is the oldest bash that the wg-quick of macOS runs on.
	minBashMajor = 4
)

// The variables of wg-quick that are set for it.
const (
	envUserspace = "WG_QUICK_USERSPACE_IMPLEMENTATION"
	envRetries   = "WG_ENDPOINT_RESOLUTION_RETRIES"
)

// legacyToolDirs are the directories where Homebrew installs wireguard-tools,
// wireguard-go and bash, in the order they are searched: Apple silicon,
// then Intel. The system bash, 3.2, is too old for wg-quick.
var legacyToolDirs = []string{"/opt/homebrew/bin", "/usr/local/bin"}

// systemPATH follows the directories of the tools in the PATH of wg-quick.
const systemPATH = "/usr/bin:/bin:/usr/sbin:/sbin"

// tunnelNameRE is a name wg-quick accepts for an interface, which it uses
// as the name of the file in wireguardRunDir.
var tunnelNameRE = regexp.MustCompile(`^[a-zA-Z0-9_=+.-]{1,15}$`)

// LegacyTunnel finds a running wg-quick tunnel by its name and reads it
// through the control socket of wireguard-go, never through the wg tool.
// Stop and Restore run the wg-quick of Homebrew, as the bootstrap script
// did, so that a restored tunnel outlives install like the original.
type LegacyTunnel struct {
	run port.ProcRunner
	// dir is wireguardRunDir, and owner the user ID that must own it and
	// the name files, except in tests.
	dir     string
	owner   uint32
	timeout time.Duration
	// toolDirs, tmpParent, wgQuickTimeout, addrWait and addrPoll are
	// legacyToolDirs, legacyTmpParent and the constants, except in tests.
	toolDirs           []string
	tmpParent          string
	wgQuickTimeout     time.Duration
	addrWait, addrPoll time.Duration
}

var _ port.LegacyTunnel = (*LegacyTunnel)(nil)

// NewLegacyTunnel returns a LegacyTunnel that runs ifconfig and netstat
// with run.
func NewLegacyTunnel(run port.ProcRunner) *LegacyTunnel {
	return &LegacyTunnel{
		run: run, dir: wireguardRunDir, owner: 0, timeout: uapiTimeout,
		toolDirs: legacyToolDirs, tmpParent: legacyTmpParent, wgQuickTimeout: wgQuickTimeout,
		addrWait: addrWait, addrPoll: addrPoll,
	}
}

// Find looks up the running tunnel named tunnelName:
//
//  1. <dir>/<tunnelName>.name, which wg-quick writes, names its utun
//     interface. dir must be a directory and the file a plain file, both
//     owned by root and writable by nobody else; the file holds utunN and
//     a newline.
//  2. The interface must be listed by ifconfig.
//  3. <dir>/<utunN>.sock must be a socket that answers "get=1" in time,
//     in at most 64 KiB, with errno=0 and the private key of the interface.
//
// A missing directory, name file or socket, a listed name that is no
// interface, and a socket that nobody listens on are no running tunnel:
// they are what a crashed or rebooted one leaves. Anything else that
// cannot be read is an error.
//
// The public key is computed from the private key in the answer; the
// answer and the key are cleared before Find returns, and appear in no
// error.
func (l *LegacyTunnel) Find(tunnelName string) (port.LegacyInfo, bool, error) {
	none := func() (port.LegacyInfo, bool, error) { return port.LegacyInfo{}, false, nil }
	failed := func(err error) (port.LegacyInfo, bool, error) { return port.LegacyInfo{}, false, err }
	if !tunnelNameRE.MatchString(tunnelName) || tunnelName == "." || tunnelName == ".." {
		return failed(ErrLegacyName)
	}
	exists, err := l.checkOwned(l.dir, true, ErrLegacyDir)
	if err != nil || !exists {
		return port.LegacyInfo{}, false, err
	}
	ifname, exists, err := l.readNameFile(filepath.Join(l.dir, tunnelName+".name"))
	if err != nil || !exists {
		return port.LegacyInfo{}, false, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), opTimeout)
	defer cancel()
	snap, err := readSnapshot(ctx, l.run)
	if err != nil {
		return failed(err)
	}
	own := snap.ifaces[ifname]
	if own == nil {
		return none()
	}
	sock := filepath.Join(l.dir, ifname+".sock")
	info, err := os.Lstat(sock)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return none()
	case err != nil:
		return failed(fail(ErrLegacySocket, err))
	case info.Mode().Type() != fs.ModeSocket:
		return failed(ErrLegacySocket)
	}
	dev, running, err := l.query(ctx, sock)
	if err != nil || !running {
		return port.LegacyInfo{}, false, err
	}
	out := port.LegacyInfo{
		Name:      tunnelName,
		Interface: ifname,
		PublicKey: base64.StdEncoding.EncodeToString(dev.publicKey[:]),
	}
	if len(dev.peers) == 1 {
		out.PeerPublicKey = base64.StdEncoding.EncodeToString(dev.peers[0].key[:])
	}
	for _, p := range dev.peers {
		out.AllowedIPs = append(out.AllowedIPs, p.allowed...)
	}
	for _, a := range own.inet {
		out.Addresses = append(out.Addresses, netip.PrefixFrom(a.local, bits.OnesCount32(a.mask)))
	}
	return out, true, nil
}

// checkOwned describes p without following a link. It reports false when
// p does not exist; otherwise p must be a directory (dir) or a plain file,
// owned by l.owner and writable by neither its group nor others, or the
// error is kind.
func (l *LegacyTunnel) checkOwned(p string, dir bool, kind error) (bool, error) {
	info, err := os.Lstat(p)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return false, nil
	case err != nil:
		return false, fail(kind, err)
	}
	return true, l.owned(info, dir, kind)
}

func (l *LegacyTunnel) owned(info fs.FileInfo, dir bool, kind error) error {
	st, ok := info.Sys().(*syscall.Stat_t)
	switch {
	case dir && !info.IsDir(), !dir && !info.Mode().IsRegular():
		return kind
	case !ok || st.Uid != l.owner:
		return kind
	case info.Mode().Perm()&0o022 != 0:
		return kind
	}
	return nil
}

// readNameFile reads the interface name file p. It reports false when p
// does not exist.
func (l *LegacyTunnel) readNameFile(p string) (string, bool, error) {
	exists, err := l.checkOwned(p, false, ErrLegacyNameFile)
	if err != nil || !exists {
		return "", exists, err
	}
	f, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", false, fail(ErrLegacyNameFile, err)
	}
	defer f.Close()
	// The file that was opened is the one that was checked.
	info, err := f.Stat()
	if err != nil {
		return "", false, fail(ErrLegacyNameFile, err)
	}
	if err := l.owned(info, false, ErrLegacyNameFile); err != nil {
		return "", false, err
	}
	data, err := io.ReadAll(io.LimitReader(f, maxNameFile+1))
	if err != nil {
		return "", false, fail(ErrLegacyNameFile, err)
	}
	name, ok := bytes.CutSuffix(data, []byte("\n"))
	if len(data) > maxNameFile || !ok || !validName(string(name)) {
		return "", false, ErrLegacyNameFile
	}
	return string(name), true, nil
}

// uapiPeer is a peer in the answer of the control socket.
type uapiPeer struct {
	key     [32]byte
	allowed []netip.Prefix
}

// uapiDevice is what is kept of the answer of the control socket.
type uapiDevice struct {
	publicKey [32]byte
	peers     []uapiPeer
}

// query asks the control socket sock for the configuration of its
// interface. running is false when nothing listens on sock.
func (l *LegacyTunnel) query(ctx context.Context, sock string) (dev uapiDevice, running bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, l.timeout)
	defer cancel()
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", sock)
	switch {
	case errors.Is(err, syscall.ENOENT), errors.Is(err, syscall.ECONNREFUSED):
		return dev, false, nil
	case err != nil:
		return dev, false, fail(ErrLegacySocket, err)
	}
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		if err := conn.SetDeadline(deadline); err != nil {
			return dev, false, fail(ErrUAPI, err)
		}
	}
	if _, err := conn.Write([]byte("get=1\n\n")); err != nil {
		return dev, false, fail(ErrUAPI, err)
	}
	buf := make([]byte, 0, 4096)
	defer func() { clear(buf[:cap(buf)]) }()
	chunk := make([]byte, 4096)
	defer clear(chunk)
	for !complete(buf) {
		n, rerr := conn.Read(chunk)
		if len(buf)+n > maxUAPIReply {
			return dev, false, ErrUAPI
		}
		if len(buf)+n > cap(buf) {
			grown := make([]byte, len(buf), max(2*cap(buf), len(buf)+n))
			copy(grown, buf)
			clear(buf[:cap(buf)])
			buf = grown
		}
		buf = append(buf, chunk[:n]...)
		clear(chunk[:n])
		if rerr != nil && !complete(buf) {
			return dev, false, fail(ErrUAPI, rerr)
		}
	}
	dev, err = parseUAPI(buf)
	return dev, err == nil, err
}

// complete reports whether an answer has come in whole: it ends with an
// empty line.
func complete(buf []byte) bool {
	return bytes.Equal(buf, []byte("\n")) || bytes.HasSuffix(buf, []byte("\n\n"))
}

// parseUAPI reads the answer of a "get=1": lines of key=value, ended by an
// empty line. It needs private_key before the first peer and errno=0; the
// public keys of the peers and their allowed_ip lines are kept. The private
// key is decoded into a buffer of its own, used to compute the public key
// and cleared; it appears in no error.
func parseUAPI(buf []byte) (uapiDevice, error) {
	var dev uapiDevice
	var cur *uapiPeer
	havePrivate, haveErrno := false, false
	body, ok := bytes.CutSuffix(buf, []byte("\n\n"))
	if !ok {
		return dev, ErrUAPI
	}
	for line := range bytes.SplitSeq(body, []byte("\n")) {
		key, value, ok := bytes.Cut(line, []byte("="))
		if !ok {
			return dev, ErrUAPI
		}
		switch string(key) {
		case "private_key":
			if havePrivate || cur != nil {
				return dev, ErrUAPI
			}
			pub, err := publicKey(value)
			if err != nil {
				return dev, err
			}
			dev.publicKey, havePrivate = pub, true
		case "public_key":
			var k [32]byte
			if len(value) != 2*len(k) {
				return dev, ErrUAPI
			}
			if _, err := hex.Decode(k[:], value); err != nil {
				return dev, ErrUAPI
			}
			dev.peers = append(dev.peers, uapiPeer{key: k})
			cur = &dev.peers[len(dev.peers)-1]
		case "allowed_ip":
			if cur == nil {
				return dev, ErrUAPI
			}
			p, err := netip.ParsePrefix(string(value))
			if err != nil {
				return dev, ErrUAPI
			}
			cur.allowed = append(cur.allowed, p)
		case "errno":
			if haveErrno || string(value) != "0" {
				return dev, ErrUAPI
			}
			haveErrno = true
		}
	}
	if !havePrivate || !haveErrno {
		return dev, ErrUAPI
	}
	return dev, nil
}

// publicKey computes the public key of the hex private key text.
func publicKey(text []byte) ([32]byte, error) {
	var pub [32]byte
	priv := make([]byte, 32)
	defer clear(priv)
	if len(text) != 2*len(priv) {
		return pub, ErrUAPI
	}
	if _, err := hex.Decode(priv, text); err != nil {
		return pub, ErrUAPI
	}
	out, err := curve25519.X25519(priv, curve25519.Basepoint)
	if err != nil {
		return pub, ErrUAPI
	}
	copy(pub[:], out)
	return pub, nil
}

// Occupants implements port.LegacyTunnel from one listing of the
// interfaces and the IPv4 routing table. Each tool call has 5 s, the whole
// call 15 s.
func (l *LegacyTunnel) Occupants(gateway, device netip.Addr, exclude []string) ([]string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), opTimeout)
	defer cancel()
	snap, err := readSnapshot(ctx, l.run)
	if err != nil {
		return nil, err
	}
	return snap.occupants(gateway, device, exclude), nil
}
