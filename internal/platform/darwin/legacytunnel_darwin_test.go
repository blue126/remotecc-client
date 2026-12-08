package darwin

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdh"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/blue126/remotecc-client/internal/port"
	"github.com/blue126/remotecc-client/internal/port/fake"
)

const (
	ltName    = "wh-12345678"
	ltIface   = "utun5"
	ltGateway = "192.0.2.1"
	ltDevice  = "192.0.2.20"
)

// ltPrivate is the private key of the legacy interface, and ltPeer the
// public key of its peer.
var (
	ltPrivate = bytes.Repeat([]byte{0x11}, 32)
	ltPeer    = bytes.Repeat([]byte{0x22}, 32)
)

// ltPublic is the public key of ltPrivate, computed apart from the code
// under test.
func ltPublic(t *testing.T) string {
	t.Helper()
	k, err := ecdh.X25519().NewPrivateKey(ltPrivate)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(k.PublicKey().Bytes())
}

// ltReply is the answer of wireguard-go to get=1 for the legacy interface.
func ltReply() string {
	return "private_key=" + hex.EncodeToString(ltPrivate) + "\n" +
		"listen_port=51820\n" +
		"fwmark=0\n" +
		"public_key=" + hex.EncodeToString(ltPeer) + "\n" +
		"endpoint=203.0.113.5:51824\n" +
		"persistent_keepalive_interval=15\n" +
		"allowed_ip=" + ltGateway + "/32\n" +
		"rx_bytes=10\n" +
		"tx_bytes=20\n" +
		"errno=0\n\n"
}

// ltRig is a wireguard run directory with a name file, a sim with the
// interface and a control socket that answers.
type ltRig struct {
	t   *testing.T
	dir string
	s   *sim
	lt  *LegacyTunnel
	// reply gives the answer to a request; nil closes without one.
	reply func(req string) string
	// requests counts the connections the socket accepted.
	requests chan string
}

func newLTRig(t *testing.T) *ltRig {
	t.Helper()
	// Unix socket paths are short: t.TempDir can be too long on macOS.
	dir, err := os.MkdirTemp("", "lt")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	ltMust(t, os.Chmod(dir, 0o755))
	s := newSim()
	s.do(func() {
		s.addIface(ltIface, true, 1420, inetAddr{
			local: netip.MustParseAddr(ltDevice), dest: netip.MustParseAddr(ltDevice), mask: hostMask,
		})
		s.routes = append(s.routes,
			simRoute{dest: ltDevice, gateway: ltDevice, flags: "UH", netif: ltIface},
			simRoute{dest: ltGateway, gateway: ltIface, flags: "UHS", netif: ltIface})
	})
	r := &ltRig{t: t, dir: dir, s: s, requests: make(chan string, 16)}
	r.lt = NewLegacyTunnel(&fake.ProcRunner{Handler: s.run})
	r.lt.dir, r.lt.owner = dir, uint32(os.Getuid())
	r.reply = func(string) string { return ltReply() }
	r.writeName(ltIface + "\n")
	r.listen()
	return r
}

func ltMust(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func (r *ltRig) namePath() string { return filepath.Join(r.dir, ltName+".name") }
func (r *ltRig) sockPath() string { return filepath.Join(r.dir, ltIface+".sock") }

func (r *ltRig) writeName(content string) {
	r.t.Helper()
	ltMust(r.t, os.WriteFile(r.namePath(), []byte(content), 0o644))
	ltMust(r.t, os.Chmod(r.namePath(), 0o644))
}

// listen serves the control socket until the test ends.
func (r *ltRig) listen() *net.UnixListener {
	r.t.Helper()
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: r.sockPath(), Net: "unix"})
	if err != nil {
		r.t.Fatal(err)
	}
	r.t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				br := bufio.NewReader(conn)
				var req strings.Builder
				for {
					line, err := br.ReadString('\n')
					req.WriteString(line)
					if err != nil || line == "\n" {
						break
					}
				}
				r.requests <- req.String()
				if r.reply == nil {
					return
				}
				_, _ = conn.Write([]byte(r.reply(req.String())))
			}()
		}
	}()
	return ln
}

func (r *ltRig) find() (port.LegacyInfo, bool, error) {
	r.t.Helper()
	return r.lt.Find(ltName)
}

func (r *ltRig) wantNone() {
	r.t.Helper()
	info, found, err := r.find()
	if err != nil || found {
		r.t.Fatalf("found %v %+v, err %v", found, info, err)
	}
}

func (r *ltRig) wantErr(kind error) error {
	r.t.Helper()
	_, found, err := r.find()
	if found || !errors.Is(err, kind) {
		r.t.Fatalf("found %v, err %v, want %v", found, err, kind)
	}
	noSecret(r.t, err)
	return err
}

// noSecret fails when err shows the private key in any form.
func noSecret(t *testing.T, err error) {
	t.Helper()
	for _, form := range []string{"%v", "%+v", "%#v"} {
		s := fmt.Sprintf(form, err)
		if strings.Contains(s, hex.EncodeToString(ltPrivate)[:16]) || strings.Contains(s, base64.StdEncoding.EncodeToString(ltPrivate)[:16]) {
			t.Errorf("%s shows the private key: %s", form, s)
		}
	}
}

func TestLegacyFind(t *testing.T) {
	r := newLTRig(t)
	info, found, err := r.find()
	if err != nil || !found {
		t.Fatalf("found %v, err %v", found, err)
	}
	want := port.LegacyInfo{
		Interface:     ltIface,
		PublicKey:     ltPublic(t),
		PeerPublicKey: base64.StdEncoding.EncodeToString(ltPeer),
		AllowedIPs:    []netip.Prefix{netip.MustParsePrefix(ltGateway + "/32")},
		Addresses:     []netip.Prefix{netip.MustParsePrefix(ltDevice + "/32")},
	}
	if fmt.Sprint(info) != fmt.Sprint(want) {
		t.Errorf("got %+v, want %+v", info, want)
	}
	if req := <-r.requests; req != "get=1\n\n" {
		t.Errorf("request %q", req)
	}
	if !slices.Equal(r.s.callList(), []string{"ifconfig -a", "netstat -rn -f inet"}) {
		t.Errorf("tools %q", r.s.callList())
	}
	if len(r.s.badEnv) != 0 {
		t.Errorf("tool environment %q", r.s.badEnv)
	}
}

// Two peers: no peer key, the allowed IPs of both.
func TestLegacyFindTwoPeers(t *testing.T) {
	r := newLTRig(t)
	r.reply = func(string) string {
		return strings.Replace(ltReply(), "errno=0", "public_key="+strings.Repeat("33", 32)+"\nallowed_ip=10.9.0.0/16\nerrno=0", 1)
	}
	info, found, err := r.find()
	if err != nil || !found {
		t.Fatalf("found %v, err %v", found, err)
	}
	if info.PeerPublicKey != "" || len(info.AllowedIPs) != 2 {
		t.Errorf("%+v", info)
	}
}

// What a crashed or rebooted tunnel leaves is no running tunnel.
func TestLegacyFindNotRunning(t *testing.T) {
	t.Run("no run directory", func(t *testing.T) {
		r := newLTRig(t)
		r.lt.dir = filepath.Join(r.dir, "missing")
		r.wantNone()
	})
	t.Run("no name file", func(t *testing.T) {
		r := newLTRig(t)
		ltMust(t, os.Remove(r.namePath()))
		r.wantNone()
		if len(r.s.callList()) != 0 {
			t.Errorf("tools ran: %q", r.s.callList())
		}
	})
	t.Run("interface not listed", func(t *testing.T) {
		r := newLTRig(t)
		r.writeName("utun9\n")
		r.wantNone()
		if len(r.requests) != 0 {
			t.Error("the socket was asked")
		}
	})
	t.Run("no socket", func(t *testing.T) {
		r := newLTRig(t)
		ltMust(t, os.Remove(r.sockPath()))
		r.wantNone()
	})
	t.Run("connection refused", func(t *testing.T) {
		r := newLTRig(t)
		ltMust(t, os.Remove(r.sockPath()))
		ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: r.sockPath(), Net: "unix"})
		ltMust(t, err)
		ln.SetUnlinkOnClose(false)
		ltMust(t, ln.Close())
		r.wantNone()
	})
}

func TestLegacyFindBadAnswer(t *testing.T) {
	priv := "private_key=" + hex.EncodeToString(ltPrivate) + "\n"
	for name, reply := range map[string]string{
		"errno not zero":       strings.Replace(ltReply(), "errno=0", "errno=1", 1),
		"no errno":             strings.Replace(ltReply(), "errno=0\n", "", 1),
		"no private key":       strings.Replace(ltReply(), priv, "", 1),
		"private key short":    strings.Replace(ltReply(), priv, "private_key=abcd\n", 1),
		"private key not hex":  strings.Replace(ltReply(), priv, "private_key="+strings.Repeat("zz", 32)+"\n", 1),
		"private key in peer":  strings.Replace(ltReply(), "errno=0", strings.TrimSuffix(priv, "\n")+"\nerrno=0", 1),
		"peer key not hex":     strings.Replace(ltReply(), hex.EncodeToString(ltPeer), strings.Repeat("zz", 32), 1),
		"allowed ip malformed": strings.Replace(ltReply(), ltGateway+"/32", "nonsense", 1),
		"allowed ip no peer":   priv + "allowed_ip=10.0.0.0/8\nerrno=0\n\n",
		"line without =":       strings.Replace(ltReply(), "fwmark=0", "fwmark", 1),
		"too long":             strings.Replace(ltReply(), "fwmark=0", "x="+strings.Repeat("a", maxUAPIReply), 1),
		"cut short":            strings.TrimSuffix(ltReply(), "errno=0\n\n"),
	} {
		t.Run(name, func(t *testing.T) {
			r := newLTRig(t)
			r.reply = func(string) string { return reply }
			r.wantErr(ErrUAPI)
		})
	}
	t.Run("no answer in time", func(t *testing.T) {
		r := newLTRig(t)
		block := make(chan struct{})
		t.Cleanup(func() { close(block) })
		r.reply = func(string) string { <-block; return "" }
		r.lt.timeout = 200 * time.Millisecond
		start := time.Now()
		err := r.wantErr(ErrUAPI)
		var ne net.Error
		if !errors.As(err, &ne) || !ne.Timeout() {
			t.Errorf("not a timeout: %v", err)
		}
		if time.Since(start) > 3*time.Second {
			t.Errorf("took %v", time.Since(start))
		}
	})
	t.Run("closed without an answer", func(t *testing.T) {
		r := newLTRig(t)
		r.reply = nil
		r.wantErr(ErrUAPI)
	})
}

func TestLegacyFindUnsafe(t *testing.T) {
	for name, tc := range map[string]struct {
		edit func(r *ltRig)
		kind error
	}{
		"run directory writable by others": {func(r *ltRig) { ltMust(t, os.Chmod(r.dir, 0o777)) }, ErrLegacyDir},
		"run directory of another account": {func(r *ltRig) { r.lt.owner++ }, ErrLegacyDir},
		"run directory is a link": {func(r *ltRig) {
			link := r.dir + "-link"
			ltMust(t, os.Symlink(r.dir, link))
			t.Cleanup(func() { os.Remove(link) })
			r.lt.dir = link
		}, ErrLegacyDir},
		"name file writable by the group": {func(r *ltRig) { ltMust(t, os.Chmod(r.namePath(), 0o664)) }, ErrLegacyNameFile},
		"name file is a link": {func(r *ltRig) {
			ltMust(t, os.Remove(r.namePath()))
			ltMust(t, os.Symlink(filepath.Join(r.dir, "elsewhere"), r.namePath()))
		}, ErrLegacyNameFile},
		"name file is a directory": {func(r *ltRig) {
			ltMust(t, os.Remove(r.namePath()))
			ltMust(t, os.Mkdir(r.namePath(), 0o755))
		}, ErrLegacyNameFile},
		"name not of a utun":   {func(r *ltRig) { r.writeName("en0\n") }, ErrLegacyNameFile},
		"name without newline": {func(r *ltRig) { r.writeName(ltIface) }, ErrLegacyNameFile},
		"name with more":       {func(r *ltRig) { r.writeName(ltIface + "\nutun6\n") }, ErrLegacyNameFile},
		"name file too long":   {func(r *ltRig) { r.writeName(strings.Repeat("u", 100) + "\n") }, ErrLegacyNameFile},
		"socket is a file": {func(r *ltRig) {
			ltMust(t, os.Remove(r.sockPath()))
			ltMust(t, os.WriteFile(r.sockPath(), nil, 0o600))
		}, ErrLegacySocket},
		"ifconfig fails": {func(r *ltRig) {
			r.s.hook = func(_ context.Context, argv string, _ func() port.Result) (port.Result, error, bool) {
				if argv == "ifconfig -a" {
					return failed("ifconfig: boom"), nil, true
				}
				return port.Result{}, nil, false
			}
		}, ErrRead},
		"netstat fails": {func(r *ltRig) {
			r.s.hook = func(_ context.Context, argv string, _ func() port.Result) (port.Result, error, bool) {
				if strings.HasPrefix(argv, "netstat") {
					return port.Result{Stdout: []byte("garbage")}, nil, true
				}
				return port.Result{}, nil, false
			}
		}, ErrRead},
	} {
		t.Run(name, func(t *testing.T) {
			r := newLTRig(t)
			tc.edit(r)
			r.wantErr(tc.kind)
		})
	}
	r := newLTRig(t)
	for _, bad := range []string{"", ".", "..", "a/b", "../etc", "wh-1234567890abcdef", "a b"} {
		if _, _, err := r.lt.Find(bad); !errors.Is(err, ErrLegacyName) {
			t.Errorf("%q: %v", bad, err)
		}
	}
}

func TestLegacyOccupants(t *testing.T) {
	r := newLTRig(t)
	gw, dev := netip.MustParseAddr(ltGateway), netip.MustParseAddr(ltDevice)
	// The confirmed legacy tunnel holds both; lo0 carries a host route to
	// the device address, which does not count.
	r.s.do(func() {
		r.s.routes = append(r.s.routes, simRoute{dest: ltDevice, gateway: "127.0.0.1", flags: "UHS", netif: "lo0"})
	})
	got, err := r.lt.Occupants(gw, dev, nil)
	if err != nil || !slices.Equal(got, []string{ltIface}) {
		t.Errorf("got %q, %v", got, err)
	}
	got, err = r.lt.Occupants(gw, dev, []string{ltIface})
	if err != nil || len(got) != 0 {
		t.Errorf("excluded: %q, %v", got, err)
	}
	// Another interface with the gateway as the other end, one with a
	// route to it and one with the device address as its own.
	r.s.do(func() {
		r.s.addIface("utun8", true, 1280, inetAddr{local: netip.MustParseAddr("10.1.1.1"), dest: gw, mask: hostMask})
		r.s.addIface("utun9", true, 1280)
		r.s.addIface("en5", true, 1500, inetAddr{local: dev, mask: 0xffffff00})
		r.s.routes = append(r.s.routes, simRoute{dest: ltGateway, gateway: "link#9", flags: "UHSI", netif: "utun9"})
	})
	got, err = r.lt.Occupants(gw, dev, []string{ltIface})
	if err != nil || !slices.Equal(got, []string{"en5", "utun8", "utun9"}) {
		t.Errorf("got %q, %v", got, err)
	}
	// Unrelated addresses are held by nobody.
	got, err = r.lt.Occupants(netip.MustParseAddr("203.0.113.77"), netip.MustParseAddr("203.0.113.78"), nil)
	if err != nil || len(got) != 0 {
		t.Errorf("unrelated: %q, %v", got, err)
	}
	r.s.hook = func(context.Context, string, func() port.Result) (port.Result, error, bool) {
		return failed("boom"), nil, true
	}
	if _, err := r.lt.Occupants(gw, dev, nil); !errors.Is(err, ErrRead) {
		t.Errorf("tool failure: %v", err)
	}
}

func TestLegacyStopRestoreUnsupported(t *testing.T) {
	lt := NewLegacyTunnel(&fake.ProcRunner{})
	if lt.dir != wireguardRunDir || lt.owner != 0 || lt.timeout != uapiTimeout {
		t.Errorf("defaults %+v", lt)
	}
	if err := lt.Stop(port.LegacyInfo{}); !errors.Is(err, ErrLegacyUnsupported) {
		t.Errorf("Stop: %v", err)
	}
	if err := lt.Restore(port.LegacyInfo{}); !errors.Is(err, ErrLegacyUnsupported) {
		t.Errorf("Restore: %v", err)
	}
}
