package e2e

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/blue126/remotecc-client/internal/app/cli"
	"github.com/blue126/remotecc-client/internal/app/daemon"
	"github.com/blue126/remotecc-client/internal/app/install"
	"github.com/blue126/remotecc-client/internal/buildinfo"
	"github.com/blue126/remotecc-client/internal/core/bundle"
	"github.com/blue126/remotecc-client/internal/core/codes"
	"github.com/blue126/remotecc-client/internal/core/paths"
	"github.com/blue126/remotecc-client/internal/core/trust"
	"github.com/blue126/remotecc-client/internal/port"
	"github.com/blue126/remotecc-client/internal/port/fake"
	"github.com/blue126/remotecc-client/test/e2e/fakehub"
	"github.com/blue126/remotecc-client/test/e2e/fakerelease"
)

const (
	home       = "/Users/alice"
	program    = "/usr/local/bin/remotecc" // where install.sh puts it
	desktop    = "192.0.2.10:8443"
	vmHostname = "oci-hub-demo"
	hubName    = "hub.example.com"
)

var (
	alice       = port.User{Name: "alice", UID: 501, GID: 20, Home: home}
	certificate = []byte("the certificate of the desktop")
)

// computer is a machine on which install runs: with the device bundle in
// Downloads and the program where install.sh puts it. Its service manager
// starts the real daemon, which connects to the fake Hub, and remotecc verify
// is the real one too. Only ssh and the desktop are answered here.
type computer struct {
	*machine
	home   *fake.UserFS
	svc    *service
	legacy *fake.LegacyTunnel
	lock   *fake.InstanceLock // that of install and uninstall
	env    *fake.Env
	procs  *fake.ProcRunner // of install and of remotecc verify
	web    *fake.Fetcher    // of remotecc verify
	bundle *bundle.Bundle
	deps   install.Deps
}

// service is a service manager that runs the daemon of the machine.
type service struct {
	*fake.Service
	m *machine
	// daemon changes what the daemon depends on; nil leaves it.
	daemon func(*daemon.Deps)
}

func (s *service) Start() error {
	if err := s.Service.Start(); err != nil {
		return err
	}
	s.m.start(s.daemon)
	return nil
}

func (s *service) Stop() error {
	if err := s.Service.Stop(); err != nil {
		return err
	}
	s.m.writes = len(s.m.fs.Writes()) // install writes as well
	s.m.stop()
	s.m.lis = &fake.ControlListener{}
	return nil
}

// noInstallYet skips a test of install where the system has none.
func noInstallYet(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("no install on Windows")
	}
}

func newComputer(t *testing.T, opts fakehub.Options) *computer {
	t.Helper()
	noInstallYet(t)
	files := okBase(t)
	var device struct {
		PublicKey string `json:"client_wireguard_public_key"`
	}
	must(t, json.Unmarshal(files[bundle.FileManifest], &device))
	public, err := base64.StdEncoding.DecodeString(device.PublicKey)
	must(t, err)
	opts.Client = [32]byte(public)
	m := newMachine(t, opts)
	m.resolver.Hosts = map[string][]netip.Addr{hubName: {m.hub.Relay.Addr()}}
	m.hosts = []string{hubName, m.hub.Endpoint.Addr().String()}

	// The bundle of ok-base for this Hub and this desktop, signed again.
	pin := sha256.Sum256(certificate)
	files[bundle.FileManifest] = edited(t, files[bundle.FileManifest], map[string]any{
		"wireguard_public_key":   base64.StdEncoding.EncodeToString(m.hub.Key.Public[:]),
		"tls_certificate_sha256": hex.EncodeToString(pin[:]),
	})
	signer := fakerelease.NewSigner(21, 21)
	files[bundle.FileSignature] = signer.Sign(files[bundle.FileManifest])
	zipped, digest := zipBundle(t, files)
	trustBundlesOf(t, signer)
	b, err := install.VerifyBundle(zipped, digest)
	must(t, err)

	c := &computer{
		machine: m, home: fake.NewUserFS(), svc: &service{Service: &fake.Service{}, m: m}, legacy: &fake.LegacyTunnel{},
		lock: &fake.InstanceLock{}, web: &fake.Fetcher{Leaves: map[string][]byte{desktop: certificate}},
		env:    &fake.Env{IsElevated: true, User: port.Identity{Kind: port.IdentityUID, Value: employeeUID}, Users: []port.User{alice}},
		bundle: b,
	}
	c.procs = &fake.ProcRunner{Handler: c.runCommand}
	c.home.CreateAs(alice.UID, alice.GID)
	must(t, c.home.MkdirAll(home+"/Downloads", 0o700))
	must(t, c.home.WriteFileAtomic(home+"/Downloads/device-bundle.zip", zipped, 0o600))
	must(t, c.home.WriteFileAtomic(home+"/Downloads/device-bundle.sha256", digest, 0o600))

	must(t, m.fs.MkdirAll("/usr/local/bin", 0o755))
	c.deps = install.Deps{
		OS: runtime.GOOS, Arch: runtime.GOARCH,
		Roots: roots(), Env: c.env, PrivFS: m.fs,
		UserFS:  func(port.User) (port.UserFS, error) { return c.home, nil },
		Service: c.svc, Legacy: c.legacy, Lock: c.lock, Executable: program,
		Control: dialer{m, "0"}, Procs: c.procs, Clock: systemClock{},
	}
	c.downloaded(release("1.2.3"), fakerelease.NewSigner(1, 1))
	t.Cleanup(func() {
		if st, _ := c.svc.Status(); st == port.ServiceRunning {
			must(t, c.svc.Stop())
		}
		c.onlyCommands()
	})
	return c
}

// release returns a release that is valid now.
func release(version string) fakerelease.Release {
	now := time.Now()
	return fakerelease.Release{Version: version, Issued: now.Add(-time.Hour), Expires: now.Add(time.Hour), Program: []byte("the program of " + version)}
}

// downloaded puts r, which key has signed, where install.sh does. From then on
// install is that version, which has key built in.
func (c *computer) downloaded(r fakerelease.Release, key fakerelease.Signer) {
	c.t.Helper()
	manifest, signature := paths.ReleaseFiles(program)
	must(c.t, c.fs.WriteFileAtomic(program, r.Program, 0o755))
	must(c.t, c.fs.WriteFileAtomic(manifest.Path, r.Manifest(), 0o644))
	must(c.t, c.fs.WriteFileAtomic(signature.Path, key.Sign(r.Manifest()), 0o644))
	c.deps.Version, c.deps.UpdateKeys = r.Version, releaseKeys(c.t, key)
}

// dialer reaches the daemon of the machine that runs at the time, as the user
// uid.
type dialer struct {
	m   *machine
	uid string
}

func (d dialer) Dial(ctx context.Context) (net.Conn, error) {
	c := &fake.ControlDialer{Listener: d.m.lis, Peer: port.Identity{Kind: port.IdentityUID, Value: d.uid}}
	return c.Dial(ctx)
}

// runCommand is the ProcRunner of install, which runs remotecc verify as the
// employee, and of remotecc verify, which runs ssh.
func (c *computer) runCommand(_ context.Context, cmd port.Cmd) (port.Result, error) {
	if cmd.Path == "/usr/bin/ssh" {
		return port.Result{Stdout: []byte(vmHostname + "\n")}, nil
	}
	var stdout, stderr bytes.Buffer
	exit := cli.Main(cmd.Args, &stdout, &stderr, c.employee())
	return port.Result{ExitCode: exit, Stdout: stdout.Bytes(), Stderr: stderr.Bytes()}, nil
}

// employee is what the command line of the employee works with.
func (c *computer) employee() cli.Deps {
	return cli.Deps{
		Version: "1.2.3", Control: dialer{c.machine, employeeUID}, Clock: systemClock{}, Fetcher: c.web, Procs: c.procs,
		Env: &fake.Env{User: port.Identity{Kind: port.IdentityUID, Value: employeeUID}, Users: []port.User{alice}},
	}
}

// onlyCommands checks what install and remotecc verify ran (AD-3): the
// installed program as the employee, and ssh.
func (c *computer) onlyCommands() {
	c.t.Helper()
	installed, err := paths.ServiceExecutable(roots())
	must(c.t, err)
	for _, cmd := range c.procs.Calls {
		switch {
		case cmd.Path == installed && slices.Equal(cmd.Args, []string{"verify"}) && cmd.Cred != nil && *cmd.Cred == port.Cred{UID: alice.UID, GID: alice.GID}:
		case cmd.Path == "/usr/bin/ssh" && cmd.Cred == nil && slices.Contains(cmd.Args, vmHostname):
		default:
			c.t.Errorf("ran %+v", cmd)
		}
		if cmd.Interactive || cmd.Stdin != nil {
			c.t.Errorf("%s has a standard input", cmd.Path)
		}
	}
}

// install runs install and checks the code.
func (c *computer) install(want codes.Code) install.Result {
	c.t.Helper()
	res := install.Run(c.deps, install.Request{})
	if res.Code != want {
		c.t.Fatalf("install: %s, want %s\n%s", res.Code, want, res.Detail)
	}
	return res
}

// refused runs install and checks that it changed nothing (R13.3).
func (c *computer) refused(want codes.Code) install.Result {
	c.t.Helper()
	privileged, employee := len(c.fs.Writes()), len(c.home.Writes())
	res := c.install(want)
	if a, b := len(c.fs.Writes())-privileged, len(c.home.Writes())-employee; a != 0 || b != 0 {
		c.t.Errorf("%d writes as root, %d as the employee", a, b)
	}
	if calls := c.svc.Calls(); slices.ContainsFunc(calls, func(s string) bool { return s != "Status" }) {
		c.t.Errorf("service calls %q", calls)
	}
	if stops, restores := c.legacy.Calls(); stops != 0 || restores != 0 {
		c.t.Errorf("the legacy tunnel was stopped %d times, restored %d times", stops, restores)
	}
	if len(c.procs.Calls) != 0 || len(c.nc.Interfaces) != 0 || c.nc.Resets != 0 || c.lock.Held() {
		c.t.Errorf("ran %+v, interfaces %v, %d resets, lock held: %v", c.procs.Calls, c.nc.Interfaces, c.nc.Resets, c.lock.Held())
	}
	return res
}

// withLegacy gives the computer the tunnel of the bootstrap script, running,
// and its state directory.
func (c *computer) withLegacy() {
	c.t.Helper()
	root := c.bundle.Root
	private := bytes.Repeat([]byte{0x33}, 32)
	key, err := ecdh.X25519().NewPrivateKey(private)
	must(c.t, err)
	b64 := base64.StdEncoding.EncodeToString
	public, hub := b64(key.PublicKey().Bytes()), b64(bytes.Repeat([]byte{0x44}, 32))
	gateway := netip.PrefixFrom(root.Gateway, 32)
	c.legacy.Tunnels = map[string]port.LegacyInfo{root.TunnelName: {
		Name: root.TunnelName, Interface: "utun5", PublicKey: public, PeerPublicKey: hub,
		AllowedIPs: []netip.Prefix{gateway}, Addresses: []netip.Prefix{root.DeviceAddress},
	}}
	c.legacy.Holders = map[netip.Addr][]string{root.Gateway: {"utun5"}, root.DeviceAddress.Addr(): {"utun5"}}
	c.legacy.Tools = port.LegacyTools{WG: "/opt/homebrew/bin/wg", WGQuick: "/opt/homebrew/bin/wg-quick",
		WireGuardGo: "/opt/homebrew/bin/wireguard-go", Bash: "/opt/homebrew/bin/bash"}

	manifest, err := json.Marshal(map[string]any{
		"schema_version": 2, "profile": "oci-hub", "device_id": c.bundle.DeviceID, "ssh_gateway": root.Gateway.String(),
		"wireguard_address": root.DeviceAddress.String(), "wireguard_public_key": hub, "client_wireguard_public_key": public,
		"tunnel_name": root.TunnelName,
	})
	must(c.t, err)
	conf := "[Interface]\nPrivateKey" + " = " + b64(private) + "\nAddress = " + root.DeviceAddress.String() +
		"\n\n[Peer]\nPublicKey = " + hub + "\nEndpoint = " + hubName + ":51824\nAllowedIPs = " + gateway.String() + "\nPersistentKeepalive = 15\n"
	marker, err := paths.LegacyMarker(home)
	must(c.t, err)
	manifestFile, err := paths.LegacyManifest(home, c.bundle.DeviceID)
	must(c.t, err)
	confFile, err := paths.LegacyConf(home, c.bundle.DeviceID, root.TunnelName)
	must(c.t, err)
	dir, err := paths.LegacyDeviceDir(home, c.bundle.DeviceID)
	must(c.t, err)
	must(c.t, c.home.MkdirAll(dir, 0o700))
	for file, data := range map[string]string{marker: "1\n", manifestFile: string(manifest), confFile: conf} {
		must(c.t, c.home.WriteFileAtomic(file, []byte(data), 0o600))
	}
}

func freshInstall(t *testing.T) {
	c := newComputer(t, fakehub.Options{})
	begin := time.Now()
	res := c.install(codes.Installed)
	if res.Fields["verify"] != codes.ConnectionVerified {
		t.Errorf("fields %v", res.Fields)
	}
	if st, _ := c.svc.Status(); st != port.ServiceRunning {
		t.Errorf("service %s", st)
	}
	if code, s := c.do("status"); code != "OK" || s.LastHandshake == nil || s.VMHostname == nil || *s.VMHostname != vmHostname {
		t.Errorf("status %s, %+v", code, s)
	}
	if answer, err := fakehub.Ask(c.ctx, c.current(), "udp", fakehub.Gateway, "installed"); err != nil || answer != fakehub.Reply("installed") {
		t.Errorf("answer %q, %v, %v after the start", answer, err, time.Since(begin))
	}

	// And uninstall takes it all away again.
	if res := install.Uninstall(c.deps); res.Code != codes.OK {
		t.Fatalf("uninstall: %s\n%s", res.Code, res.Detail)
	}
	if st, _ := c.svc.Status(); st != port.ServiceNotInstalled || len(c.nc.Interfaces) != 0 {
		t.Errorf("service %s, interfaces %v", st, c.nc.Interfaces)
	}
}

// installFails has a Hub that does not answer: the daemon runs, and there is
// no handshake.
func installFails(t *testing.T) {
	c := newComputer(t, fakehub.Options{DropResponses: true})
	c.deps.Clock = fastClock{time.Now(), 40} // install waits for two minutes
	c.install(codes.InstallRolledBack)
	c.rolledBack()
}

func (c *computer) rolledBack() {
	c.t.Helper()
	if st, _ := c.svc.Status(); st != port.ServiceNotInstalled || len(c.nc.Interfaces) != 0 || c.nc.Resets == 0 {
		c.t.Errorf("service %s, interfaces %v, %d resets", st, c.nc.Interfaces, c.nc.Resets)
	}
	if config, err := paths.SSHConfig(home); err != nil {
		c.t.Error(err)
	} else if _, err := c.home.Inspect(config); err == nil {
		c.t.Error("there is a ~/.ssh/config")
	}
}

func migrationFails(t *testing.T) {
	c := newComputer(t, fakehub.Options{DropResponses: true})
	c.deps.Clock = fastClock{time.Now(), 40}
	c.withLegacy()
	c.install(codes.InstallRolledBack)
	c.rolledBack()
	if stops, restores := c.legacy.Calls(); stops != 1 || restores != 1 || !c.legacy.Running(c.bundle.Root.TunnelName) {
		t.Errorf("the legacy tunnel was stopped %d times, restored %d times, runs: %v", stops, restores, c.legacy.Running(c.bundle.Root.TunnelName))
	}
}

// verifyFails has another computer answer in the place of the desktop.
func verifyFails(t *testing.T) {
	c := newComputer(t, fakehub.Options{})
	c.web.Leaves[desktop] = []byte("another certificate")
	if res := c.install(codes.InstalledVerifyFailed); res.Fields["verify"] != codes.TLSPinFailed {
		t.Errorf("fields %v", res.Fields)
	}
	if st, _ := c.svc.Status(); st != port.ServiceRunning {
		t.Errorf("service %s", st)
	}
}

func legacyDiffers(t *testing.T) {
	c := newComputer(t, fakehub.Options{})
	c.withLegacy()
	info := c.legacy.Tunnels[c.bundle.Root.TunnelName]
	info.PublicKey = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x55}, 32))
	c.legacy.Tunnels[c.bundle.Root.TunnelName] = info
	if res := c.refused(codes.TunnelConflict); !strings.Contains(res.Detail, "public key") {
		t.Errorf("detail %q", res.Detail)
	}
}

func routeTaken(t *testing.T) {
	c := newComputer(t, fakehub.Options{})
	c.legacy.Holders = map[netip.Addr][]string{c.bundle.Root.Gateway: {"utun9"}}
	if res := c.refused(codes.RouteConflict); !strings.Contains(res.Detail, "utun9") {
		t.Errorf("detail %q", res.Detail)
	}
}

// ---- what the bundle and the program are made of ----

// okBase returns the files of the published test bundle ok-base.
func okBase(t *testing.T) map[string][]byte {
	t.Helper()
	zipped, err := os.ReadFile(filepath.Join("..", "..", "docs", "contracts", "testdata", "bundle-v3", "ok-base", bundle.OuterZipName))
	must(t, err)
	r, err := zip.NewReader(bytes.NewReader(zipped), int64(len(zipped)))
	must(t, err)
	files := map[string][]byte{}
	for _, f := range r.File {
		in, err := f.Open()
		must(t, err)
		files[f.Name], err = io.ReadAll(in)
		must(t, err)
	}
	return files
}

// zipBundle returns device-bundle.zip with files, and device-bundle.sha256.
func zipBundle(t *testing.T, files map[string][]byte) (zipped, digest []byte) {
	t.Helper()
	var out bytes.Buffer
	w := zip.NewWriter(&out)
	for name, data := range files {
		h := &zip.FileHeader{Name: name, Method: zip.Deflate}
		h.SetMode(0o600)
		e, err := w.CreateHeader(h)
		must(t, err)
		_, err = e.Write(data)
		must(t, err)
	}
	must(t, w.Close())
	sum := sha256.Sum256(out.Bytes())
	return out.Bytes(), []byte(hex.EncodeToString(sum[:]) + "\n")
}

// edited returns the JSON object data with the values of edits.
func edited(t *testing.T, data []byte, edits map[string]any) []byte {
	t.Helper()
	object := map[string]any{}
	must(t, json.Unmarshal(data, &object))
	for k, v := range edits {
		object[k] = v
	}
	out, err := json.Marshal(object)
	must(t, err)
	return out
}

// trustBundlesOf makes this a development build that trusts device bundles of
// s, until the test ends.
func trustBundlesOf(t *testing.T, s fakerelease.Signer) {
	t.Helper()
	version, keys := buildinfo.Version, buildinfo.DevBundleKeys
	t.Cleanup(func() { buildinfo.Version, buildinfo.DevBundleKeys = version, keys })
	buildinfo.Version, buildinfo.DevBundleKeys = buildinfo.DevVersion, strings.Split(string(s.Public()), "\n")[1]
}

func releaseKeys(t *testing.T, s fakerelease.Signer) trust.ReleaseKeys {
	t.Helper()
	key, err := trust.ParsePublicKey(s.Public())
	must(t, err)
	keys, err := trust.NewReleaseKeys(key)
	must(t, err)
	return keys
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
