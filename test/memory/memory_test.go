//go:build memory

package memory

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/tun"

	"github.com/blue126/remotecc-client/internal/app/daemon"
	"github.com/blue126/remotecc-client/internal/core/bundle"
	"github.com/blue126/remotecc-client/internal/core/control"
	"github.com/blue126/remotecc-client/internal/core/paths"
	"github.com/blue126/remotecc-client/internal/core/state"
	"github.com/blue126/remotecc-client/internal/port"
	"github.com/blue126/remotecc-client/internal/port/fake"
	"github.com/blue126/remotecc-client/test/e2e/fakehub"
)

const (
	// limit is the most that a sample may be, in bytes: 50 MB.
	limit = 50 * 1000 * 1000
	// interval is the time between two samples.
	interval = 10 * time.Second
	// childEnv has the setup of the daemon, and makes this test binary run it.
	childEnv = "REMOTECC_MEMORY_DAEMON"

	employee = "501"
)

var idle = flag.Duration("idle", 10*time.Minute, "how long the daemon is idle")

// setup is what the daemon needs to know of the Hub.
type setup struct {
	HubKey  [32]byte
	HubPort uint16
	WGKey   []byte
}

func TestMain(m *testing.M) {
	if s := os.Getenv(childEnv); s != "" {
		if err := runDaemon(s); err != nil {
			fmt.Fprintln(os.Stderr, "daemon:", err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	flag.Parse()
	os.Exit(m.Run())
}

// TestIdleDaemon runs a daemon in a process of its own, connected to a fake
// Hub in this one over real UDP sockets on the loopback interface, and samples
// its resident memory while nothing happens. The race detector must be off: it
// takes several times the memory.
func TestIdleDaemon(t *testing.T) {
	key := fakehub.NewKey(t)
	hub := fakehub.Start(t, fakehub.Options{Client: key.Public, UDP: true})
	config, err := json.Marshal(setup{HubKey: hub.Key.Public, HubPort: hub.Endpoint.Port(), WGKey: key.File()})
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0])
	cmd.Env = append(os.Environ(), childEnv+"="+string(config))
	cmd.Stderr = os.Stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	lines := make(chan string, 16) // nobody may read the last ones
	ended := make(chan error, 1)
	go func() {
		s := bufio.NewScanner(stdout)
		for s.Scan() {
			lines <- s.Text()
		}
		ended <- cmd.Wait()
		close(ended)
	}()
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		for range ended {
		}
	})
	// next waits for a line of the daemon.
	next := func(want string) {
		t.Helper()
		select {
		case got := <-lines:
			if got != want {
				t.Fatalf("the daemon says %q, want %q", got, want)
			}
		case err := <-ended:
			t.Fatalf("the daemon ended: %v", err)
		case <-time.After(time.Minute):
			t.Fatalf("the daemon does not say %q", want)
		}
	}
	next("connected")

	begin, highest, samples := time.Now(), 0, 0
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		size, err := resident(cmd.Process.Pid)
		if err != nil {
			t.Fatalf("no sample after %v: %v", time.Since(begin).Round(time.Second), err)
		}
		samples++
		highest = max(highest, size)
		fmt.Printf("%4.0f s  %.1f MB\n", time.Since(begin).Seconds(), float64(size)/1e6)
		if size > limit {
			t.Errorf("%d bytes after %v, more than %d", size, time.Since(begin).Round(time.Second), limit)
		}
		if time.Since(begin) >= *idle {
			break
		}
		select {
		case <-tick.C:
		case err := <-ended:
			t.Fatalf("the daemon ended after %v: %v", time.Since(begin).Round(time.Second), err)
		case line := <-lines:
			t.Fatalf("the daemon says %q", line)
		}
	}
	// It was connected all along: the last handshake is recent.
	if _, err := io.WriteString(stdin, "status\n"); err != nil {
		t.Fatal(err)
	}
	next("connected")
	_ = stdin.Close() // which stops it
	if err := <-ended; err != nil {
		t.Errorf("the daemon ended with %v", err)
	}
	fmt.Printf("highest of %d samples: %.1f MB, limit %.0f MB\n", samples, float64(highest)/1e6, float64(limit)/1e6)
}

// resident returns the resident memory of a process in bytes.
func resident(pid int) (int, error) {
	out, err := exec.Command("ps", "-o", "rss=", "-p", strconv.Itoa(pid)).Output()
	if err != nil {
		return 0, fmt.Errorf("ps: %w", err)
	}
	size, err := strconv.Atoi(strings.TrimSpace(string(out)))
	if err != nil || size <= 0 {
		return 0, fmt.Errorf("ps printed %q", out)
	}
	return size * 1024, nil
}

// ---- the daemon ----

// runDaemon runs the daemon until the standard input ends. It says
// "connected" once there is a handshake, and once for every line it reads
// while the last one is recent.
func runDaemon(config string) error {
	var s setup
	if err := json.Unmarshal([]byte(config), &s); err != nil {
		return err
	}
	roots := paths.Roots{Program: "/p", Data: "/d"}
	fs := fake.NewPrivFS()
	if err := installed(fs, roots, s); err != nil {
		return err
	}
	lis := &fake.ControlListener{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	result := make(chan error, 1)
	go func() {
		result <- daemon.Run(ctx, daemon.Deps{
			Version: "1.2.3", Roots: roots, Lock: &fake.InstanceLock{}, FS: fs, Control: lis,
			Peers: &fake.PeerCred{ByConn: fake.PeerOf}, Clock: systemClock{}, NetConfig: &fake.NetConfig{},
			Resolver: &fake.Resolver{}, NetEvents: &fake.NetEvents{}, Fetcher: &fake.Fetcher{}, Procs: &fake.ProcRunner{},
			OpenTUN: func(mtu int) (tun.Device, error) { return newSilentTUN(mtu), nil },
			Bind:    func() conn.Bind { return hubBind{conn.NewDefaultBind(), s.HubPort} },
			Log:     slog.New(slog.NewJSONHandler(io.Discard, nil)),
		})
	}()

	dialer := &fake.ControlDialer{Listener: lis, Peer: port.Identity{Kind: port.IdentityUID, Value: employee}}
	connected := func() error {
		status, err := control.QueryStatus(ctx, dialer)
		if err != nil {
			return err
		}
		if status.Tunnel != control.TunnelStateUp || status.LastHandshake == nil {
			return errors.New("not connected")
		}
		at, err := time.Parse(time.RFC3339, *status.LastHandshake)
		if err != nil {
			return err
		}
		if age := time.Since(at); age > 3*time.Minute {
			return fmt.Errorf("the last handshake was %v ago", age.Round(time.Second))
		}
		return nil
	}
	for begin := time.Now(); ; time.Sleep(100 * time.Millisecond) {
		err := connected()
		if err == nil {
			break
		}
		if time.Since(begin) > 30*time.Second {
			return err
		}
	}
	fmt.Println("connected")

	stopping := make(chan error, 1)
	go func() {
		in := bufio.NewScanner(os.Stdin)
		for in.Scan() {
			if err := connected(); err != nil {
				stopping <- err
				return
			}
			fmt.Println("connected")
		}
		stopping <- nil
	}()
	select {
	case err := <-result:
		return fmt.Errorf("ended by itself: %v", err)
	case err := <-stopping:
		cancel()
		return errors.Join(err, <-result)
	}
}

// installed writes the state files of a device with one route.
func installed(fs port.PrivFS, roots paths.Roots, s setup) error {
	files, err := paths.StateFiles(roots)
	if err != nil {
		return err
	}
	if err := fs.MkdirAll(roots.Data, 0o755); err != nil {
		return err
	}
	store, err := state.New(fs, roots)
	if err != nil {
		return err
	}
	p, err := store.PrepareInstall(&bundle.Bundle{
		DeviceID: "demo", VMHostname: "oci-hub-demo", IssuedAt: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		DesktopURL: "https://" + fakehub.Gateway.String() + ":8443/", TLSCertificateSHA256: [32]byte{1},
		Root: bundle.RootPart{
			WGKeyFile: bundle.NewSecret(s.WGKey), HubPublicKey: s.HubKey,
			DeviceAddress: netip.PrefixFrom(fakehub.DeviceAddress, 32), Gateway: fakehub.Gateway,
			Endpoints: []bundle.Endpoint{{Name: "main", Host: "127.0.0.1"}}, MTU: bundle.DefaultMTU,
		},
	}, state.State{
		Route: "main", Employee: state.Employee{Kind: port.IdentityUID, Value: employee},
		EmployeeStateDir: "/Users/e/EmployeeWorkspace/remotecc/demo",
	})
	if err != nil {
		return err
	}
	if err := p.Commit(); err != nil {
		return err
	}
	return fs.WriteFileAtomic(files.WGKey.Path, s.WGKey, files.WGKey.Mode)
}

// hubBind is the UDP of the program. Only the port is another: a Hub always
// has the same one, and the fake Hub takes one that is free.
type hubBind struct {
	conn.Bind
	port uint16
}

func (b hubBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	at, err := netip.ParseAddrPort(s)
	if err != nil {
		return nil, err
	}
	return b.Bind.ParseEndpoint(netip.AddrPortFrom(at.Addr(), b.port).String())
}

// silentTUN is an interface over which nothing is sent. The real one is in the
// kernel, and a network stack would count as memory of the daemon.
type silentTUN struct {
	mtu    int
	events chan tun.Event
	closed chan struct{}
}

func newSilentTUN(mtu int) *silentTUN {
	d := &silentTUN{mtu: mtu, events: make(chan tun.Event, 1), closed: make(chan struct{})}
	d.events <- tun.EventUp
	return d
}

func (d *silentTUN) File() *os.File { return nil }
func (d *silentTUN) Read([][]byte, []int, int) (int, error) {
	<-d.closed
	return 0, os.ErrClosed
}
func (d *silentTUN) Write(bufs [][]byte, _ int) (int, error) { return len(bufs), nil }
func (d *silentTUN) MTU() (int, error)                       { return d.mtu, nil }
func (d *silentTUN) Name() (string, error)                   { return "silent", nil }
func (d *silentTUN) Events() <-chan tun.Event                { return d.events }
func (d *silentTUN) BatchSize() int                          { return 1 }
func (d *silentTUN) Close() error {
	close(d.closed)
	close(d.events)
	return nil
}

// systemClock is the real time.
type systemClock struct{}

type systemTimer struct{ *time.Timer }

func (t systemTimer) C() <-chan time.Time { return t.Timer.C }

func (systemClock) Now() time.Time                      { return time.Now() }
func (systemClock) NewTimer(d time.Duration) port.Timer { return systemTimer{time.NewTimer(d)} }
