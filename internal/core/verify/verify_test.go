package verify

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/blue126/remotecc-client/internal/core/codes"
	"github.com/blue126/remotecc-client/internal/core/control"
	"github.com/blue126/remotecc-client/internal/port"
	"github.com/blue126/remotecc-client/internal/port/fake"
)

const (
	device  = "demo"
	vm      = "oci-hub-vm1"
	gateway = "192.0.2.10"
	desktop = "https://" + gateway + ":8443/"
)

// stateDir is an absolute path on this system.
var stateDir = filepath.Join(map[bool]string{true: `C:\`, false: "/"}[runtime.GOOS == "windows"], "Users", "e", ".remotecc", device)

var (
	now  = time.Date(2026, 12, 7, 8, 0, 0, 0, time.UTC)
	leaf = []byte("leaf certificate DER")
)

func digest(der []byte) string {
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

func ptr(s string) *string { return &s }

// goodStatus is the status of a daemon with a fresh tunnel.
func goodStatus() control.StatusData {
	return control.StatusData{
		Version: "1.2.3", DeviceID: ptr(device), AutoCheck: true, Tunnel: control.TunnelStateUp,
		Route: ptr("主线路"), LastHandshake: ptr(now.Add(-30 * time.Second).Format(time.RFC3339)),
		EmployeeStateDir: stateDir, VMHostname: ptr(vm), TLSCertificateSHA256: ptr(digest(leaf)), DesktopURL: ptr(desktop),
	}
}

// daemon serves one connection as a daemon that answers status with s.
func daemon(t *testing.T, s control.StatusData) func(net.Conn) {
	return func(conn net.Conn) {
		defer conn.Close()
		r := bufio.NewReader(conn)
		if _, err := r.ReadString('\n'); err != nil {
			return
		}
		if _, err := conn.Write([]byte(`{"v":"1.0"}` + "\n")); err != nil {
			return
		}
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		var req struct{ ID, Cmd string }
		if json.Unmarshal([]byte(line), &req) != nil || req.Cmd != "status" {
			t.Errorf("request %q", line)
			return
		}
		data, _ := json.Marshal(s)
		fmt.Fprintf(conn, `{"id":%q,"code":"OK","data":%s,"next":null}`+"\n", req.ID, data)
	}
}

func code(c codes.Code) *codes.Code { return &c }

type env struct {
	dialer  *fake.ControlDialer
	fetcher *fake.Fetcher
	procs   *fake.ProcRunner
	clock   *fake.Clock
}

func newEnv(t *testing.T, s control.StatusData) *env {
	e := &env{
		dialer:  &fake.ControlDialer{Handler: daemon(t, s)},
		fetcher: &fake.Fetcher{Leaves: map[string][]byte{gateway + ":8443": leaf}},
		procs: &fake.ProcRunner{Handler: func(context.Context, port.Cmd) (port.Result, error) {
			return port.Result{Stdout: []byte(vm + "\n")}, nil
		}},
		clock: fake.NewClock(now),
	}
	t.Cleanup(e.dialer.Wait)
	return e
}

func (e *env) run() Report {
	return Run(context.Background(), Deps{Control: e.dialer, Clock: e.clock, Fetcher: e.fetcher, Procs: e.procs})
}

// states returns the outcome of each check as a string, such as "ok ok
// failed skipped skipped skipped".
func states(r Report) string {
	var s []string
	for i, res := range r.Results {
		if res.Check != Checks[i] {
			return "out of order"
		}
		s = append(s, string(res.State))
	}
	return strings.Join(s, " ")
}

// counts are the uses of the ports of the checks.
type counts struct{ dials, tls, ssh int }

func (e *env) counts() counts {
	return counts{e.dialer.Dials(), e.fetcher.Calls(), len(e.procs.Calls)}
}

// needsSSH skips a test that runs ssh where SSHPath is not a path.
func needsSSH(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("no ssh on Windows")
	}
}

func TestMatrix(t *testing.T) {
	sshResult := func(code int, stdout, stderr string) func(context.Context, port.Cmd) (port.Result, error) {
		return func(context.Context, port.Cmd) (port.Result, error) {
			return port.Result{ExitCode: code, Stdout: []byte(stdout), Stderr: []byte(stderr)}, nil
		}
	}
	for name, tc := range map[string]struct {
		status func(*control.StatusData)
		env    func(*env)
		want   codes.Code
		states string
		counts counts
	}{
		"all pass": {want: codes.ConnectionVerified, states: "ok ok ok ok ok ok", counts: counts{1, 1, 1}},
		"handshake at the limit": {status: func(s *control.StatusData) {
			s.LastHandshake = ptr(now.Add(-HandshakeWindow).Format(time.RFC3339))
		}, want: codes.ConnectionVerified, states: "ok ok ok ok ok ok", counts: counts{1, 1, 1}},
		"ssh prints CRLF": {env: func(e *env) { e.procs.Handler = sshResult(0, vm+"\r\n", "") },
			want: codes.ConnectionVerified, states: "ok ok ok ok ok ok", counts: counts{1, 1, 1}},

		"no endpoint": {env: func(e *env) { e.dialer.Err = fmt.Errorf("dial: %w", port.ErrNoEndpoint) },
			want: codes.DaemonNotRunning, states: "failed skipped skipped skipped skipped skipped", counts: counts{1, 0, 0}},
		"nobody listens": {env: func(e *env) { e.dialer.Handler = func(c net.Conn) { _ = c.Close() } },
			want: codes.DaemonNotRunning, states: "failed skipped skipped skipped skipped skipped", counts: counts{1, 0, 0}},
		"refused by the system": {env: func(e *env) { e.dialer.Err = fmt.Errorf("dial: %w", port.ErrRefused) },
			want: codes.NotAuthorized, states: "failed skipped skipped skipped skipped skipped", counts: counts{1, 0, 0}},
		"refused by the daemon": {env: func(e *env) {
			e.dialer.Handler = func(c net.Conn) {
				defer c.Close()
				_, _ = c.Write([]byte(`{"id":null,"code":"NOT_AUTHORIZED","data":null,"next":null}` + "\n"))
			}
		}, want: codes.NotAuthorized, states: "failed skipped skipped skipped skipped skipped", counts: counts{1, 0, 0}},

		"another device": {status: func(s *control.StatusData) { s.EmployeeStateDir = "/Users/e/.remotecc/other" },
			want: codes.DaemonNotRunning, states: "failed skipped skipped skipped skipped skipped", counts: counts{1, 0, 0}},
		"no device": {status: func(s *control.StatusData) {
			s.DeviceID, s.VMHostname, s.TLSCertificateSHA256, s.DesktopURL = nil, nil, nil, nil
		}, want: codes.DaemonNotRunning, states: "failed skipped skipped skipped skipped skipped", counts: counts{1, 0, 0}},
		"empty device": {status: func(s *control.StatusData) { s.DeviceID, s.EmployeeStateDir = ptr(""), "/" },
			want: codes.DaemonNotRunning, states: "failed skipped skipped skipped skipped skipped", counts: counts{1, 0, 0}},
		"relative state dir": {status: func(s *control.StatusData) { s.EmployeeStateDir = device },
			want: codes.DaemonNotRunning, states: "failed skipped skipped skipped skipped skipped", counts: counts{1, 0, 0}},

		"tunnel down": {status: func(s *control.StatusData) { s.Tunnel, s.Route, s.LastHandshake = control.TunnelStateDown, nil, nil },
			want: codes.TunnelDown, states: "ok failed skipped skipped skipped skipped", counts: counts{1, 0, 0}},
		"tunnel connecting": {status: func(s *control.StatusData) { s.Tunnel, s.Route = control.TunnelStateConnecting, nil },
			want: codes.TunnelDown, states: "ok failed skipped skipped skipped skipped", counts: counts{1, 0, 0}},

		"route conflict": {status: func(s *control.StatusData) {
			s.Tunnel, s.Route, s.Problem = control.TunnelStateConnecting, nil, code(codes.RouteConflict)
		}, want: codes.RouteConflict, states: "ok failed skipped skipped skipped skipped", counts: counts{1, 0, 0}},
		"problem not known": {status: func(s *control.StatusData) {
			s.Tunnel, s.Route, s.Problem = control.TunnelStateConnecting, nil, code("NEW_PROBLEM")
		}, want: codes.TunnelDown, states: "ok failed skipped skipped skipped skipped", counts: counts{1, 0, 0}},
		"no problem": {status: func(s *control.StatusData) {
			s.Tunnel, s.Route, s.Problem = control.TunnelStateConnecting, nil, code(codes.OK)
		}, want: codes.TunnelDown, states: "ok failed skipped skipped skipped skipped", counts: counts{1, 0, 0}},

		"connecting before the device is read": {status: func(s *control.StatusData) {
			s.Tunnel, s.Route = control.TunnelStateConnecting, nil
			s.DeviceID, s.VMHostname, s.TLSCertificateSHA256, s.DesktopURL = nil, nil, nil, nil
		}, want: codes.TunnelDown, states: "ok failed skipped skipped skipped skipped", counts: counts{1, 0, 0}},
		"up without a device": {status: func(s *control.StatusData) { s.DeviceID = nil },
			want: codes.DaemonNotRunning, states: "failed skipped skipped skipped skipped skipped", counts: counts{1, 0, 0}},

		"handshake 181 s ago": {status: func(s *control.StatusData) {
			s.LastHandshake = ptr(now.Add(-181 * time.Second).Format(time.RFC3339))
		}, want: codes.NoRecentHandshake, states: "ok ok failed skipped skipped skipped", counts: counts{1, 0, 0}},
		"no handshake": {status: func(s *control.StatusData) { s.LastHandshake = nil },
			want: codes.NoRecentHandshake, states: "ok ok failed skipped skipped skipped", counts: counts{1, 0, 0}},
		"handshake unreadable": {status: func(s *control.StatusData) { s.LastHandshake = ptr("yesterday") },
			want: codes.NoRecentHandshake, states: "ok ok failed skipped skipped skipped", counts: counts{1, 0, 0}},

		"other certificate": {env: func(e *env) { e.fetcher.Leaves[gateway+":8443"] = []byte("another") },
			want: codes.TLSPinFailed, states: "ok ok ok failed skipped skipped", counts: counts{1, 1, 0}},
		"certificate unreachable": {env: func(e *env) { e.fetcher.LeafErr = errors.New("connection refused") },
			want: codes.TLSPinFailed, states: "ok ok ok failed skipped skipped", counts: counts{1, 1, 0}},
		"desktop entry not https": {status: func(s *control.StatusData) { s.DesktopURL = ptr("http://" + gateway + ":8443/") },
			want: codes.TLSPinFailed, states: "ok ok ok failed skipped skipped", counts: counts{1, 0, 0}},

		"host key mismatch": {env: func(e *env) {
			e.procs.Handler = sshResult(255, "", "@@@ WARNING @@@\r\nHost key verification failed.\r\n")
		}, want: codes.SSHHostKeyMismatch, states: "ok ok ok ok failed skipped", counts: counts{1, 1, 1}},
		"ssh fails": {env: func(e *env) { e.procs.Handler = sshResult(255, "", "ssh: connect to host: Connection timed out\n") },
			want: codes.SSHConnectionFailed, states: "ok ok ok ok failed skipped", counts: counts{1, 1, 1}},
		"ssh exits 1 without the text": {env: func(e *env) { e.procs.Handler = sshResult(1, vm+"\n", "") },
			want: codes.SSHConnectionFailed, states: "ok ok ok ok failed skipped", counts: counts{1, 1, 1}},
		"ssh cannot run": {env: func(e *env) {
			e.procs.Handler = func(context.Context, port.Cmd) (port.Result, error) { return port.Result{}, port.ErrOutputIncomplete }
		}, want: codes.SSHConnectionFailed, states: "ok ok ok ok failed skipped", counts: counts{1, 1, 1}},

		"other hostname": {env: func(e *env) { e.procs.Handler = sshResult(0, "oci-hub-vm2\n", "") },
			want: codes.WorkspaceIDMismatch, states: "ok ok ok ok ok failed", counts: counts{1, 1, 1}},
		"hostname with a suffix": {env: func(e *env) { e.procs.Handler = sshResult(0, vm+".local\n", "") },
			want: codes.WorkspaceIDMismatch, states: "ok ok ok ok ok failed", counts: counts{1, 1, 1}},
	} {
		t.Run(name, func(t *testing.T) {
			if tc.counts.ssh > 0 {
				needsSSH(t)
			}
			s := goodStatus()
			if tc.status != nil {
				tc.status(&s)
			}
			e := newEnv(t, s)
			if tc.env != nil {
				tc.env(e)
			}
			r := e.run()
			if r.Code != tc.want {
				t.Errorf("code %s, want %s (%s)", r.Code, tc.want, r.Detail)
			}
			if got := states(r); got != tc.states {
				t.Errorf("checks %q, want %q", got, tc.states)
			}
			if got := e.counts(); got != tc.counts {
				t.Errorf("port calls %+v, want %+v", got, tc.counts)
			}
			if (r.Code == codes.ConnectionVerified) != (r.Detail == "") {
				t.Errorf("detail %q", r.Detail)
			}
			for _, secret := range []string{"WARNING", "timed out"} {
				if strings.Contains(r.Detail, secret) {
					t.Errorf("detail shows what ssh printed: %q", r.Detail)
				}
			}
		})
	}
}

// TestCheckDesktopPin tells a certificate that differs from one that cannot
// be read, which verify reports alike.
func TestCheckDesktopPin(t *testing.T) {
	done, cancel := context.WithCancel(context.Background())
	cancel()
	for name, tc := range map[string]struct {
		ctx     context.Context
		url     string
		pin     string
		leaf    []byte
		leafErr error
		want    Pin
		calls   int
	}{
		"matches":         {url: desktop, pin: digest(leaf), leaf: leaf, want: PinMatches, calls: 1},
		"upper case pin":  {url: desktop, pin: strings.ToUpper(digest(leaf)), leaf: leaf, want: PinMatches, calls: 1},
		"differs":         {url: desktop, pin: digest(leaf), leaf: []byte("another"), want: PinDiffers, calls: 1},
		"empty pin":       {url: desktop, pin: "", leaf: leaf, want: PinDiffers, calls: 1},
		"unreachable":     {url: desktop, pin: digest(leaf), leafErr: errors.New("connection refused"), want: PinUnreadable, calls: 1},
		"too late":        {ctx: done, url: desktop, pin: digest(leaf), leaf: leaf, want: PinUnreadable, calls: 1},
		"not https":       {url: "http://" + gateway + ":8443/", pin: digest(leaf), leaf: leaf, want: PinUnreadable},
		"without a port":  {url: "https://" + gateway + "/", pin: digest(leaf), leaf: leaf, want: PinUnreadable},
		"with a password": {url: "https://u:p@" + gateway + ":8443/", pin: digest(leaf), leaf: leaf, want: PinUnreadable},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := tc.ctx
			if ctx == nil {
				ctx = context.Background()
			}
			f := &fake.Fetcher{Leaves: map[string][]byte{gateway + ":8443": tc.leaf}, LeafErr: tc.leafErr}
			got, detail := CheckDesktopPin(ctx, f, tc.url, tc.pin)
			if got != tc.want || (detail == "") != (got == PinMatches) {
				t.Errorf("%d (%q), want %d", got, detail, tc.want)
			}
			if f.Calls() != tc.calls {
				t.Errorf("%d connections, want %d", f.Calls(), tc.calls)
			}
		})
	}
}

func TestSSHCommand(t *testing.T) {
	needsSSH(t)
	e := newEnv(t, goodStatus())
	if r := e.run(); r.Code != codes.ConnectionVerified {
		t.Fatal(r.Code)
	}
	if len(e.procs.Calls) != 1 {
		t.Fatalf("%d runs", len(e.procs.Calls))
	}
	cmd := e.procs.Calls[0]
	want := []string{"-F", filepath.Join(stateDir, "ssh_config"), "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
		"-o", "ConnectTimeout=10", "--", vm, "hostname"}
	if cmd.Path != "/usr/bin/ssh" || !slices.Equal(cmd.Args, want) || cmd.InheritEnv || cmd.Cred != nil || cmd.Stdin != nil {
		t.Errorf("%+v", cmd)
	}
	if len(cmd.Env) == 0 || slices.ContainsFunc(cmd.Env, func(kv string) bool { return strings.HasPrefix(kv, "SSH_AUTH_SOCK=") }) {
		t.Errorf("environment %q", cmd.Env)
	}
	if got := e.fetcher.LeafRequests; !slices.Equal(got, []string{gateway + ":8443"}) {
		t.Errorf("certificate of %q", got)
	}
}

// A device that was only updated has its files where earlier versions put
// them: verify uses the directory that the daemon reports.
func TestEarlierStateDir(t *testing.T) {
	needsSSH(t)
	const dir = "/Users/e/EmployeeWorkspace/remotecc/" + device
	s := goodStatus()
	s.EmployeeStateDir = dir
	e := newEnv(t, s)
	if r := e.run(); r.Code != codes.ConnectionVerified {
		t.Fatal(r.Code, r.Detail)
	}
	if args := e.procs.Calls[0].Args; !slices.Equal(args[:2], []string{"-F", dir + "/ssh_config"}) {
		t.Errorf("ssh %q", args)
	}
}

// TestStartDesktop runs the program of the workspace over the same ssh as
// verify, and tells apart who failed.
func TestStartDesktop(t *testing.T) {
	needsSSH(t)
	for name, tc := range map[string]struct {
		res  port.Result
		err  error
		want Start
	}{
		"ready":    {res: port.Result{Stdout: []byte("ready https://192.0.2.1:8443/\n")}, want: DesktopRuns},
		"refused":  {res: port.Result{ExitCode: 1, Stderr: []byte("Desktop start failed\n")}, want: DesktopNotStarted},
		"ssh":      {res: port.Result{ExitCode: 255, Stderr: []byte("ssh: connect to host 192.0.2.1 port 22: Connection refused\r\n")}, want: DesktopNoSSH},
		"host key": {res: port.Result{ExitCode: 255, Stderr: []byte("Host key verification failed.\r\n")}, want: DesktopHostKey},
		"no ssh":   {err: errors.New("broken"), want: DesktopNoSSH},
		"too late": {err: context.DeadlineExceeded, want: DesktopNotStarted},
	} {
		t.Run(name, func(t *testing.T) {
			procs := &fake.ProcRunner{Handler: func(context.Context, port.Cmd) (port.Result, error) { return tc.res, tc.err }}
			if got := StartDesktop(context.Background(), procs, stateDir, vm); got != tc.want {
				t.Errorf("%d, want %d", got, tc.want)
			}
			want := SSHCommand(stateDir, vm)
			want.Args[len(want.Args)-1] = "/usr/bin/systemctl is-active --quiet employee-desktop.service || /usr/local/bin/workspace-desktop start"
			if len(procs.Calls) != 1 || !reflect.DeepEqual(procs.Calls[0], want) {
				t.Errorf("ran %+v, want %+v", procs.Calls, want)
			}
		})
	}
}

// TestReportCarriesTheStatus gives the caller what the daemon said, also when
// a later check fails.
func TestReportCarriesTheStatus(t *testing.T) {
	e := newEnv(t, goodStatus())
	e.fetcher.LeafErr = errors.New("no")
	r := e.run()
	if r.Status == nil || *r.Status.DeviceID != device || *r.Status.VMHostname != vm {
		t.Errorf("status %+v", r.Status)
	}
	e = newEnv(t, goodStatus())
	e.dialer.Err = port.ErrNoEndpoint
	if r := e.run(); r.Status != nil {
		t.Errorf("status %+v without a daemon", r.Status)
	}
}

// TestRealServerRefusal runs against the control server of the daemon, which
// refuses an account that is not the employee before it reads anything.
func TestRealServerRefusal(t *testing.T) {
	employee := port.Identity{Kind: port.IdentityUID, Value: "501"}
	stranger := port.Identity{Kind: port.IdentityUID, Value: "502"}
	for _, tc := range []struct {
		peer port.Identity
		want codes.Code
	}{
		{stranger, codes.NotAuthorized},
		{employee, codes.ConnectionVerified},
	} {
		if tc.want == codes.ConnectionVerified {
			needsSSH(t)
		}
		lis := &fake.ControlListener{}
		srv, err := control.NewServer(control.Config{
			Employee: employee, Peers: &fake.PeerCred{ByConn: fake.PeerOf}, Clock: fake.NewClock(now),
			Handlers: map[string]control.Handler{control.CmdStatus: control.Handle(
				func(context.Context, control.NoArgs) (control.Result, error) {
					return control.Result{Code: codes.OK, Data: goodStatus()}, nil
				})},
		})
		if err != nil {
			t.Fatal(err)
		}
		ln, err := lis.Listen(context.Background(), "/run/x.sock", employee)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- srv.Serve(ctx, ln) }()

		e := newEnv(t, goodStatus())
		e.dialer.Handler, e.dialer.Listener, e.dialer.Peer = nil, lis, tc.peer
		r := e.run()
		cancel()
		<-done
		if r.Code != tc.want {
			t.Errorf("%v: %s, want %s", tc.peer, r.Code, tc.want)
		}
		if tc.want == codes.NotAuthorized && (e.fetcher.Calls() != 0 || len(e.procs.Calls) != 0) {
			t.Errorf("%v: checks ran after the refusal", tc.peer)
		}
	}
}
