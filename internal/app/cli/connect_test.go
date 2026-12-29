package cli

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"path/filepath"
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

// The device of the fixtures.
const (
	fxDevice  = "demo"
	fxVM      = "oci-hub-vm1"
	fxGateway = "192.0.2.10"
)

var (
	fxNow  = time.Date(2026, 12, 7, 8, 0, 0, 0, time.UTC)
	fxLeaf = []byte("leaf " + secretMarker)
)

func ptr(s string) *string { return &s }

// absolute returns the path of elem below the root of this system.
func absolute(elem ...string) string {
	root := "/"
	if runtime.GOOS == "windows" {
		root = `C:\`
	}
	return filepath.Join(append([]string{root}, elem...)...)
}

// fixtureStatus is the status of a daemon whose tunnel had a handshake 30 s
// ago.
func fixtureStatus() control.StatusData {
	sum := sha256.Sum256(fxLeaf)
	return control.StatusData{
		Version: "1.2.3", DeviceID: ptr(fxDevice), AutoCheck: true, Tunnel: control.TunnelStateUp,
		Route: ptr("主线路"), LastHandshake: ptr(fxNow.Add(-30 * time.Second).Format(time.RFC3339)),
		EmployeeStateDir: absolute("Users", "e", "EmployeeWorkspace", "remotecc", fxDevice), VMHostname: ptr(fxVM),
		TLSCertificateSHA256: ptr(hex.EncodeToString(sum[:])), DesktopURL: ptr("https://" + fxGateway + ":8443/"),
	}
}

// scriptedDaemon answers the handshake and every status request with s.
func scriptedDaemon(s control.StatusData) func(net.Conn) {
	return func(conn net.Conn) {
		defer conn.Close()
		r := bufio.NewReader(conn)
		if _, err := r.ReadString('\n'); err != nil {
			return
		}
		if _, err := conn.Write([]byte(`{"v":"1.0"}` + "\n")); err != nil {
			return
		}
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			var req struct{ ID string }
			_ = json.Unmarshal([]byte(line), &req)
			data, _ := json.Marshal(s)
			if _, err := fmt.Fprintf(conn, `{"id":%q,"code":"OK","data":%s,"next":null}`+"\n", req.ID, data); err != nil {
				return
			}
		}
	}
}

// connectDeps are the ports of status and verify, as fakes over a daemon
// with status s and a workspace that works. ssh prints secretMarker on
// stderr, as a warning would.
type connectDeps struct {
	dialer  *fake.ControlDialer
	fetcher *fake.Fetcher
	procs   *fake.ProcRunner
}

func newConnectDeps(s control.StatusData) connectDeps {
	return connectDeps{
		dialer:  &fake.ControlDialer{Handler: scriptedDaemon(s)},
		fetcher: &fake.Fetcher{Leaves: map[string][]byte{fxGateway + ":8443": fxLeaf}},
		procs: &fake.ProcRunner{Handler: func(context.Context, port.Cmd) (port.Result, error) {
			return port.Result{Stdout: []byte(fxVM + "\n"), Stderr: []byte(secretMarker + "\n")}, nil
		}},
	}
}

func (c connectDeps) deps() Deps {
	return Deps{Version: "1.2.3-fixture", Control: c.dialer, Clock: fake.NewClock(fxNow), Fetcher: c.fetcher, Procs: c.procs, Env: &fake.Env{}}
}

// verify as root would run ssh with the employee's ssh_config as root.
func TestVerifyRefusesRoot(t *testing.T) {
	schema := loadSchema(t)
	c := newConnectDeps(fixtureStatus())
	deps := c.deps()
	deps.Env = &fake.Env{IsElevated: true}
	stdout, stderr, exit := runCLI(Commands(), deps, "verify")
	assertContract(t, schema, stdout, stderr, exit, codes.NotAuthorized)
	if c.dialer.Dials() != 0 || c.fetcher.Calls() != 0 || len(c.procs.Calls) != 0 {
		t.Errorf("dials %d, certificates %d, runs %d", c.dialer.Dials(), c.fetcher.Calls(), len(c.procs.Calls))
	}
}

func TestStatusOutput(t *testing.T) {
	schema := loadSchema(t)
	c := newConnectDeps(fixtureStatus())
	stdout, stderr, exit := runCLI(Commands(), c.deps(), "status")
	assertContract(t, schema, stdout, stderr, exit, codes.OK)
	const want = `{"schema_version":1,"code":"OK","accel_join":null,"auto_check":true,"daemon_version":"1.2.3","desktop_url":"https://192.0.2.10:8443/",` +
		`"device_id":"demo","last_handshake":"2026-12-07T07:59:30Z","problem":null,"route":"主线路","route_active":null,"tunnel":"up","update_problem":null,"version":"1.2.3-fixture","vm_hostname":"oci-hub-vm1"}` + "\n"
	if stdout != want {
		t.Errorf("stdout %s\nwant   %s", stdout, want)
	}
	// The control channel alone: no certificate, no ssh.
	if c.dialer.Dials() != 1 || c.fetcher.Calls() != 0 || len(c.procs.Calls) != 0 {
		t.Errorf("dials %d, certificates %d, runs %d", c.dialer.Dials(), c.fetcher.Calls(), len(c.procs.Calls))
	}
	if strings.Contains(stdout, "EmployeeWorkspace") || strings.Contains(stdout, *fixtureStatus().TLSCertificateSHA256) {
		t.Errorf("stdout shows the state directory or the pin: %s", stdout)
	}
}

// TestStatusRoutes has the selected route and the one in use: both show
// when they differ, in the JSON line always.
func TestStatusRoutes(t *testing.T) {
	for name, tc := range map[string]struct {
		route, active *string
		join          control.AccelJoin
		human, json   string
	}{
		"falling back": {ptr("加速"), ptr("普通"), control.AccelJoinJoining, "Route: 加速 (active: 普通)", `"route":"加速","route_active":"普通"`},
		"failed":       {ptr("加速"), ptr("普通"), control.AccelJoinFailed, "Route: 加速 (active: 普通)", `"route":"加速","route_active":"普通"`},
		"joined":       {ptr("加速"), ptr("加速"), control.AccelJoinJoined, "Route: 加速", `"route":"加速","route_active":"加速"`},
		"no tunnel":    {nil, nil, control.AccelJoinNone, "Route: none", `"route":null,"route_active":null`},
	} {
		s := fixtureStatus()
		s.Route, s.RouteActive, s.AccelJoin = tc.route, tc.active, tc.join
		stdout, _, _ := runCLI(Commands(), newConnectDeps(s).deps(), "status")
		if !strings.Contains(stdout, tc.json) || !strings.Contains(stdout, `"accel_join":"`+string(tc.join)+`"`) {
			t.Errorf("%s: %s", name, stdout)
		}
		stdout, _, _ = runCLI(Commands(), terminal(newConnectDeps(s).deps()), "status")
		if !strings.Contains(stdout, "\n"+tc.human+"\n") {
			t.Errorf("%s: %s", name, stdout)
		}
	}
}

func TestStatusWithoutDevice(t *testing.T) {
	s := fixtureStatus()
	s.DeviceID, s.VMHostname, s.TLSCertificateSHA256, s.DesktopURL = nil, nil, nil, nil
	s.Tunnel, s.Route, s.LastHandshake = control.TunnelStateConnecting, nil, nil
	stdout, _, exit := runCLI(Commands(), newConnectDeps(s).deps(), "status")
	const want = `{"schema_version":1,"code":"OK","accel_join":null,"auto_check":true,"daemon_version":"1.2.3","desktop_url":null,` +
		`"device_id":null,"last_handshake":null,"problem":null,"route":null,"route_active":null,"tunnel":"connecting","update_problem":null,"version":"1.2.3-fixture","vm_hostname":null}` + "\n"
	if stdout != want || exit != 0 {
		t.Errorf("stdout %s, exit %d", stdout, exit)
	}
}

// TestStatusProblem has a daemon that cannot connect since another interface
// has the addresses: that is the result, with all fields, and a person sees
// what to do.
func TestStatusProblem(t *testing.T) {
	schema := loadSchema(t)
	conflict := codes.RouteConflict
	s := fixtureStatus()
	s.Tunnel, s.Route, s.LastHandshake, s.Problem = control.TunnelStateConnecting, nil, nil, &conflict
	stdout, stderr, exit := runCLI(Commands(), newConnectDeps(s).deps(), "status")
	assertContract(t, schema, stdout, stderr, exit, codes.RouteConflict)
	const want = `{"schema_version":1,"code":"ROUTE_CONFLICT","accel_join":null,"auto_check":true,"daemon_version":"1.2.3","desktop_url":"https://192.0.2.10:8443/",` +
		`"device_id":"demo","last_handshake":null,"problem":"ROUTE_CONFLICT","route":null,"route_active":null,"tunnel":"connecting","update_problem":null,"version":"1.2.3-fixture","vm_hostname":"oci-hub-vm1"}` + "\n"
	if stdout != want {
		t.Errorf("stdout %s\nwant   %s", stdout, want)
	}
	stdout, _, exit = runCLI(Commands(), terminal(newConnectDeps(s).deps()), "status")
	e, _ := codes.Lookup(conflict)
	if exit != conflict.ExitCode() {
		t.Errorf("exit %d", exit)
	}
	wantLines(t, stdout, "✗ "+e.CLI.Label+": "+e.CLI.Meaning, "Tunnel: connecting", "Next step: "+e.CLI.NextStep, "(result code ROUTE_CONFLICT)")
}

// TestStatusUpdateProblem has a daemon that has undone an update: that shows
// on a line and in a field of its own, whatever the state of the tunnel, and
// the result stays that of the connection.
func TestStatusUpdateProblem(t *testing.T) {
	schema := loadSchema(t)
	undone, conflict, later := codes.UpdateRolledBack, codes.RouteConflict, codes.Code("NEW_PROBLEM")
	const line = "\nLast update: Update rolled back (UPDATE_ROLLED_BACK)\n"
	for name, tc := range map[string]struct {
		tunnel  control.TunnelState
		problem *codes.Code
		update  *codes.Code
		want    codes.Code
		shown   bool
	}{
		"up":         {control.TunnelStateUp, nil, &undone, codes.OK, true},
		"connecting": {control.TunnelStateConnecting, nil, &undone, codes.OK, true},
		"conflict":   {control.TunnelStateConnecting, &conflict, &undone, codes.RouteConflict, true},
		"none":       {control.TunnelStateUp, nil, nil, codes.OK, false},
		"not known":  {control.TunnelStateUp, nil, &later, codes.OK, false},
	} {
		s := fixtureStatus()
		s.Tunnel, s.Problem, s.UpdateProblem = tc.tunnel, tc.problem, tc.update
		stdout, stderr, exit := runCLI(Commands(), newConnectDeps(s).deps(), "status")
		assertContract(t, schema, stdout, stderr, exit, tc.want)
		field := `"update_problem":null`
		if tc.update != nil {
			field = `"update_problem":"` + string(*tc.update) + `"`
		}
		if !strings.Contains(stdout, field) {
			t.Errorf("%s: %s", name, stdout)
		}
		stdout, _, exit = runCLI(Commands(), terminal(newConnectDeps(s).deps()), "status")
		if strings.Contains(stdout, line) != tc.shown || strings.Contains(stdout, "Last update") != tc.shown || exit != tc.want.ExitCode() {
			t.Errorf("%s: exit %d, %s", name, exit, stdout)
		}
	}
}

// logsDaemon is scriptedDaemon(s) that answers logs with the answers in
// turn: code, data and next of each.
func logsDaemon(s control.StatusData, answers ...string) func(net.Conn) {
	return func(conn net.Conn) {
		defer conn.Close()
		client, status := net.Pipe()
		go scriptedDaemon(s)(status)
		defer client.Close()
		r, from := bufio.NewReader(conn), bufio.NewReader(client)
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			var req struct{ ID, Cmd string }
			_ = json.Unmarshal([]byte(line), &req)
			var answer string
			if req.Cmd == control.CmdLogs {
				if len(answers) == 0 {
					return // the connection is lost
				}
				answer = fmt.Sprintf(`{"id":%q,%s}`+"\n", req.ID, answers[0])
				answers = answers[1:]
			} else {
				_, _ = client.Write([]byte(line))
				answer, _ = from.ReadString('\n')
			}
			if _, err := conn.Write([]byte(answer)); err != nil {
				return
			}
		}
	}
}

const (
	logsPage1    = `"code":"OK","data":{"lines":["{\"msg\":\"tunnel_up\"}","{\"msg\":\"route_changed\"}"],"truncated":false},"next":"p2"`
	logsPage2    = `"code":"OK","data":{"lines":["{\"msg\":\"long"],"truncated":true},"next":null`
	logsRejected = `"code":"COMMAND_REJECTED","data":null,"next":null`
)

// TestStatusLogs has status --logs, in a terminal and as JSON.
func TestStatusLogs(t *testing.T) {
	schema := loadSchema(t)
	conflict := codes.RouteConflict
	problem := fixtureStatus()
	problem.Tunnel, problem.Problem = control.TunnelStateConnecting, &conflict
	first := []string{`{"msg":"tunnel_up"}`, `{"msg":"route_changed"}`}
	for name, tc := range map[string]struct {
		status  control.StatusData
		answers []string
		want    codes.Code
		logs    []string
		note    string
	}{
		"all":             {fixtureStatus(), []string{logsPage1, logsPage2}, codes.OK, append(first[:2:2], `{"msg":"long… [truncated]`), ""},
		"none":            {fixtureStatus(), []string{`"code":"OK","data":{"lines":[],"truncated":false},"next":null`}, codes.OK, []string{}, ""},
		"problem":         {problem, []string{logsPage1, logsPage2}, conflict, append(first[:2:2], `{"msg":"long… [truncated]`), ""},
		"problem, no log": {problem, []string{logsRejected}, conflict, []string{}, noteNoLogs},
		"rotated away":    {fixtureStatus(), []string{logsPage1, logsRejected}, codes.CommandRejected, first, noteLogsCut},
		"older daemon":    {fixtureStatus(), []string{logsRejected}, codes.CommandRejected, []string{}, noteNoLogs},
		"lost":            {fixtureStatus(), []string{logsPage1}, codes.DaemonNotRunning, first, noteLogsCut},
	} {
		t.Run(name, func(t *testing.T) {
			deps := func() Deps {
				c := newConnectDeps(tc.status)
				c.dialer.Handler = logsDaemon(tc.status, tc.answers...)
				return c.deps()
			}
			stdout, stderr, exit := runCLI(Commands(), deps(), "status", "--logs")
			assertContract(t, schema, stdout, stderr, exit, tc.want)
			var line struct {
				Tunnel string
				Logs   []string
			}
			if err := json.Unmarshal([]byte(stdout), &line); err != nil {
				t.Fatal(err)
			}
			if line.Logs == nil || !slices.Equal(line.Logs, tc.logs) || line.Tunnel != string(tc.status.Tunnel) {
				t.Errorf("stdout %s", stdout)
			}
			if tc.note != "" && !strings.Contains(stderr, tc.note) {
				t.Errorf("stderr %q", stderr)
			}

			stdout, _, exit = runCLI(Commands(), terminal(deps()), "status", "--logs")
			if exit != tc.want.ExitCode() {
				t.Errorf("exit %d", exit)
			}
			// The lines as they are, one after the other, then the status.
			if want := strings.Join(append(tc.logs[:len(tc.logs):len(tc.logs)], "Tunnel: "+string(tc.status.Tunnel)), "\n") + "\n"; !strings.Contains("\n"+stdout, "\n"+want) {
				t.Errorf("terminal %s", stdout)
			}
			if tc.note != "" {
				wantLines(t, stdout, tc.note, "(result code "+string(tc.want)+")")
			}
			if tc.status.Problem != nil {
				e, _ := codes.Lookup(conflict)
				wantLines(t, stdout, "✗ "+e.CLI.Label+": "+e.CLI.Meaning, "Next step: "+e.CLI.NextStep)
			}
		})
	}
	// The daemon that does not run: no logs member.
	d := fixtureDeps()
	d.Control = &fake.ControlDialer{Err: port.ErrNoEndpoint}
	stdout, stderr, exit := runCLI(Commands(), d, "status", "--logs")
	assertContract(t, schema, stdout, stderr, exit, codes.DaemonNotRunning)
	// Without --logs the command is not sent, and there is no logs member.
	c := newConnectDeps(fixtureStatus())
	c.dialer.Handler = logsDaemon(fixtureStatus())
	if stdout, _, exit := runCLI(Commands(), c.deps(), "status"); exit != 0 || strings.Contains(stdout, `"logs"`) {
		t.Errorf("status: %s", stdout)
	}
	for _, args := range [][]string{{"--logs", "x"}, {"--log"}, {"--logs", "--logs"}} {
		if _, stderr, exit := runCLI(Commands(), fixtureDeps(), append([]string{"status"}, args...)...); exit != 2 || !strings.Contains(stderr, "status takes no arguments but --logs") {
			t.Errorf("%q: %q, %d", args, stderr, exit)
		}
	}
}

func TestStatusFailures(t *testing.T) {
	schema := loadSchema(t)
	for name, tc := range map[string]struct {
		dialer *fake.ControlDialer
		want   codes.Code
	}{
		"no daemon":    {&fake.ControlDialer{Err: fmt.Errorf("dial: %w", port.ErrNoEndpoint)}, codes.DaemonNotRunning},
		"refused":      {&fake.ControlDialer{Err: fmt.Errorf("dial: %w: %s", port.ErrRefused, secretMarker)}, codes.NotAuthorized},
		"busy":         {&fake.ControlDialer{Handler: refuses("CONTROL_BUSY")}, codes.ControlBusy},
		"not employee": {&fake.ControlDialer{Handler: refuses("NOT_AUTHORIZED")}, codes.NotAuthorized},
	} {
		t.Run(name, func(t *testing.T) {
			deps := fixtureDeps()
			deps.Control = tc.dialer
			stdout, stderr, exit := runCLI(Commands(), deps, "status")
			assertContract(t, schema, stdout, stderr, exit, tc.want)
			if want := `{"schema_version":1,"code":"` + string(tc.want) + `","version":"1.2.3-fixture"}` + "\n"; stdout != want {
				t.Errorf("stdout %s", stdout)
			}
			if l := leaks(stdout + stderr); l != nil {
				t.Errorf("leaked %q", l)
			}
		})
	}
}

// refuses is a daemon that refuses every connection with code.
func refuses(code string) func(net.Conn) {
	return func(conn net.Conn) {
		defer conn.Close()
		_, _ = conn.Write([]byte(`{"id":null,"code":"` + code + `","data":null,"next":null}` + "\n"))
	}
}

// needsSSH skips a test that runs ssh or mosh, which the program knows only by
// their paths on macOS and Linux.
func needsSSH(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("no ssh on Windows")
	}
}

func TestVerifyOutput(t *testing.T) {
	needsSSH(t)
	schema := loadSchema(t)
	c := newConnectDeps(fixtureStatus())
	stdout, stderr, exit := runCLI(Commands(), c.deps(), "verify")
	assertContract(t, schema, stdout, stderr, exit, codes.ConnectionVerified)
	const want = `{"schema_version":1,"code":"CONNECTION_VERIFIED","checks":[{"check":"daemon","state":"ok"},{"check":"tunnel","state":"ok"},` +
		`{"check":"handshake","state":"ok"},{"check":"tls_pin","state":"ok"},{"check":"ssh","state":"ok"},{"check":"workspace","state":"ok"}],` +
		`"daemon_version":"1.2.3","desktop_url":"https://192.0.2.10:8443/","device_id":"demo","version":"1.2.3-fixture","vm_hostname":"oci-hub-vm1"}` + "\n"
	if stdout != want || exit != 0 {
		t.Errorf("stdout %s\nwant   %s", stdout, want)
	}
	if len(c.procs.Calls) != 1 || c.procs.Calls[0].Path != "/usr/bin/ssh" {
		t.Errorf("runs %+v", c.procs.Calls)
	}
}

func TestVerifyFailures(t *testing.T) {
	schema := loadSchema(t)
	for name, tc := range map[string]struct {
		edit   func(*control.StatusData, *connectDeps)
		want   codes.Code
		failed string // the check that failed
	}{
		"no daemon": {func(_ *control.StatusData, c *connectDeps) { c.dialer.Handler, c.dialer.Err = nil, port.ErrNoEndpoint },
			codes.DaemonNotRunning, "daemon"},
		"refused": {func(_ *control.StatusData, c *connectDeps) { c.dialer.Handler, c.dialer.Err = nil, port.ErrRefused },
			codes.NotAuthorized, "daemon"},
		"tunnel down": {func(s *control.StatusData, _ *connectDeps) { s.Tunnel = control.TunnelStateDown },
			codes.TunnelDown, "tunnel"},
		"route conflict": {func(s *control.StatusData, _ *connectDeps) {
			conflict := codes.RouteConflict
			s.Tunnel, s.Problem = control.TunnelStateConnecting, &conflict
		}, codes.RouteConflict, "tunnel"},
		"old handshake": {func(s *control.StatusData, _ *connectDeps) {
			s.LastHandshake = ptr(fxNow.Add(-181 * time.Second).Format(time.RFC3339))
		},
			codes.NoRecentHandshake, "handshake"},
		"pin": {func(_ *control.StatusData, c *connectDeps) {
			c.fetcher.Leaves[fxGateway+":8443"] = []byte(secretMarker)
		},
			codes.TLSPinFailed, "tls_pin"},
		"host key": {func(_ *control.StatusData, c *connectDeps) {
			c.procs.Handler = func(context.Context, port.Cmd) (port.Result, error) {
				return port.Result{ExitCode: 255, Stderr: []byte(secretMarker + "\nHost key verification failed.\n")}, nil
			}
		}, codes.SSHHostKeyMismatch, "ssh"},
		"ssh": {func(_ *control.StatusData, c *connectDeps) {
			c.procs.Handler = func(context.Context, port.Cmd) (port.Result, error) {
				return port.Result{ExitCode: 255, Stderr: []byte(secretMarker)}, nil
			}
		}, codes.SSHConnectionFailed, "ssh"},
		"hostname": {func(_ *control.StatusData, c *connectDeps) {
			c.procs.Handler = func(context.Context, port.Cmd) (port.Result, error) {
				return port.Result{Stdout: []byte(secretMarker + "\n")}, nil
			}
		}, codes.WorkspaceIDMismatch, "workspace"},
	} {
		t.Run(name, func(t *testing.T) {
			if tc.failed == "ssh" || tc.failed == "workspace" {
				needsSSH(t)
			}
			s := fixtureStatus()
			c := newConnectDeps(s)
			tc.edit(&s, &c)
			if c.dialer.Handler != nil {
				c.dialer.Handler = scriptedDaemon(s)
			}
			stdout, stderr, exit := runCLI(Commands(), c.deps(), "verify")
			assertContract(t, schema, stdout, stderr, exit, tc.want)
			if !strings.Contains(stdout, `{"check":"`+tc.failed+`","state":"failed"}`) {
				t.Errorf("stdout %s", stdout)
			}
			if l := leaks(stdout + stderr); l != nil {
				t.Errorf("leaked %q", l)
			}
		})
	}
}

func TestConnectCommandsTakeNoArguments(t *testing.T) {
	for _, name := range []string{"status", "verify"} {
		stdout, stderr, exit := runCLI(Commands(), fixtureDeps(), name, "x")
		if exit != 2 || !strings.Contains(stderr, name+" takes no arguments") || stdout != `{"schema_version":1,"code":"INVALID_ARGUMENT"}`+"\n" {
			t.Errorf("%s: %q, %q, %d", name, stdout, stderr, exit)
		}
	}
}

func TestConnectCommandsWithoutPorts(t *testing.T) {
	for _, name := range []string{"status", "verify"} {
		stdout, _, exit := runCLI(Commands(), Deps{Version: "1"}, name)
		if exit != codes.UnsupportedEnvironment.ExitCode() || stdout != `{"schema_version":1,"code":"UNSUPPORTED_ENVIRONMENT"}`+"\n" {
			t.Errorf("%s: %q, %d", name, stdout, exit)
		}
	}
}
