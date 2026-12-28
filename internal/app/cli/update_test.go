package cli

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/blue126/remotecc-client/internal/core/codes"
	"github.com/blue126/remotecc-client/internal/core/control"
	"github.com/blue126/remotecc-client/internal/port"
	"github.com/blue126/remotecc-client/internal/port/fake"
)

// updateDaemon answers status with pending, or ends the connection when
// noStatus is set, and the commands of an update with code. With lost set it
// ends the connection instead, and with silent it waits for the client to.
type updateDaemon struct {
	pending                *string
	code                   codes.Code
	noStatus, lost, silent bool

	mu  sync.Mutex
	got []string
}

func (d *updateDaemon) handle(conn net.Conn) {
	defer conn.Close()
	r := bufio.NewReader(conn)
	if _, err := r.ReadString('\n'); err != nil {
		return
	}
	_, _ = conn.Write([]byte(`{"v":"1.0"}` + "\n"))
	line, err := r.ReadString('\n')
	if err != nil {
		return
	}
	var req struct{ ID, Cmd string }
	_ = json.Unmarshal([]byte(line), &req)
	d.mu.Lock()
	d.got = append(d.got, req.Cmd)
	d.mu.Unlock()
	code, data := d.code, []byte("null")
	if req.Cmd == control.CmdStatus {
		if d.noStatus {
			return
		}
		s := fixtureStatus()
		s.PendingUpdate = d.pending
		code = codes.OK
		data, _ = json.Marshal(s)
	} else if d.lost {
		return
	} else if d.silent {
		_, _ = r.ReadString('\n')
		return
	}
	_, _ = fmt.Fprintf(conn, `{"id":%q,"code":%q,"data":%s,"next":null}`+"\n", req.ID, code, data)
}

func (d *updateDaemon) deps() Deps {
	deps := fixtureDeps()
	deps.Control = &fake.ControlDialer{Handler: d.handle}
	return deps
}

func updateLine(code codes.Code, field, version string) string {
	value := "null"
	if version != "" {
		value = `"` + version + `"`
	}
	return `{"schema_version":1,"code":"` + string(code) + `","` + field + `":` + value + `,"version":"1.2.3-fixture"}` + "\n"
}

// Each command as JSON and in a terminal.
func TestUpdateCommands(t *testing.T) {
	schema := loadSchema(t)
	v := ptr("1.3.0")
	const check, apply = "check-update", "apply-update"
	busy, _ := codes.Lookup(codes.UpdateBusy)
	ready := fmt.Sprintf(linePending, "1.3.0")
	for name, tc := range map[string]struct {
		cmd     string
		daemon  *updateDaemon
		want    codes.Code
		version string
		got     []string
		lines   []string // of the terminal
		note    string   // of the terminal and of stderr
	}{
		"check, one waits": {check, &updateDaemon{pending: v, code: codes.OK}, codes.OK, "1.3.0", []string{check, "status"},
			[]string{ready, "Next step: " + nextApply}, ""},
		"check, none": {check, &updateDaemon{code: codes.OK}, codes.OK, "", []string{check, "status"}, []string{lineNoPending}, ""},
		"check fails, one waits": {check, &updateDaemon{pending: v, code: codes.UpdateFetchFailed}, codes.UpdateFetchFailed, "1.3.0", []string{check, "status"},
			[]string{ready}, ""},
		"check, no status": {check, &updateDaemon{code: codes.OK, noStatus: true}, codes.OK, "", []string{check, "status"}, nil, noteNoPending},
		"check, lost": {check, &updateDaemon{pending: v, lost: true}, codes.UpdateBusy, "", []string{check},
			[]string{"Next step: " + busy.CLI.NextStep}, noteNoAnswer},
		"apply": {apply, &updateDaemon{pending: v, code: codes.OK}, codes.OK, "1.3.0", []string{"status", apply},
			[]string{"Next step: " + nextRestarting}, fmt.Sprintf(noteRestarting, "1.3.0")},
		"apply fails": {apply, &updateDaemon{pending: v, code: codes.UpdateTrialFailed}, codes.UpdateTrialFailed, "1.3.0", []string{"status", apply}, nil, ""},
		"apply, none": {apply, &updateDaemon{code: codes.OK}, codes.UpdateBusy, "", []string{"status"}, []string{lineNoPending}, ""},
		"apply, lost": {apply, &updateDaemon{pending: v, lost: true}, codes.UpdateBusy, "1.3.0", []string{"status", apply},
			[]string{"Next step: " + busy.CLI.NextStep}, noteNoAnswer},
		"apply, no status": {apply, &updateDaemon{pending: v, noStatus: true}, codes.DaemonNotRunning, "", []string{"status"}, nil, ""},
	} {
		t.Run(name, func(t *testing.T) {
			field := map[string]string{check: "pending_update", apply: "update"}[tc.cmd]
			stdout, stderr, exit := runCLI(Commands(), tc.daemon.deps(), tc.cmd)
			assertContract(t, schema, stdout, stderr, exit, tc.want)
			if want := updateLine(tc.want, field, tc.version); stdout != want {
				t.Errorf("stdout %s\nwant   %s", stdout, want)
			}
			if !slices.Equal(tc.daemon.got, tc.got) {
				t.Errorf("requests %q, want %q", tc.daemon.got, tc.got)
			}
			if !strings.Contains(stderr, tc.note) {
				t.Errorf("stderr %q", stderr)
			}
			stdout, _, exit = runCLI(Commands(), terminal(tc.daemon.deps()), tc.cmd)
			if exit != tc.want.ExitCode() {
				t.Errorf("exit %d", exit)
			}
			wantLines(t, stdout, tc.lines...)
			if !strings.Contains(stdout, tc.note) {
				t.Errorf("terminal lacks %q:\n%s", tc.note, stdout)
			}
		})
	}
}

// A daemon that took the command and does not answer in time is not one that
// does not run.
func TestUpdateCommandsTimeOut(t *testing.T) {
	d := &updateDaemon{pending: ptr("1.3.0"), silent: true}
	for name, res := range map[string]Result{
		"check-update": checkUpdate(d.deps(), 200*time.Millisecond),
		"apply-update": applyUpdate(d.deps(), 200*time.Millisecond),
	} {
		if res.Code != codes.UpdateBusy || !slices.Equal(res.Notes, []string{noteNoAnswer}) {
			t.Errorf("%s: %+v", name, res)
		}
	}
	if updateTimeout < control.UpdateTimeout+control.ClientTimeout {
		t.Errorf("updateTimeout %v", updateTimeout)
	}
}

// The command did not reach a daemon, or the arguments are wrong.
func TestUpdateCommandsNotSent(t *testing.T) {
	schema := loadSchema(t)
	for cmd, field := range map[string]string{"check-update": "pending_update", "apply-update": "update"} {
		for name, tc := range map[string]struct {
			dialer *fake.ControlDialer
			want   codes.Code
		}{
			"no daemon":       {&fake.ControlDialer{Err: port.ErrNoEndpoint}, codes.DaemonNotRunning},
			"refused":         {&fake.ControlDialer{Err: port.ErrRefused}, codes.NotAuthorized},
			"another account": {&fake.ControlDialer{Handler: refuses("NOT_AUTHORIZED")}, codes.NotAuthorized},
			"busy":            {&fake.ControlDialer{Handler: refuses("CONTROL_BUSY")}, codes.ControlBusy},
		} {
			deps := fixtureDeps()
			deps.Control = tc.dialer
			stdout, stderr, exit := runCLI(Commands(), deps, cmd)
			assertContract(t, schema, stdout, stderr, exit, tc.want)
			if want := updateLine(tc.want, field, ""); stdout != want {
				t.Errorf("%s, %s: stdout %s", cmd, name, stdout)
			}
		}
		d := &updateDaemon{pending: ptr("1.3.0"), code: codes.OK}
		stdout, stderr, exit := runCLI(Commands(), d.deps(), cmd, "x")
		assertContract(t, schema, stdout, stderr, exit, codes.InvalidArgument)
		if len(d.got) != 0 || !strings.Contains(stderr, cmd+" takes no arguments") {
			t.Errorf("%s x: requests %q, stderr %q", cmd, d.got, stderr)
		}
		stdout, stderr, exit = runCLI(Commands(), Deps{Version: "1"}, cmd)
		assertContract(t, schema, stdout, stderr, exit, codes.UnsupportedEnvironment)
	}
}
