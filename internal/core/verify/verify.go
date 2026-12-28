package verify

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net"
	"net/url"
	"path/filepath"
	"strings"
	"time"

	"github.com/blue126/remotecc-client/internal/core/codes"
	"github.com/blue126/remotecc-client/internal/core/control"
	"github.com/blue126/remotecc-client/internal/port"
)

// Limits of the checks. [ASSUMPTION]
const (
	// HandshakeWindow is how old the last handshake may be (FR-24).
	HandshakeWindow = 180 * time.Second
	// sshTimeout bounds the ssh run, connection and command together.
	sshTimeout = 30 * time.Second
	// sshConnectTimeout is the ConnectTimeout of ssh, in seconds.
	sshConnectTimeout = "10"
)

// StartDesktopTimeout is how long StartDesktop needs at most: the connection
// of ssh (10 s) and the start of the desktop, which the workspace ends after
// 60 s, with some room.
const StartDesktopTimeout = 75 * time.Second

// desktopCommand is what the shell of the workspace runs to have the desktop
// running. One that runs is left alone: workspace-desktop start checks more
// than that and refuses some desktops that work, such as one whose package
// was updated since it started.
const desktopCommand = "/usr/bin/systemctl is-active --quiet employee-desktop.service || /usr/local/bin/workspace-desktop start"

// SSHPath is the ssh that verify runs. It is the one of the system, by its
// absolute path, never one found through PATH.
const SSHPath = "/usr/bin/ssh"

// hostKeyFailed is what ssh prints, with StrictHostKeyChecking=yes, when
// the host key of the workspace is not the one of known_hosts.
const hostKeyFailed = "Host key verification failed"

// sshEnv is the whole environment of ssh: nothing is inherited.
var sshEnv = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL=C"}

// Check names one check, in the order in which they run.
type Check string

// The checks.
const (
	CheckDaemon    Check = "daemon"
	CheckTunnel    Check = "tunnel"
	CheckHandshake Check = "handshake"
	CheckTLSPin    Check = "tls_pin"
	CheckSSH       Check = "ssh"
	CheckWorkspace Check = "workspace"
)

// Checks is the order of the checks.
var Checks = []Check{CheckDaemon, CheckTunnel, CheckHandshake, CheckTLSPin, CheckSSH, CheckWorkspace}

// State is the outcome of one check.
type State string

// Outcomes of a check.
const (
	StateOK      State = "ok"
	StateFailed  State = "failed"
	StateSkipped State = "skipped" // an earlier check failed
)

// Result is the outcome of one check.
type Result struct {
	Check Check `json:"check"`
	State State `json:"state"`
}

// Report is the outcome of Run.
type Report struct {
	// Code is the result: CONNECTION_VERIFIED, or the code of the first
	// check that failed.
	Code codes.Code
	// Results has every check, in the order of Checks.
	Results []Result
	// Status is what the daemon answered, nil when it did not.
	Status *control.StatusData
	// Detail says for people what failed. It never holds what a peer
	// printed.
	Detail string
}

// Deps are the ports of the checks.
type Deps struct {
	Control port.ControlDialer
	Clock   port.Clock
	Fetcher port.Fetcher
	Procs   port.ProcRunner
}

// Run runs the checks in order and stops at the first that fails: no port
// of a later check is used then. It changes nothing: it only asks the
// daemon for its status, reads a certificate and runs one command on the
// workspace.
func Run(ctx context.Context, deps Deps) Report {
	r := &run{ctx: ctx, deps: deps}
	r.report.Code = codes.ConnectionVerified
	for _, c := range Checks {
		if r.failed {
			r.report.Results = append(r.report.Results, Result{c, StateSkipped})
			continue
		}
		state := StateOK
		if !r.step(c) {
			state, r.failed = StateFailed, true
		}
		r.report.Results = append(r.report.Results, Result{c, state})
	}
	return r.report
}

type run struct {
	ctx    context.Context
	deps   Deps
	report Report
	failed bool
	status control.StatusData
	// hostname is what the workspace said it is, from the ssh check.
	hostname string
}

func (r *run) fail(code codes.Code, detail string) bool {
	r.report.Code, r.report.Detail = code, detail
	return false
}

func (r *run) step(c Check) bool {
	switch c {
	case CheckDaemon:
		return r.daemon()
	case CheckTunnel:
		if r.status.Tunnel != control.TunnelStateUp {
			if p := Problem(r.status); p != "" {
				return r.fail(p, "the daemon cannot connect the tunnel")
			}
			// Only known states are named: the value comes from the daemon.
			state := "not up"
			switch r.status.Tunnel {
			case control.TunnelStateDown, control.TunnelStateConnecting:
				state = string(r.status.Tunnel)
			}
			return r.fail(codes.TunnelDown, "the tunnel is "+state)
		}
	case CheckHandshake:
		return r.handshake()
	case CheckTLSPin:
		return r.tlsPin()
	case CheckSSH:
		return r.ssh()
	case CheckWorkspace:
		if r.hostname != *r.status.VMHostname {
			return r.fail(codes.WorkspaceIDMismatch, "the workspace has another hostname")
		}
	}
	return true
}

// daemon asks the daemon for its status and checks that it belongs to this
// device.
func (r *run) daemon() bool {
	s, err := control.QueryStatus(r.ctx, r.deps.Control)
	if err != nil {
		return r.fail(control.CodeOf(err), "the daemon did not answer")
	}
	r.status = s
	r.report.Status = &s
	// A daemon whose tunnel is not up may not have read device.json yet
	// (right after it starts) and then names no device: ownership cannot be
	// judged, and the tunnel check that follows reports TUNNEL_DOWN. A
	// daemon with the tunnel up always names its device.
	if s.DeviceID == nil && s.Tunnel != control.TunnelStateUp {
		return true
	}
	if !OwnDevice(s) {
		return r.fail(codes.DaemonNotRunning, "the daemon does not belong to this device")
	}
	return true
}

// OwnDevice reports whether the status is that of a daemon of this device:
// it names a device, the last element of the employee state directory is
// that device, and the device is complete.
func OwnDevice(s control.StatusData) bool {
	dir := s.EmployeeStateDir
	return s.DeviceID != nil && *s.DeviceID != "" && filepath.IsAbs(dir) &&
		filepath.Base(filepath.Clean(dir)) == *s.DeviceID &&
		s.VMHostname != nil && s.TLSCertificateSHA256 != nil && s.DesktopURL != nil
}

// Problem returns the result code for why there is no tunnel, or "" when the
// daemon names none or one that this version does not know.
func Problem(s control.StatusData) codes.Code {
	if s.Tunnel == control.TunnelStateUp || s.Problem == nil {
		return ""
	}
	if e, ok := codes.Lookup(*s.Problem); !ok || e.Code.Success() {
		return ""
	}
	return *s.Problem
}

// UpdateProblem returns the result code for what went wrong with the last
// update, whatever the state of the tunnel, or "" when the daemon names none
// or one that this version does not know.
func UpdateProblem(s control.StatusData) codes.Code {
	if s.UpdateProblem == nil {
		return ""
	}
	if e, ok := codes.Lookup(*s.UpdateProblem); !ok || e.Code.Success() {
		return ""
	}
	return *s.UpdateProblem
}

func (r *run) handshake() bool {
	if r.status.LastHandshake == nil {
		return r.fail(codes.NoRecentHandshake, "there was no handshake")
	}
	at, err := time.Parse(time.RFC3339, *r.status.LastHandshake)
	if err != nil {
		return r.fail(codes.NoRecentHandshake, "the time of the last handshake is not known")
	}
	if r.deps.Clock.Now().Sub(at) > HandshakeWindow {
		return r.fail(codes.NoRecentHandshake, "the last handshake is older than 180 s")
	}
	return true
}

// tlsPin compares the leaf certificate of the desktop entry with the pin.
// One that cannot be read fails like one that differs.
func (r *run) tlsPin() bool {
	pin, detail := CheckDesktopPin(r.ctx, r.deps.Fetcher, *r.status.DesktopURL, *r.status.TLSCertificateSHA256)
	if pin != PinMatches {
		return r.fail(codes.TLSPinFailed, detail)
	}
	return true
}

// Pin is the outcome of CheckDesktopPin.
type Pin int

// Outcomes of CheckDesktopPin. The zero value is not a match.
const (
	// PinUnreadable: there is no certificate to compare, because the
	// address is not an https one with a port or the server did not present
	// a certificate in time. It says nothing about who answers there.
	PinUnreadable Pin = iota
	// PinDiffers: the server presented another certificate.
	PinDiffers
	// PinMatches: the server presented the pinned certificate.
	PinMatches
)

// CheckDesktopPin compares the leaf certificate that the desktop entry
// desktopURL presents with the pin sha256Hex, the SHA-256 of its DER in
// hexadecimal. Unless they match, detail says for people what is wrong. It
// is the only place that judges the certificate of the desktop entry.
func CheckDesktopPin(ctx context.Context, fetcher port.Fetcher, desktopURL, sha256Hex string) (pin Pin, detail string) {
	hostport, ok := desktopHostPort(desktopURL)
	if !ok {
		return PinUnreadable, "the desktop entry is not an https address"
	}
	der, err := fetcher.LeafCertificate(ctx, hostport)
	if err != nil {
		return PinUnreadable, "cannot read the certificate of the desktop entry"
	}
	sum := sha256.Sum256(der)
	if hex.EncodeToString(sum[:]) != strings.ToLower(sha256Hex) {
		return PinDiffers, "the certificate of the desktop entry is not the pinned one"
	}
	return PinMatches, ""
}

// desktopHostPort returns the host and port of an https desktop entry.
func desktopHostPort(raw string) (string, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.Port() == "" || u.User != nil {
		return "", false
	}
	return net.JoinHostPort(u.Hostname(), u.Port()), true
}

// ssh runs hostname on the workspace with the ssh_config of the employee
// state directory, which pins the host key.
func (r *run) ssh() bool {
	ctx, cancel := context.WithTimeout(r.ctx, sshTimeout)
	defer cancel()
	res, err := r.deps.Procs.Run(ctx, SSHCommand(r.status.EmployeeStateDir, *r.status.VMHostname))
	switch {
	case err != nil:
		return r.fail(codes.SSHConnectionFailed, "ssh did not run to its end")
	case res.ExitCode != 0 && strings.Contains(string(res.Stderr), hostKeyFailed):
		return r.fail(codes.SSHHostKeyMismatch, "ssh refused the host key of the workspace")
	case res.ExitCode != 0:
		return r.fail(codes.SSHConnectionFailed, "ssh failed")
	}
	out := strings.TrimSuffix(string(res.Stdout), "\n")
	r.hostname = strings.TrimSuffix(out, "\r")
	return true
}

// SSHCommand is the ssh that asks the workspace for its hostname. It names
// the workspace by vmHostname, the first name of the Host entry that install
// writes into the ssh_config of the employee state directory.
func SSHCommand(stateDir, vmHostname string) port.Cmd {
	return sshCommand(stateDir, vmHostname, "hostname")
}

// sshCommand is the ssh that runs command on the workspace. The shell of the
// workspace reads command: it is a constant.
func sshCommand(stateDir, vmHostname, command string) port.Cmd {
	return port.Cmd{
		Path: SSHPath,
		Args: []string{
			"-F", filepath.Join(stateDir, "ssh_config"),
			"-o", "BatchMode=yes",
			"-o", "StrictHostKeyChecking=yes",
			"-o", "ConnectTimeout=" + sshConnectTimeout,
			"--", vmHostname, command, // the first name of the Host entry in ssh_config
		},
		Env: append([]string(nil), sshEnv...),
	}
}

// Start is the outcome of StartDesktop.
type Start int

// Outcomes of StartDesktop. The zero value is not a desktop that runs.
const (
	// DesktopNotStarted: the workspace could not start the desktop, or did
	// not answer in time.
	DesktopNotStarted Start = iota
	// DesktopNoSSH: ssh did not run, or did not reach the workspace.
	DesktopNoSSH
	// DesktopHostKey: ssh refused the host key of the workspace.
	DesktopHostKey
	// DesktopRuns: the desktop is ready.
	DesktopRuns
)

// sshFailed is the exit code of ssh when it fails itself; else it exits with
// that of the command.
const sshFailed = 255

// StartDesktop starts the desktop of the workspace unless it runs, and waits
// until it is ready. The desktop does not start with the workspace. The caller
// bounds ctx, with StartDesktopTimeout.
func StartDesktop(ctx context.Context, procs port.ProcRunner, stateDir, vmHostname string) Start {
	res, err := procs.Run(ctx, sshCommand(stateDir, vmHostname, desktopCommand))
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return DesktopNotStarted // ssh gives up on a connection long before
	case err != nil:
		return DesktopNoSSH
	case res.ExitCode == 0:
		return DesktopRuns
	case res.ExitCode != sshFailed:
		return DesktopNotStarted
	case strings.Contains(string(res.Stderr), hostKeyFailed):
		return DesktopHostKey
	}
	return DesktopNoSSH
}
