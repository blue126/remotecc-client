package cli

import (
	"context"
	"io"
	"strings"

	"github.com/blue126/remotecc-client/internal/core/bundle"
	"github.com/blue126/remotecc-client/internal/core/codes"
	"github.com/blue126/remotecc-client/internal/core/control"
	"github.com/blue126/remotecc-client/internal/core/paths"
	"github.com/blue126/remotecc-client/internal/core/sshconfig"
	"github.com/blue126/remotecc-client/internal/core/verify"
	"github.com/blue126/remotecc-client/internal/port"
)

// moshCandidates are the places where mosh is looked for, in order: those
// of Homebrew on Apple silicon and on Intel.
var moshCandidates = []string{"/opt/homebrew/bin/mosh", "/usr/local/bin/mosh"}

// moshKeptEnv are the variables of the parent that mosh, or ssh in its place,
// gets, each only when it is set. Nothing else of the parent environment
// reaches it; above all no LC_* and no LANGUAGE, which the workspace may not
// know.
var moshKeptEnv = []string{"HOME", "USER", "LOGNAME", "PATH", "TERM", "TMPDIR", "SHELL", "SSH_AUTH_SOCK"}

// moshLang is the locale of mosh, which needs a UTF-8 one.
const moshLang = "LANG=C.UTF-8"

// enterWorkspace is remotecc without arguments: in an interactive terminal it
// shows the status screen of deps.Screen on screen, with deps.Stdin as its
// input. When the employee quits there, the result is OK without lines. When
// the employee presses Enter, it runs mosh to the workspace of the status in
// the foreground with the ssh_config of the device. Without mosh it says how
// to install it and asks on screen whether to use ssh instead; quitting there
// is like quitting the status screen. It writes no file. The result is OK
// with the exit code of mosh or ssh once that has ended, whatever that exit
// code is.
func enterWorkspace(deps Deps, screen io.Writer) Result {
	if deps.Env == nil || deps.Control == nil || deps.Procs == nil || deps.Stdin == nil || deps.LookupEnv == nil || deps.Screen == nil {
		return Result{Code: codes.UnsupportedEnvironment, Detail: "entering the workspace is not available on this operating system yet"}
	}
	if deps.Env.Elevated() {
		return Result{Code: codes.NotAuthorized, Detail: rootRefusal("remotecc without a command"), Lines: []string{lineNotRoot}, DetailInLines: true}
	}
	if !deps.Env.Interactive() {
		return Result{Code: codes.InteractiveTerminalRequired, Detail: "remotecc without a command shows the status screen, which needs a terminal on standard input and output"}
	}
	s, enter, err := deps.Screen(deps.Stdin, screen)
	if err != nil {
		return Result{Code: codes.InternalError, Detail: "the status screen could not run"}
	}
	if !enter {
		return Result{Code: codes.OK, Plain: true}
	}
	target, sshConfig, ok := workspaceOf(s)
	if !ok {
		return Result{Code: codes.DaemonNotRunning, Detail: "remotecc is not installed on this device: the daemon knows no employee state directory or workspace; run sudo remotecc install",
			Lines: []string{lineNotInstalled}, DetailInLines: true}
	}
	cmd := port.Cmd{Env: moshEnv(deps.LookupEnv), Interactive: true}
	name := "mosh"
	if mosh, ok := deps.Env.FindTool(moshCandidates); ok {
		cmd.Path = mosh
		cmd.Args = []string{"--ssh=" + verify.SSHPath + " -F " + moshQuote(sshConfig), "--", target}
	} else {
		if !askSSH(deps.Stdin, screen) {
			return Result{Code: codes.OK, Plain: true}
		}
		name = "ssh"
		cmd.Path = verify.SSHPath
		cmd.Args = []string{"-F", sshConfig, "--", target}
	}
	res, err := deps.Procs.Run(context.Background(), cmd)
	if err != nil {
		return Result{Code: codes.InternalError, Detail: "cannot run " + name}
	}
	return Result{Code: codes.OK, Fields: map[string]any{"exit_code": res.ExitCode}, Plain: true}
}

// askSSH says on screen that mosh is missing and returns whether the employee
// chooses ssh instead: true for an empty line, false for q or the end of the
// input. Any other line asks again. The terminal is back in line mode after
// the status screen, so it reads lines and not keys.
func askSSH(in io.Reader, screen io.Writer) bool {
	_, _ = io.WriteString(screen, textNoMosh)
	for {
		_, _ = io.WriteString(screen, promptSSH)
		line, err := readLine(in)
		if err != nil {
			_, _ = io.WriteString(screen, "\n") // the prompt has no line end
			return false
		}
		switch strings.TrimSpace(line) {
		case "":
			return true
		case "q", "Q":
			return false
		}
	}
}

// readLine reads up to the next line end of in and returns the line without
// it, or an error when in ends before. It reads a byte at a time, as what
// follows the line is the input of ssh.
func readLine(in io.Reader) (string, error) {
	var line []byte
	var b [1]byte
	for {
		n, err := in.Read(b[:])
		switch {
		case n == 1 && b[0] == '\n':
			return string(line), nil
		case n == 1:
			line = append(line, b[0])
		}
		if err != nil {
			return "", err
		}
	}
}

// moshQuote quotes s for the --ssh value of mosh, which mosh splits with
// Perl's shellwords: inside double quotes a backslash escapes the next
// character, so a home directory with a space (or any other character)
// stays one argument for ssh.
func moshQuote(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}

// workspaceOf returns the name of the workspace, "<employee ID>-vm", and the
// ssh_config of the device that declares it, from the status of the daemon.
// It is false when the status lacks either, as before install.
func workspaceOf(s control.StatusData) (target, sshConfig string, ok bool) {
	if s.VMHostname == nil || s.EmployeeStateDir == "" {
		return "", "", false
	}
	id, ok := strings.CutPrefix(*s.VMHostname, bundle.SSHAliasPrefix)
	if !ok || id == "" {
		return "", "", false
	}
	files, err := paths.EmployeeFiles(s.EmployeeStateDir)
	if err != nil {
		return "", "", false
	}
	return id + sshconfig.VMSuffix, files.SSHConfig, true // the second Host name in the device ssh_config
}

// moshEnv is the whole environment of mosh or ssh: the variables of
// moshKeptEnv that lookup finds, in that order, and moshLang.
func moshEnv(lookup func(string) (string, bool)) []string {
	env := make([]string, 0, len(moshKeptEnv)+1)
	for _, k := range moshKeptEnv {
		if v, ok := lookup(k); ok {
			env = append(env, k+"="+v)
		}
	}
	return append(env, moshLang)
}
