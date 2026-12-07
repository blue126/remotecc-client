package cli

import (
	"context"
	"fmt"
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

// moshKeptEnv are the variables of the parent that mosh gets, each only when
// it is set. Nothing else of the parent environment reaches it; above all no
// LC_* and no LANGUAGE, which the workspace may not know.
var moshKeptEnv = []string{"HOME", "USER", "LOGNAME", "PATH", "TERM", "TMPDIR", "SHELL", "SSH_AUTH_SOCK"}

// moshLang is the locale of mosh, which needs a UTF-8 one.
const moshLang = "LANG=C.UTF-8"

// enterWorkspace is remotecc without arguments: in an interactive terminal it
// asks the daemon for the workspace, waits for Enter on deps.Stdin after a
// prompt on prompt, and runs mosh to the workspace in the foreground with the
// ssh_config of the device. It writes no file. The result is OK with the exit
// code of mosh once mosh has ended, whatever that exit code is.
func enterWorkspace(deps Deps, prompt io.Writer) Result {
	if deps.Env == nil || deps.Control == nil || deps.Procs == nil || deps.Stdin == nil || deps.LookupEnv == nil {
		return Result{Code: codes.UnsupportedEnvironment, Detail: "entering the workspace is not available on this operating system yet"}
	}
	if deps.Env.Elevated() {
		return Result{Code: codes.NotAuthorized, Detail: rootRefusal("remotecc without a command"), Lines: []string{lineNotRoot}, DetailInLines: true}
	}
	if !deps.Env.Interactive() {
		return Result{Code: codes.InteractiveTerminalRequired, Detail: "remotecc without a command enters the workspace, which needs a terminal on standard input and output"}
	}
	mosh, ok := deps.Env.FindTool(moshCandidates)
	if !ok {
		return Result{Code: codes.UnsupportedEnvironment, Detail: "mosh is not installed: none of " + strings.Join(moshCandidates, ", ") + " exists",
			Lines: []string{lineNoMosh}, DetailInLines: true}
	}
	ctx, cancel := context.WithTimeout(context.Background(), connectTimeout)
	s, err := control.QueryStatus(ctx, deps.Control)
	cancel()
	if err != nil {
		return Result{Code: control.CodeOf(err), Detail: "the daemon did not answer"}
	}
	target, sshConfig, ok := workspaceOf(s)
	if !ok {
		return Result{Code: codes.DaemonNotRunning, Detail: "remotecc is not installed on this device: the daemon knows no employee state directory or workspace; run sudo remotecc install",
			Lines: []string{lineNotInstalled}, DetailInLines: true}
	}
	fmt.Fprintf(prompt, "Press Enter to enter the workspace %s (mosh).\n", target)
	if !waitForEnter(deps.Stdin) {
		return Result{Code: codes.InteractiveTerminalRequired, Detail: "standard input ended before Enter; nothing was started"}
	}
	res, err := deps.Procs.Run(context.Background(), port.Cmd{
		Path:        mosh,
		Args:        []string{"--ssh=" + verify.SSHPath + " -F " + moshQuote(sshConfig), "--", target},
		Env:         moshEnv(deps.LookupEnv),
		Interactive: true,
	})
	if err != nil {
		return Result{Code: codes.InternalError, Detail: "cannot run mosh"}
	}
	return Result{Code: codes.OK, Fields: map[string]any{"exit_code": res.ExitCode}, Plain: true}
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

// moshEnv is the whole environment of mosh: the variables of moshKeptEnv
// that lookup finds, in that order, and moshLang.
func moshEnv(lookup func(string) (string, bool)) []string {
	env := make([]string, 0, len(moshKeptEnv)+1)
	for _, k := range moshKeptEnv {
		if v, ok := lookup(k); ok {
			env = append(env, k+"="+v)
		}
	}
	return append(env, moshLang)
}

// waitForEnter reads r one byte at a time, so that nothing typed after Enter
// is taken from mosh, until a newline. It is false when r ends or fails
// first.
func waitForEnter(r io.Reader) bool {
	var b [1]byte
	for {
		n, err := r.Read(b[:])
		if n == 1 && b[0] == '\n' {
			return true
		}
		if err != nil {
			return false
		}
	}
}
