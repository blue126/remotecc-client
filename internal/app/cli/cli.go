package cli

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/blue126/remotecc-client/internal/app/daemon"
	"github.com/blue126/remotecc-client/internal/app/install"
	"github.com/blue126/remotecc-client/internal/core/codes"
	"github.com/blue126/remotecc-client/internal/port"
)

// Deps carries what subcommands need from outside the package. cmd fills it
// with real values; tests fill it with fakes. Ports are added here by the
// stories that need them.
type Deps struct {
	// Version is the semver of this build.
	Version string
	// Daemon runs the daemon role until ctx is cancelled, and returns what
	// daemon.Code takes. nil means the role is not available.
	Daemon func(ctx context.Context) error
	// Control reaches the daemon; status and verify need it. nil means
	// they are not available.
	Control port.ControlDialer
	// Clock, Fetcher and Procs are the other ports of verify.
	Clock   port.Clock
	Fetcher port.Fetcher
	Procs   port.ProcRunner
	// Install runs the install role for a parsed request. nil means it is
	// not available.
	Install func(req install.Request) install.Result
	// Env, Stdin and LookupEnv are what entering the workspace (no
	// arguments) needs besides Control and Procs: the terminal check and the
	// lookup of mosh, the input on which it waits for Enter, and the parent
	// environment that mosh may get parts of. A nil one means entering is not
	// available.
	Env       port.Env
	Stdin     io.Reader
	LookupEnv func(key string) (string, bool)
}

// Result is what a subcommand hands back to Main, which alone writes it out.
type Result struct {
	// Code is the result code; it decides the exit code.
	Code codes.Code
	// Fields are extra non-secret fields for the JSON line on stdout. They
	// must not reuse an envelope field name.
	Fields map[string]any
	// Detail is an optional human-readable reason for stderr. It never
	// reaches stdout.
	Detail string
}

// Command is one CLI subcommand.
type Command struct {
	// Name is the word that selects the subcommand.
	Name string
	// Summary is the one-line description shown in the usage text.
	Summary string
	// Run executes the subcommand with the arguments after its name. It
	// must not write to stdout or stderr.
	Run func(deps Deps, args []string) Result
}

// Commands returns the table of CLI subcommands. The contract test walks
// this table, so a new subcommand is covered as soon as it is listed here.
func Commands() []Command {
	return []Command{
		{Name: "version", Summary: "print the build version", Run: runVersion},
		{Name: "daemon", Summary: "run the daemon (started by the system service)", Run: runDaemon},
		{Name: "status", Summary: "show the state of the daemon and the tunnel", Run: runStatus},
		{Name: "verify", Summary: "check the daemon, tunnel, handshake, certificate and workspace", Run: runVerify},
		{Name: "install", Summary: "install from the device bundle (run with sudo)", Run: runInstall},
	}
}

// stopSignals end the daemon role.
var stopSignals = []os.Signal{syscall.SIGTERM, os.Interrupt}

// runDaemon runs the daemon role until it fails or a stop signal arrives.
func runDaemon(deps Deps, args []string) Result {
	if len(args) > 0 {
		return Result{Code: codes.InvalidArgument, Detail: "daemon takes no arguments"}
	}
	if deps.Daemon == nil {
		return Result{Code: codes.InternalError, Detail: "the daemon role is not available"}
	}
	ctx, stop := signal.NotifyContext(context.Background(), stopSignals...)
	defer stop()
	// After the first signal, the next one gets the default handling, which
	// ends a daemon whose shutdown hangs.
	context.AfterFunc(ctx, stop)
	res := Result{Code: daemon.Code(deps.Daemon(ctx))}
	if res.Code == codes.NeedsAdmin {
		res.Detail = "the daemon is run by the system service, not by hand; to install or repair it: sudo remotecc install"
	}
	return res
}

func runVersion(deps Deps, args []string) Result {
	if len(args) > 0 {
		return Result{Code: codes.InvalidArgument, Detail: "version takes no arguments"}
	}
	return Result{Code: codes.OK, Fields: map[string]any{"version": deps.Version}}
}

// helpNames are the spellings that ask for the usage text.
var helpNames = []string{"help", "--help", "-h"}

// Main runs the CLI role for args (without the program name) and returns
// the process exit code.
//
// It is the only writer of stdout, which receives exactly one JSON line.
// The reason, the usage text and the registry's explanation and next step
// for the result code go to stderr. The exit code is the registry's exit
// code for the result code.
//
// With no arguments it enters the workspace: the prompt goes to stderr, and
// the line on stdout follows once the mosh session has ended.
func Main(args []string, stdout, stderr io.Writer, deps Deps) int {
	return run(Commands(), args, stdout, stderr, deps)
}

// run is Main over an explicit command table.
func run(cmds []Command, args []string, stdout, stderr io.Writer, deps Deps) (exit int) {
	// Everything that can panic on a subcommand's behalf happens in
	// prepare, before the first byte is written. This recover only guards
	// the writers themselves.
	defer func() {
		if recover() != nil {
			exit = codes.InternalError.ExitCode()
		}
	}()
	out := prepare(cmds, args, deps, stderr)
	if _, err := stdout.Write(out.line); err != nil {
		// The result never reached the caller, so the exit code must not
		// claim it. Say what the result was: the subcommand may already
		// have done its work.
		fmt.Fprintf(stderr, "remotecc: result was %s but could not be written to stdout\n", out.code)
		if out.detail != "" {
			fmt.Fprintf(stderr, "remotecc: %s\n", out.detail)
		}
		io.WriteString(stderr, explanation(codes.InternalError))
		return codes.InternalError.ExitCode()
	}
	// The result is on stdout now, so the exit code must match it even if
	// the stderr text cannot be written, as a stderr write error is ignored.
	func() {
		defer func() { _ = recover() }()
		io.WriteString(stderr, out.human)
	}()
	return out.code.ExitCode()
}

// prepared is a finished run that has not been written out yet.
type prepared struct {
	// code is the result code after normalization.
	code codes.Code
	// line is the JSON line for stdout.
	line []byte
	// detail is the subcommand's reason, without decoration.
	detail string
	// human is the complete stderr text for a successful stdout write.
	human string
}

// prepare runs the subcommand and renders both output streams in memory;
// only the prompt of entering the workspace goes to stderr at once.
// A panic anywhere on the way, in the subcommand, in the JSON encoding of
// its fields or in the rendering of the stderr text, becomes an
// INTERNAL_ERROR result. Its value is dropped: it may hold anything.
func prepare(cmds []Command, args []string, deps Deps, stderr io.Writer) (out prepared) {
	defer func() {
		if recover() != nil {
			out = render(Result{Code: codes.InternalError, Detail: "panic"}, "")
		}
	}()
	res, showUsage := dispatch(cmds, args, deps, stderr)
	if _, ok := codes.Lookup(res.Code); !ok {
		res = Result{Code: codes.InternalError, Detail: "subcommand returned an unregistered result code"}
		showUsage = false
	}
	usageText := ""
	if showUsage {
		usageText = usage(cmds)
	}
	return render(res, usageText)
}

// render turns res into a prepared run. A result that cannot be encoded is
// replaced by INTERNAL_ERROR and the fixed text of encodeLine.
func render(res Result, usageText string) prepared {
	line, err := encodeLine(res)
	if err != nil {
		res = Result{Code: codes.InternalError, Detail: "subcommand result rejected: " + err.Error()}
		usageText = ""
		// Without extra fields the line is the envelope alone and cannot
		// fail to encode.
		line, _ = encodeLine(res)
	}
	var human strings.Builder
	if res.Detail != "" {
		fmt.Fprintf(&human, "remotecc: %s\n", res.Detail)
	}
	human.WriteString(usageText)
	human.WriteString(explanation(res.Code))
	return prepared{code: res.Code, line: line, detail: res.Detail, human: human.String()}
}

// dispatch selects and runs a subcommand, or with no arguments enters the
// workspace, writing its prompt to stderr. The second result says whether
// the usage text belongs on stderr.
func dispatch(cmds []Command, args []string, deps Deps, stderr io.Writer) (Result, bool) {
	if len(args) == 0 {
		return enterWorkspace(deps, stderr), false
	}
	name, rest := args[0], args[1:]
	for _, h := range helpNames {
		if name != h {
			continue
		}
		if len(rest) > 0 {
			return Result{Code: codes.InvalidArgument, Detail: name + " takes no arguments"}, true
		}
		return Result{Code: codes.OK}, true
	}
	for _, c := range cmds {
		if c.Name == name {
			res := invoke(c, deps, rest)
			return res, res.Code == codes.InvalidArgument
		}
	}
	return Result{Code: codes.InvalidArgument, Detail: fmt.Sprintf("unknown command %q", name)}, true
}

// invoke runs c and turns a panic into an INTERNAL_ERROR result that names
// the subcommand and nothing else.
func invoke(c Command, deps Deps, args []string) (res Result) {
	defer func() {
		if recover() != nil {
			res = Result{Code: codes.InternalError, Detail: "panic in " + c.Name}
		}
	}()
	return c.Run(deps, args)
}

// explanation returns the registry's explanation and next step for code as
// stderr text.
func explanation(code codes.Code) string {
	e, ok := codes.Lookup(code)
	if !ok {
		return ""
	}
	return fmt.Sprintf("%s：%s\n下一步：%s\n", e.Code, e.Meaning, e.NextStep)
}

// usage renders the usage text from the command table.
func usage(cmds []Command) string {
	const help = "help"
	width := len(help)
	for _, c := range cmds {
		width = max(width, len(c.Name))
	}
	var b strings.Builder
	b.WriteString("usage: remotecc [<command>]\n\nWithout a command, remotecc enters the workspace (mosh, in a terminal).\n\ncommands:\n")
	for _, c := range cmds {
		fmt.Fprintf(&b, "  %-*s  %s\n", width, c.Name, c.Summary)
	}
	fmt.Fprintf(&b, "  %-*s  %s\n", width, help, "show this usage text")
	return b.String()
}
