package port

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
)

// ErrRelativePath is returned when a Cmd's Path is not absolute.
var ErrRelativePath = errors.New("command path is not absolute")

// ErrEnvNUL is returned when a variable in a Cmd's Env holds a NUL byte,
// which no child process could receive.
var ErrEnvNUL = errors.New("command environment holds a NUL byte")

// ErrOutputLimit is returned when a child process writes more than the
// runner keeps of its stdout or of its stderr; the implementation sets the
// limit. The output is not truncated silently: the run fails.
var ErrOutputLimit = errors.New("command output exceeds the limit")

// ErrOutputIncomplete is returned when the output of a child process could
// not be read to its end, such as when a descendant still holds the output
// open some time after the child itself exited, or when reading failed; a
// read error stays in the chain. It does not depend on the exit code.
var ErrOutputIncomplete = errors.New("command output is incomplete")

// ErrCredInheritEnv is returned when a Cmd that sets Cred also sets
// InheritEnv: a child that runs as another account must not receive the
// environment of the parent.
var ErrCredInheritEnv = errors.New("command with credentials inherits the environment")

// ErrInteractiveStdin is returned when a Cmd sets both Interactive and
// Stdin: an interactive child reads the terminal, not given bytes.
var ErrInteractiveStdin = errors.New("interactive command has its own standard input")

// ErrDetachedIO is returned when a Cmd sets Detached together with
// Interactive or Stdin: a detached child reads and writes the null device.
var ErrDetachedIO = errors.New("detached command has its own standard input or a terminal")

// Cred is the account a child process runs as.
type Cred struct {
	// UID and GID are the numeric user and group IDs.
	UID, GID uint32
}

// Cmd describes a child process. It is never interpreted by a shell.
type Cmd struct {
	// Path is the absolute path of the executable.
	Path string
	// Args are the arguments, excluding the program name.
	Args []string
	// Env lists environment variables as KEY=VALUE.
	Env []string
	// InheritEnv adds the parent environment beneath Env. When false the
	// child receives exactly Env.
	InheritEnv bool
	// Cred, when set, runs the child with this user and group ID and without
	// supplementary groups. Switching needs the privilege to do so, and
	// InheritEnv must be false.
	Cred *Cred
	// Stdin is what the child reads on its standard input. When nil it reads
	// the null device. It must be nil when Interactive is set.
	Stdin []byte
	// Interactive runs the child in the foreground of the terminal: it
	// shares the standard input, output and error of the parent and its
	// process group, its output is neither captured nor limited, and the
	// parent ignores SIGINT until the child exits, leaving the key to the
	// child. Result then holds the exit code alone.
	Interactive bool
	// Detached runs the child so that what it leaves running outlives the
	// run: its standard input, output and error are the null device, and
	// the run waits for the child itself alone, not for its output to
	// close. When ctx is done only the child is killed, never its process
	// group, so descendants that it started, such as a daemon, survive.
	// Result then holds the exit code alone. Stdin must be nil and
	// Interactive false.
	Detached bool
}

// Validate reports whether c can be run: an error wrapping ErrRelativePath
// when Path is not absolute, else ErrEnvNUL when a variable of Env holds a
// NUL byte, else ErrCredInheritEnv when Cred and InheritEnv are both set,
// else ErrInteractiveStdin when Interactive and Stdin are both set, else
// ErrDetachedIO when Detached is set with Interactive or Stdin.
func (c Cmd) Validate() error {
	if !filepath.IsAbs(c.Path) {
		return fmt.Errorf("%w: %q", ErrRelativePath, c.Path)
	}
	if slices.ContainsFunc(c.Env, func(kv string) bool { return strings.IndexByte(kv, 0) >= 0 }) {
		return ErrEnvNUL
	}
	if c.Cred != nil && c.InheritEnv {
		return ErrCredInheritEnv
	}
	if c.Interactive && c.Stdin != nil {
		return ErrInteractiveStdin
	}
	if c.Detached && (c.Interactive || c.Stdin != nil) {
		return ErrDetachedIO
	}
	return nil
}

// Result is the outcome of a finished child process.
type Result struct {
	ExitCode int
	Stdout   []byte
	Stderr   []byte
}

// ProcRunner is the only way to start child processes.
type ProcRunner interface {
	// Run starts cmd and returns its result. It returns in bounded time
	// after the child exits or ctx is done; descendants that leave the
	// process group of the child may outlive the run.
	//
	// It returns ctx.Err() when ctx is already done, and else the error of
	// cmd.Validate, in that order and without starting anything. The child
	// reads cmd.Stdin, or the null device when it is nil, and runs in the
	// working directory of the parent; a child that exits without reading
	// all of cmd.Stdin is not an error. The implementation sets how much of
	// stdout and of stderr it keeps.
	//
	// A non-zero exit, including death by a signal, is reported in Result
	// with a nil error. Otherwise the error that counts first is a context
	// error once ctx is done, then an output error (ErrOutputLimit,
	// ErrOutputIncomplete), then a failure to start or wait for the child.
	// Whenever the error is not nil, Result is the zero value. Error texts
	// never hold what the child printed.
	Run(ctx context.Context, cmd Cmd) (Result, error)
}
