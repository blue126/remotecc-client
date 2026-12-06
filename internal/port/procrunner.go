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
}

// Validate reports whether c can be run: an error wrapping ErrRelativePath
// when Path is not absolute, else ErrEnvNUL when a variable of Env holds a
// NUL byte.
func (c Cmd) Validate() error {
	if !filepath.IsAbs(c.Path) {
		return fmt.Errorf("%w: %q", ErrRelativePath, c.Path)
	}
	if slices.ContainsFunc(c.Env, func(kv string) bool { return strings.IndexByte(kv, 0) >= 0 }) {
		return ErrEnvNUL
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
	// reads stdin from the null device and runs in the working directory of
	// the parent. The implementation sets how much of stdout and of stderr
	// it keeps.
	//
	// A non-zero exit, including death by a signal, is reported in Result
	// with a nil error. Otherwise the error that counts first is a context
	// error once ctx is done, then an output error (ErrOutputLimit,
	// ErrOutputIncomplete), then a failure to start or wait for the child.
	// Whenever the error is not nil, Result is the zero value. Error texts
	// never hold what the child printed.
	Run(ctx context.Context, cmd Cmd) (Result, error)
}
