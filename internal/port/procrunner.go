package port

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
)

// ErrRelativePath is returned when a Cmd's Path is not absolute.
var ErrRelativePath = errors.New("command path is not absolute")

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

// Validate reports whether c can be run.
func (c Cmd) Validate() error {
	if !filepath.IsAbs(c.Path) {
		return fmt.Errorf("%w: %q", ErrRelativePath, c.Path)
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
	// Run starts cmd, waits for it to finish and returns its result.
	// Implementations return an error wrapping ErrRelativePath when
	// cmd.Path is not absolute. A non-zero exit is reported in Result,
	// not as an error.
	Run(ctx context.Context, cmd Cmd) (Result, error)
}
