package darwin

import (
	"context"
	"time"

	"github.com/blue126/remotecc-client/internal/port"
)

// toolEnv is the whole environment of a tool: the C locale keeps the output
// in the form that the parsers expect.
var toolEnv = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL=C"}

// callTimeout is the time limit of a tool call.
const callTimeout = 5 * time.Second

// runTool runs a system tool with run for the step kind, within
// callTimeout and with toolEnv, and returns what it printed on stdout. A
// non-zero exit is kind alone; an error of the runner, such as a context
// error or the errno of a failed start, is kept as the cause.
func runTool(ctx context.Context, run port.ProcRunner, kind error, path string, args ...string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, fail(kind, err)
	}
	c, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	res, err := run.Run(c, port.Cmd{Path: path, Args: args, Env: toolEnv})
	if err != nil {
		return nil, fail(kind, err)
	}
	if res.ExitCode != 0 {
		return nil, fail(kind, nil)
	}
	return res.Stdout, nil
}
