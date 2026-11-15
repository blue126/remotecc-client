package fake

import (
	"context"
	"sync"

	"github.com/blue126/remotecc-client/internal/port"
)

var _ port.ProcRunner = (*ProcRunner)(nil)

// ProcRunner records commands and answers them with Handler.
type ProcRunner struct {
	mu sync.Mutex
	// Handler produces the result for a command. When nil, Run returns a
	// zero Result (exit code 0).
	Handler func(ctx context.Context, cmd port.Cmd) (port.Result, error)
	// Calls lists every valid command passed to Run, in order.
	Calls []port.Cmd
}

// Run implements port.ProcRunner. It fails on a cancelled ctx and rejects
// non-absolute paths like the real implementation.
func (p *ProcRunner) Run(ctx context.Context, cmd port.Cmd) (port.Result, error) {
	if err := ctx.Err(); err != nil {
		return port.Result{}, err
	}
	if err := cmd.Validate(); err != nil {
		return port.Result{}, err
	}
	p.mu.Lock()
	p.Calls = append(p.Calls, cmd)
	h := p.Handler
	p.mu.Unlock()
	if h == nil {
		return port.Result{}, nil
	}
	return h(ctx, cmd)
}
