package darwin

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/blue126/remotecc-client/internal/port"
)

// Defaults of ProcRunner.
const (
	// defaultOutputLimit is how much of stdout, and of stderr, a run keeps.
	defaultOutputLimit = 1 << 20
	// defaultGrace is how long a run waits for the output to close after
	// the child exited.
	defaultGrace = 2 * time.Second
)

// ProcRunner runs child processes directly, without a shell. It is the
// port.ProcRunner of the application.
//
// Each child runs in a process group of its own. When ctx is done, when an
// output exceeds the limit, or when the output is still open the grace
// period after the child exited (because a descendant holds it), the whole
// group is killed with SIGKILL and the output is closed. A descendant that
// left the group, such as with setsid, may survive; Run still returns in
// bounded time.
//
// The process group has the pid of the child as its id. Once the child is
// reaped, that id can belong to an unrelated group, so every group kill
// happens while the child is still unreaped: Run learns that the child
// exited from kqueue (EVFILT_PROC, NOTE_EXIT), which does not reap it,
// makes every decision that may kill the group, and only then reaps the
// child with Wait. No group is signalled after that.
type ProcRunner struct {
	// limit is the number of bytes kept of stdout and of stderr each;
	// exactly limit bytes is fine. Zero means defaultOutputLimit.
	limit int
	// grace is the time given to the output to close. Zero means
	// defaultGrace.
	grace time.Duration
	// kill and pipe are killGroup and os.Pipe, except in tests.
	kill func(pgid int) error
	pipe func() (r, w *os.File, err error)
}

var _ port.ProcRunner = (*ProcRunner)(nil)

// NewProcRunner returns a ProcRunner with the default limits.
func NewProcRunner() *ProcRunner {
	return &ProcRunner{limit: defaultOutputLimit, grace: defaultGrace}
}

func (p *ProcRunner) outputLimit() int {
	if p.limit <= 0 {
		return defaultOutputLimit
	}
	return p.limit
}

func (p *ProcRunner) gracePeriod() time.Duration {
	if p.grace <= 0 {
		return defaultGrace
	}
	return p.grace
}

func (p *ProcRunner) killFunc() func(int) error {
	if p.kill == nil {
		return killGroup
	}
	return p.kill
}

func (p *ProcRunner) pipeFunc() func() (*os.File, *os.File, error) {
	if p.pipe == nil {
		return os.Pipe
	}
	return p.pipe
}

// killGroup sends SIGKILL to the process group pgid. A group that no longer
// exists counts as done.
func killGroup(pgid int) error {
	err := syscall.Kill(-pgid, syscall.SIGKILL)
	if errors.Is(err, syscall.ESRCH) {
		return os.ErrProcessDone
	}
	return err
}

// watchExit returns a channel that is closed when process pid exits. It
// does not reap the process. pid must be an unreaped child of this
// process.
func watchExit(pid int) (<-chan struct{}, error) {
	kq, err := unix.Kqueue()
	if err != nil {
		return nil, fmt.Errorf("kqueue: %w", err)
	}
	var ev unix.Kevent_t
	unix.SetKevent(&ev, pid, unix.EVFILT_PROC, unix.EV_ADD|unix.EV_ONESHOT)
	ev.Fflags = unix.NOTE_EXIT
	exited := make(chan struct{})
	_, err = unix.Kevent(kq, []unix.Kevent_t{ev}, nil, nil)
	switch {
	case errors.Is(err, unix.ESRCH):
		// The child is a zombie already: it exited.
		_ = unix.Close(kq)
		close(exited)
		return exited, nil
	case err != nil:
		_ = unix.Close(kq)
		return nil, fmt.Errorf("kevent: %w", err)
	}
	go func() {
		defer close(exited)
		defer func() { _ = unix.Close(kq) }()
		events := make([]unix.Kevent_t, 1)
		for {
			n, err := unix.Kevent(kq, nil, events, nil)
			if n > 0 || (err != nil && !errors.Is(err, unix.EINTR)) {
				return
			}
		}
	}()
	return exited, nil
}

// stream collects one output of a child.
type stream struct {
	r   *os.File
	buf []byte
	// err is a read error other than the end of the output.
	err error
}

// read reads s.r to its end. When the output would exceed limit, it calls
// over and goes on reading, discarding what it reads, so that the writer
// never blocks.
func (s *stream) read(limit int, over func()) {
	chunk := make([]byte, 32<<10)
	exceeded := false
	for {
		n, err := s.r.Read(chunk)
		if n > 0 && !exceeded {
			if len(s.buf)+n > limit {
				exceeded = true
				s.buf = nil
				over()
			} else {
				s.buf = append(s.buf, chunk[:n]...)
			}
		}
		if err != nil {
			if err != io.EOF {
				s.err = err
			}
			return
		}
	}
}

// Run implements port.ProcRunner.
func (p *ProcRunner) Run(ctx context.Context, c port.Cmd) (port.Result, error) {
	if err := ctx.Err(); err != nil {
		return port.Result{}, err
	}
	if err := c.Validate(); err != nil {
		return port.Result{}, err
	}
	// A non-nil Env keeps os/exec from passing the parent environment; when
	// a variable repeats, os/exec keeps the last one.
	env := append([]string{}, c.Env...)
	if c.InheritEnv {
		env = append(os.Environ(), c.Env...)
	}
	if c.Interactive {
		return runInteractive(ctx, c, env)
	}
	if c.Detached {
		return runDetached(ctx, c, env)
	}

	var out, errOut stream
	var pw [2]*os.File
	for i, s := range []*stream{&out, &errOut} {
		r, w, err := p.pipeFunc()()
		if err != nil {
			closeAll(out.r, errOut.r, pw[0], pw[1])
			return port.Result{}, fmt.Errorf("darwin: cannot make a pipe: %w", err)
		}
		s.r, pw[i] = r, w
	}
	defer closeAll(out.r, errOut.r)

	// The input is a pipe of its own, so that os/exec starts no copying
	// goroutine that Wait would wait for; feed writes it and closeIn ends
	// a write that blocks.
	var inR, inW *os.File
	if c.Stdin != nil {
		r, w, err := p.pipeFunc()()
		if err != nil {
			closeAll(pw[0], pw[1])
			return port.Result{}, fmt.Errorf("darwin: cannot make a pipe: %w", err)
		}
		inR, inW = r, w
	}
	var feeding sync.WaitGroup
	defer func() {
		closeAll(inW)
		feeding.Wait()
	}()

	cmd := exec.CommandContext(ctx, c.Path, c.Args...)
	cmd.Env = env
	cmd.Stdout, cmd.Stderr = pw[0], pw[1]
	if inR != nil {
		cmd.Stdin = inR // else nil: the null device
	}
	cmd.SysProcAttr = sysProcAttr(c, true)

	// groupKill kills the group of the child unless the child may be
	// reaped already. os/exec sets cmd.Process before it can call Cancel.
	var mu sync.Mutex
	reaped := false
	kill := p.killFunc()
	groupKill := func() error {
		mu.Lock()
		defer mu.Unlock()
		if reaped {
			return os.ErrProcessDone
		}
		if cmd.Process == nil || cmd.Process.Pid <= 1 {
			return os.ErrProcessDone
		}
		return kill(cmd.Process.Pid)
	}
	cmd.Cancel = groupKill
	err := cmd.Start()
	closeAll(pw[0], pw[1], inR)
	if err != nil {
		return port.Result{}, fmt.Errorf("darwin: cannot start the command: %w", err)
	}
	if inW != nil {
		// A child that exits without reading everything makes the write
		// fail with EPIPE: Go ignores SIGPIPE on this descriptor.
		feeding.Go(func() {
			_, _ = inW.Write(c.Stdin)
			_ = inW.Close()
		})
	}
	pid := cmd.Process.Pid
	// killAll kills the group and the child itself, which may have left
	// the group. The child is unreaped whenever it is called.
	killAll := func() {
		_ = groupKill()
		_ = cmd.Process.Kill()
	}
	// reap marks the child reaped, so that no group kill follows, and
	// reaps it.
	reap := func() error {
		mu.Lock()
		reaped = true
		mu.Unlock()
		return cmd.Wait()
	}

	exited, err := watchExit(pid)
	if err != nil {
		killAll()
		closeAll(out.r, errOut.r)
		_ = reap()
		if ctx.Err() != nil {
			return port.Result{}, ctx.Err()
		}
		return port.Result{}, fmt.Errorf("darwin: cannot watch the command: %w", err)
	}

	overCh := make(chan struct{})
	var overOnce sync.Once
	var over atomic.Bool
	onOver := func() {
		over.Store(true)
		overOnce.Do(func() { close(overCh) })
	}
	var wg sync.WaitGroup
	limit := p.outputLimit()
	wg.Go(func() { out.read(limit, onOver) })
	wg.Go(func() { errOut.read(limit, onOver) })
	readDone := make(chan struct{})
	go func() {
		wg.Wait()
		close(readDone)
	}()

	// Until the child exits: kill everything when ctx is done or an output
	// is over the limit.
	select {
	case <-exited:
	case <-ctx.Done():
		killAll()
		<-exited
	case <-overCh:
		killAll()
		<-exited
	}

	// The child exited and is not reaped: the group id is still its own.
	// stop kills the group, closes the output and waits for the readers,
	// which the close sets free.
	stop := func() {
		_ = groupKill()
		closeAll(out.r, errOut.r)
		<-readDone
	}
	incomplete := false
	if ctx.Err() != nil || over.Load() {
		stop()
	} else {
		t := time.NewTimer(p.gracePeriod())
		select {
		case <-readDone:
		case <-ctx.Done():
			stop()
		case <-overCh:
			stop()
		case <-t.C:
			select {
			case <-readDone: // ready together with the timer: complete
			default:
				stop()
				incomplete = true
			}
		}
		t.Stop()
	}
	waitErr := reap()

	switch {
	case ctx.Err() != nil:
		return port.Result{}, ctx.Err()
	case over.Load():
		return port.Result{}, port.ErrOutputLimit
	case incomplete:
		return port.Result{}, port.ErrOutputIncomplete
	case out.err != nil || errOut.err != nil:
		return port.Result{}, fmt.Errorf("%w: %w", port.ErrOutputIncomplete, errors.Join(out.err, errOut.err))
	}
	code := 0
	var exit *exec.ExitError
	switch {
	case errors.As(waitErr, &exit):
		code = exit.ExitCode() // -1 after a signal
	case waitErr != nil:
		return port.Result{}, fmt.Errorf("darwin: cannot wait for the command: %w", waitErr)
	}
	return port.Result{ExitCode: code, Stdout: out.buf, Stderr: errOut.buf}, nil
}

// runInteractive runs c, which is interactive, in the foreground: the child
// gets the standard input, output and error of this process as they are and
// stays in its process group, which the terminal has in the foreground.
// Nothing of the output is read, so there is no limit. When ctx is done the
// child is killed with SIGKILL.
//
// While the child runs, SIGINT and SIGQUIT are caught and dropped, so that the keys end
// the child and not this process. A caught signal goes back to its default
// handling in the child when it execs, unlike an ignored one, which the
// child would inherit.
func runInteractive(ctx context.Context, c port.Cmd, env []string) (port.Result, error) {
	cmd := exec.CommandContext(ctx, c.Path, c.Args...)
	cmd.Env = env
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	cmd.SysProcAttr = sysProcAttr(c, false)

	interrupts := make(chan os.Signal, 1)
	signal.Notify(interrupts, os.Interrupt, syscall.SIGQUIT) // the keys that signal the foreground group
	defer signal.Stop(interrupts)

	if err := cmd.Start(); err != nil {
		if ctx.Err() != nil {
			return port.Result{}, ctx.Err()
		}
		return port.Result{}, fmt.Errorf("darwin: cannot start the command: %w", err)
	}
	waitErr := cmd.Wait()
	if ctx.Err() != nil {
		return port.Result{}, ctx.Err()
	}
	var exit *exec.ExitError
	switch {
	case errors.As(waitErr, &exit):
		return port.Result{ExitCode: exit.ExitCode()}, nil // -1 after a signal
	case waitErr != nil:
		return port.Result{}, fmt.Errorf("darwin: cannot wait for the command: %w", waitErr)
	}
	return port.Result{}, nil
}

// runDetached runs c, which is detached: the child reads and writes the
// null device, runs in a process group of its own, so that the keys of the
// terminal do not reach it, and only the child itself is waited for. What
// it leaves running, such as a daemon that inherited its output, is no
// concern of the run. When ctx is done the child alone is killed with
// SIGKILL; its process group is never signalled, so its descendants
// survive.
func runDetached(ctx context.Context, c port.Cmd, env []string) (port.Result, error) {
	// exec.CommandContext kills cmd.Process alone when ctx is done, and with
	// no Stdin, Stdout or Stderr set os/exec gives the child the null device
	// and starts no copying goroutine that Wait would wait for.
	cmd := exec.CommandContext(ctx, c.Path, c.Args...)
	cmd.Env = env
	cmd.SysProcAttr = sysProcAttr(c, true)
	if err := cmd.Start(); err != nil {
		if ctx.Err() != nil {
			return port.Result{}, ctx.Err()
		}
		return port.Result{}, fmt.Errorf("darwin: cannot start the command: %w", err)
	}
	waitErr := cmd.Wait()
	if ctx.Err() != nil {
		return port.Result{}, ctx.Err()
	}
	var exit *exec.ExitError
	switch {
	case errors.As(waitErr, &exit):
		return port.Result{ExitCode: exit.ExitCode()}, nil // -1 after a signal
	case waitErr != nil:
		return port.Result{}, fmt.Errorf("darwin: cannot wait for the command: %w", waitErr)
	}
	return port.Result{}, nil
}

// sysProcAttr returns the attributes of the child of c: a process group of
// its own when group is set and, when c.Cred is set, its user and group ID
// with no supplementary groups (setgroups with an empty list).
func sysProcAttr(c port.Cmd, group bool) *syscall.SysProcAttr {
	attr := &syscall.SysProcAttr{Setpgid: group}
	if c.Cred != nil {
		attr.Credential = &syscall.Credential{Uid: c.Cred.UID, Gid: c.Cred.GID, Groups: []uint32{}, NoSetGroups: false}
	}
	return attr
}

// closeAll closes the files that are not nil, ignoring errors such as one
// of a file already closed.
func closeAll(files ...*os.File) {
	for _, f := range files {
		if f != nil {
			_ = f.Close()
		}
	}
}
