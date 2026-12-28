package daemon

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"

	"github.com/blue126/remotecc-client/internal/core/paths"
	"github.com/blue126/remotecc-client/internal/core/trust"
	"github.com/blue126/remotecc-client/internal/platform/darwin"
)

// System is the daemon role: it runs the daemon with the adapters of macOS
// until ctx is cancelled. Code gives the result code of what it
// returns: NEEDS_ADMIN when the effective user is not root, before any file
// is touched, and otherwise those of Run.
func System(ctx context.Context, version string) error {
	return runOn(ctx, version, systemHost())
}

// TrialSystem is the role TrialRole: it runs Trial with the adapters of macOS
// and returns the exit code. Without root it reports NEEDS_ADMIN, before any
// file is touched.
func TrialSystem(version string, out io.Writer) int { return trialOn(version, out, systemHost()) }

func systemHost() host {
	return host{
		euid: os.Geteuid, ports: systemPorts, openLog: openLogFile, run: Run,
		restart: restartSelf,
		parent:  os.Getppid, trial: Trial,
	}
}

// restartSelf ends this process for launchd to start the daemon again. It
// returns only when it cannot.
func restartSelf() error {
	roots, ok := paths.DefaultRoots()
	if !ok {
		return paths.ErrRoots
	}
	executable, err := paths.ServiceExecutable(roots)
	if err != nil {
		return err
	}
	log, err := paths.DaemonLog(roots)
	if err != nil {
		return err
	}
	svc, err := darwin.NewService(paths.ServiceLabel, executable, filepath.Dir(log.Path), darwin.NewProcRunner())
	if err != nil {
		return err
	}
	return svc.RestartSelf()
}

// systemPorts returns the adapters of macOS. Making them touches no file.
func systemPorts(_ paths.Roots, lock paths.File) Deps {
	run := darwin.NewProcRunner()
	net := darwin.New(run)
	return Deps{
		Lock:      darwin.NewInstanceLock(lock.Path),
		FS:        darwin.NewPrivFS(),
		Control:   darwin.NewControlListener(run),
		Peers:     darwin.NewPeerCred(),
		Clock:     systemClock{},
		NetConfig: net,
		Resolver:  darwin.NewResolver(),
		NetEvents: darwin.NewNetEvents(),
		OpenTUN:   net.OpenTUN,
		Fetcher:   darwin.NewFetcher(),

		UpdateKeys: trust.EmbeddedReleaseKeys(),
		Procs:      run,
	}
}

// openLogFile opens the log f, which is rotated as it grows.
func openLogFile(f paths.File) (logStore, error) {
	l, err := openRotating(f, openLog, openLogRead)
	if err != nil {
		return nil, err
	}
	return l, nil
}

// openLog opens f for appending. It creates the directory of f, but not the
// data root above it, and the file with the mode of f. Neither the directory
// nor the file may be a symbolic link, and the file must be a regular one.
func openLog(f paths.File) (*os.File, error) {
	dir := filepath.Dir(f.Path)
	if err := os.Mkdir(dir, paths.LogDirMode); err != nil && !errors.Is(err, fs.ErrExist) {
		return nil, err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, &fs.PathError{Op: "open", Path: dir, Err: syscall.ENOTDIR}
	}
	file, err := os.OpenFile(f.Path, os.O_WRONLY|os.O_APPEND|os.O_CREATE|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, f.Mode)
	if err != nil {
		return nil, err
	}
	return regular(file)
}

// openLogRead opens the log file at path for reading. It must be a regular
// file, not a symbolic link.
func openLogRead(path string) (*os.File, error) {
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	return regular(file)
}

// regular returns file if it is a regular one, and closes it otherwise.
func regular(file *os.File) (*os.File, error) {
	info, err := file.Stat()
	if err == nil && !info.Mode().IsRegular() {
		err = &fs.PathError{Op: "open", Path: file.Name(), Err: syscall.EINVAL}
	}
	if err != nil {
		_ = file.Close()
		return nil, err
	}
	return file, nil
}
