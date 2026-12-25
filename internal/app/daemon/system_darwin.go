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
	"github.com/blue126/remotecc-client/internal/platform/darwin"
)

// System is the daemon role: it runs the daemon with the adapters of macOS
// until ctx is cancelled. Code gives the result code of what it
// returns: NEEDS_ADMIN when the effective user is not root, before any file
// is touched, and otherwise those of Run.
func System(ctx context.Context, version string) error {
	return runOn(ctx, version, host{euid: os.Geteuid, ports: systemPorts, openLog: openLog, run: Run})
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
	}
}

// openLog opens f for appending. It creates the directory of f, but not the
// data root above it, and the file with the mode of f. Neither the directory
// nor the file may be a symbolic link, and the file must be a regular one.
func openLog(f paths.File) (io.WriteCloser, error) {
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
	if info, err := file.Stat(); err != nil || !info.Mode().IsRegular() {
		_ = file.Close()
		if err == nil {
			err = &fs.PathError{Op: "open", Path: f.Path, Err: syscall.EINVAL}
		}
		return nil, err
	}
	return file, nil
}
