//go:build windows

package main

import (
	"net"
	"os"

	"golang.org/x/sys/windows"
)

func lockFile(f *os.File) error {
	ol := new(windows.Overlapped)
	return windows.LockFileEx(windows.Handle(f.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, ol)
}

// AF_UNIX exists on Windows 10 1803+; the socket lives under the user's profile,
// whose ACL already limits it to this user.
func listenPrivateUnix(path string) (net.Listener, error) {
	return net.Listen("unix", path)
}
