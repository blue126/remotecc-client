package port

import (
	"context"
	"errors"
	"io/fs"
	"syscall"
)

// causes are the sentinels that Cause knows, in the order in which it looks
// for them.
var causes = []error{
	fs.ErrInvalid, fs.ErrPermission, fs.ErrExist, fs.ErrNotExist, fs.ErrClosed,
	context.Canceled, context.DeadlineExceeded, ErrRouteConflict,
	ErrTooLarge, ErrHTTPStatus, ErrRedirect,
}

// Cause returns what is known about the cause of an error that came from a
// port, without anything else that the error may hold: the first
// syscall.Errno in its tree, or else the first sentinel of io/fs, context
// or this package that it matches, or else nil. The result is a value of its own or the
// sentinel itself, and never leads back to err.
func Cause(err error) error {
	var errno syscall.Errno
	if errors.As(err, &errno) {
		return errno
	}
	for _, c := range causes {
		if errors.Is(err, c) {
			return c
		}
	}
	return nil
}
