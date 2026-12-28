package port

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"syscall"
	"testing"
)

// loose says that it is everything that it is asked for.
type loose struct{ error }

func (loose) Is(error) bool { return true }

func TestCause(t *testing.T) {
	unknown := errors.New("private_key=secret")
	for name, tc := range map[string]struct{ err, want error }{
		"nil":               {nil, nil},
		"unknown":           {unknown, nil},
		"wrapped unknown":   {fmt.Errorf("x: %w", unknown), nil},
		"errno":             {syscall.EACCES, syscall.EACCES},
		"errno, wrapped":    {&fs.PathError{Op: "o", Path: "/p", Err: os.NewSyscallError("c", syscall.EBUSY)}, syscall.EBUSY},
		"errno, joined":     {errors.Join(unknown, fmt.Errorf("x: %w", syscall.EACCES)), syscall.EACCES},
		"errno comes first": {errors.Join(fs.ErrNotExist, context.Canceled, syscall.EBUSY), syscall.EBUSY},
		"fs":                {&fs.PathError{Op: "o", Path: "/p", Err: fs.ErrNotExist}, fs.ErrNotExist},
		"invalid":           {fs.ErrInvalid, fs.ErrInvalid},
		"permission":        {fs.ErrPermission, fs.ErrPermission},
		"exist":             {fs.ErrExist, fs.ErrExist},
		"closed":            {fs.ErrClosed, fs.ErrClosed},
		"canceled":          {fmt.Errorf("x: %w", context.Canceled), context.Canceled},
		"deadline":          {fmt.Errorf("x: %w", context.DeadlineExceeded), context.DeadlineExceeded},
		"route conflict":    {fmt.Errorf("x: %w", ErrRouteConflict), ErrRouteConflict},
		"too large":         {fmt.Errorf("x: %w", ErrTooLarge), ErrTooLarge},
		"HTTP status":       {fmt.Errorf("x: %w", ErrHTTPStatus), ErrHTTPStatus},
		"redirect":          {fmt.Errorf("x: %w", ErrRedirect), ErrRedirect},
		"fixed order":       {errors.Join(context.Canceled, fs.ErrExist, fs.ErrPermission), fs.ErrPermission},
		"own Is":            {loose{unknown}, fs.ErrInvalid},
		"not in the list":   {net.ErrClosed, nil},
	} {
		if got := Cause(tc.err); got != tc.want {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
	}
}
