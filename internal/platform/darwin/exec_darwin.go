package darwin

import (
	"fmt"
	"syscall"
)

// Exec replaces this process with the program at path, an absolute path: it
// keeps the process ID and the standard streams, and its exit code is that
// of the process. argv starts with the name of the program, and env is its
// whole environment. Exec returns only when the program cannot be executed;
// this process then goes on as it was.
func Exec(path string, argv, env []string) error {
	if err := abs("exec", path); err != nil {
		return err
	}
	if err := syscall.Exec(path, argv, env); err != nil {
		return fmt.Errorf("darwin: cannot execute %s: %w", path, err)
	}
	return nil // not reached
}
