package port

import "errors"

// ErrInstanceHeld reports that another instance holds the lock.
var ErrInstanceHeld = errors.New("another instance is running")

// InstanceLock guarantees a single running daemon instance.
type InstanceLock interface {
	// Acquire takes the lock, without waiting for it. The returned release
	// function frees it. While another instance holds the lock the error
	// wraps ErrInstanceHeld, and no other error does.
	Acquire() (release func(), err error)
}
