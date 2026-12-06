package fake

import (
	"fmt"
	"sync"

	"github.com/blue126/remotecc-client/internal/port"
)

var _ port.InstanceLock = (*InstanceLock)(nil)

// ErrLocked is returned by InstanceLock.Acquire while the lock is held.
var ErrLocked = fmt.Errorf("fake: %w", port.ErrInstanceHeld)

// InstanceLock is an in-process lock.
type InstanceLock struct {
	// Err, when set, is returned by Acquire. Set it before use.
	Err error

	mu   sync.Mutex
	held bool
}

// Acquire implements port.InstanceLock.
func (l *InstanceLock) Acquire() (func(), error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.Err != nil {
		return nil, l.Err
	}
	if l.held {
		return nil, ErrLocked
	}
	l.held = true
	var once sync.Once
	return func() {
		once.Do(func() {
			l.mu.Lock()
			l.held = false
			l.mu.Unlock()
		})
	}, nil
}

// Held reports whether the lock is currently held.
func (l *InstanceLock) Held() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.held
}
