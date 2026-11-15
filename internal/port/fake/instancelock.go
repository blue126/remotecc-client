package fake

import (
	"errors"
	"sync"

	"github.com/blue126/remotecc-client/internal/port"
)

var _ port.InstanceLock = (*InstanceLock)(nil)

// ErrLocked is returned by InstanceLock.Acquire while the lock is held.
var ErrLocked = errors.New("fake: instance lock held")

// InstanceLock is an in-process lock.
type InstanceLock struct {
	mu   sync.Mutex
	held bool
}

// Acquire implements port.InstanceLock.
func (l *InstanceLock) Acquire() (func(), error) {
	l.mu.Lock()
	defer l.mu.Unlock()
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
