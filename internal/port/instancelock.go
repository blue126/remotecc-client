package port

// InstanceLock guarantees a single running daemon instance.
type InstanceLock interface {
	// Acquire takes the lock or fails if another instance holds it. The
	// returned release function frees it.
	Acquire() (release func(), err error)
}
