package port

// Env answers questions about the execution environment.
type Env interface {
	// InWSL reports whether the process runs inside Windows Subsystem for
	// Linux.
	InWSL() bool
	// Elevated reports whether the process has root/administrator rights.
	Elevated() bool
	// RegisteredUserSource returns the account that invoked the elevated
	// process (for example via sudo or UAC), which becomes the registered
	// employee.
	RegisteredUserSource() (Identity, error)
}
