package codes

// Code is a stable, upper-snake-case result code.
//
// This is the minimal set needed by the project skeleton; it grows into a
// full registry (explanations, next steps, generated docs) in a later story.
type Code string

const (
	// OK means the operation succeeded.
	OK Code = "OK"
	// InvalidArgument means the command line could not be understood.
	InvalidArgument Code = "INVALID_ARGUMENT"
)

// ExitCode returns the process exit code associated with c.
//
// The value for InvalidArgument is provisional until the code table is
// finalized.
func (c Code) ExitCode() int {
	switch c {
	case OK:
		return 0
	case InvalidArgument:
		return 2
	default:
		return 1
	}
}
