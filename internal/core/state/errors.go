package state

import "errors"

var (
	// ErrNotInstalled reports that the file does not exist.
	ErrNotInstalled = errors.New("state: not installed")
	// ErrCorrupt reports a file that is not a valid state file.
	ErrCorrupt = errors.New("state: corrupt state file")
	// ErrNewerSchema reports a change to a file of a higher schema version.
	ErrNewerSchema = errors.New("state: state file of a newer schema version")
	// ErrTooLarge reports a change that would make a file too large.
	ErrTooLarge = errors.New("state: state file would be too large")
	// ErrInvalid reports a value that no state file may hold.
	ErrInvalid = errors.New("state: invalid value")
	// ErrSuperseded reports an issue time before the recorded one.
	ErrSuperseded = errors.New("state: older than the recorded issue time")
	// ErrRead reports a file that could not be read, for another reason than
	// that it does not exist.
	ErrRead = errors.New("state: cannot read state file")
	// ErrWrite reports a failed write. The file holds the old or the new
	// content.
	ErrWrite = errors.New("state: cannot write state file")
)

// fileError is kind, with the text of kind only, caused by cause.
type fileError struct{ kind, cause error }

func (e *fileError) Error() string        { return e.kind.Error() }
func (e *fileError) Is(target error) bool { return target == e.kind }
func (e *fileError) Unwrap() error        { return e.cause }
