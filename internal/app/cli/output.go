package cli

import (
	"encoding/json"
	"fmt"
	"io"

	"github.com/blue126/remotecc-client/internal/core/codes"
)

// SchemaVersion is the version of the CLI output envelope.
const SchemaVersion = 1

// Envelope holds the fields present in every CLI output line.
type Envelope struct {
	SchemaVersion int        `json:"schema_version"`
	Code          codes.Code `json:"code"`
}

// NewEnvelope returns an envelope for code at the current schema version.
func NewEnvelope(code codes.Code) Envelope {
	return Envelope{SchemaVersion: SchemaVersion, Code: code}
}

// VersionOutput is the stdout payload of "remotecc version".
type VersionOutput struct {
	Envelope
	Version string `json:"version"`
}

// WriteLine marshals v as a single JSON line to w.
func WriteLine(w io.Writer, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("marshal cli output: %w", err)
	}
	b = append(b, '\n')
	if _, err := w.Write(b); err != nil {
		return fmt.Errorf("write cli output: %w", err)
	}
	return nil
}

// Version writes the version result line to stdout and returns the exit code.
func Version(stdout io.Writer, version string) int {
	out := VersionOutput{Envelope: NewEnvelope(codes.OK), Version: version}
	if err := WriteLine(stdout, out); err != nil {
		return 1
	}
	return codes.OK.ExitCode()
}

// InvalidArgument writes an INVALID_ARGUMENT result line to stdout, the
// reason and usage text to stderr, and returns the exit code.
func InvalidArgument(stdout, stderr io.Writer, reason, usage string) int {
	if reason != "" {
		fmt.Fprintf(stderr, "remotecc: %s\n", reason)
	}
	if usage != "" {
		fmt.Fprint(stderr, usage)
	}
	if err := WriteLine(stdout, NewEnvelope(codes.InvalidArgument)); err != nil {
		return 1
	}
	return codes.InvalidArgument.ExitCode()
}
