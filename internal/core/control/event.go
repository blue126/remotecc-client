package control

import "github.com/blue126/remotecc-client/internal/port"

// EventKind says what went wrong.
type EventKind int

// Kinds of events.
const (
	// EventIdentifyFailed: the account of a peer could not be found out, and
	// the server is not stopping.
	EventIdentifyFailed EventKind = 1 + iota
	// EventPeerRefused: a peer may not use the control channel.
	EventPeerRefused
	// EventAcceptFailed: Accept returned an error.
	EventAcceptFailed
	// EventHandlerFailed: a handler returned an error, and the server is not
	// stopping.
	EventHandlerFailed
	// EventHandlerPanicked: the handling of a request panicked.
	EventHandlerPanicked
	// EventResultRejected: what a handler returned cannot be sent.
	EventResultRejected
)

// Event is something that a Server met and that its peers are not told.
type Event struct {
	Kind EventKind
	// Peer, of EventPeerRefused, is the account of the peer. It is zero when
	// that is not a well-formed account ID.
	Peer port.Identity
	// Command, of the last three kinds, is the name of a command in
	// Commands, or empty when there was none yet.
	Command string
	// Err, of EventIdentifyFailed and EventAcceptFailed, is the error of the
	// port. It can hold anything and must not be shown.
	Err error
}

func (r *run) event(e Event) {
	if r.cfg.Report != nil {
		r.cfg.Report(e)
	}
}
