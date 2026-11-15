package port

import "context"

// NetEventKind classifies a NetEvent.
type NetEventKind string

// Network event kinds.
const (
	NetworkChanged NetEventKind = "network_changed"
	Sleep          NetEventKind = "sleep"
	Wake           NetEventKind = "wake"
)

// NetEvent is a network or power transition.
type NetEvent struct {
	Kind NetEventKind
}

// NetEvents delivers network changes and sleep/wake transitions.
type NetEvents interface {
	// Subscribe returns a channel of events that is closed when ctx is done.
	Subscribe(ctx context.Context) (<-chan NetEvent, error)
}
