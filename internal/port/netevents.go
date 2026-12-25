package port

import "context"

// NetEventKind classifies a NetEvent.
type NetEventKind string

// Network event kinds.
const (
	// NetworkChanged: packets to the Internet leave another way than before,
	// or the way out was gone and is back.
	NetworkChanged NetEventKind = "network_changed"
	// RoutesChanged: a route, or an interface or its addresses, changed. That
	// may be of no concern to the way out.
	RoutesChanged NetEventKind = "routes_changed"
	Sleep         NetEventKind = "sleep"
	Wake          NetEventKind = "wake"
)

// NetEvent is a network or power transition.
type NetEvent struct {
	Kind NetEventKind
}

// NetEvents delivers network changes and sleep/wake transitions.
type NetEvents interface {
	// Subscribe returns a channel of events that is closed when ctx is done,
	// or when the source of the events fails. Subscribe can be called again
	// then.
	Subscribe(ctx context.Context) (<-chan NetEvent, error)
}
