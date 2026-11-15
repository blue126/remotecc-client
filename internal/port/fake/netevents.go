package fake

import (
	"context"
	"sync"

	"github.com/blue126/remotecc-client/internal/port"
)

var _ port.NetEvents = (*NetEvents)(nil)

// NetEvents delivers events injected with Emit to all subscribers.
type NetEvents struct {
	mu   sync.Mutex
	subs map[*netSub]struct{}
	// Err, when set, is returned by Subscribe.
	Err error
}

type netSub struct {
	ch       chan port.NetEvent
	ctx      context.Context
	inflight sync.WaitGroup // Emit calls currently sending to ch
}

// Subscribe implements port.NetEvents.
func (n *NetEvents) Subscribe(ctx context.Context) (<-chan port.NetEvent, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.Err != nil {
		return nil, n.Err
	}
	if n.subs == nil {
		n.subs = make(map[*netSub]struct{})
	}
	s := &netSub{ch: make(chan port.NetEvent, 16), ctx: ctx}
	n.subs[s] = struct{}{}
	go func() {
		<-ctx.Done()
		n.mu.Lock()
		delete(n.subs, s)
		n.mu.Unlock()
		// No new sender can register once s is removed; wait for the
		// current ones (they return on ctx.Done) before closing.
		s.inflight.Wait()
		close(s.ch)
	}()
	return s.ch, nil
}

// Emit delivers ev to every current subscriber. It blocks while a
// subscriber's buffer is full, unless that subscriber's context ends. No
// lock is held while sending, so subscribers may call Subscribe or Emit
// from their handlers.
func (n *NetEvents) Emit(ev port.NetEvent) {
	n.mu.Lock()
	subs := make([]*netSub, 0, len(n.subs))
	for s := range n.subs {
		s.inflight.Add(1)
		subs = append(subs, s)
	}
	n.mu.Unlock()
	for _, s := range subs {
		select {
		case s.ch <- ev:
		case <-s.ctx.Done():
		}
		s.inflight.Done()
	}
}
