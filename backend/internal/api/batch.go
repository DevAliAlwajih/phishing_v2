package api

import (
	"context"
	"sync"
	"time"

	"phishing_v2/internal/model"
)

// Batch is an append-only event log with replay: a client that connects late
// or reconnects with Last-Event-ID gets everything it missed, in order.
type Batch struct {
	ID      string
	created time.Time

	mu     sync.Mutex
	cond   *sync.Cond
	events []model.Event
	closed bool
}

func newBatch(id string) *Batch {
	b := &Batch{ID: id, created: time.Now()}
	b.cond = sync.NewCond(&b.mu)
	return b
}

// Publish is safe for concurrent callers (pipeline workers).
func (b *Batch) Publish(e model.Event) {
	b.mu.Lock()
	e.Seq = len(b.events)
	b.events = append(b.events, e)
	if e.Type == "batch_done" {
		b.closed = true
	}
	b.mu.Unlock()
	b.cond.Broadcast()
}

// Next blocks until event number `from` exists, the batch is finished, or ctx
// ends. ok=false means there is nothing more to send.
func (b *Batch) Next(ctx context.Context, from int) (ev model.Event, ok bool) {
	stop := context.AfterFunc(ctx, func() {
		b.mu.Lock()
		b.mu.Unlock()
		b.cond.Broadcast()
	})
	defer stop()

	b.mu.Lock()
	defer b.mu.Unlock()
	for from >= len(b.events) {
		if b.closed || ctx.Err() != nil {
			return model.Event{}, false
		}
		b.cond.Wait()
	}
	return b.events[from], true
}

// Store keeps batches in memory and drops them after ttl. Batches hold only
// verdicts, never raw email bytes.
type Store struct {
	mu  sync.Mutex
	m   map[string]*Batch
	ttl time.Duration
}

func NewStore(ttl time.Duration) *Store {
	s := &Store{m: map[string]*Batch{}, ttl: ttl}
	go func() {
		for range time.Tick(time.Minute) {
			s.mu.Lock()
			for id, b := range s.m {
				if time.Since(b.created) > s.ttl {
					delete(s.m, id)
				}
			}
			s.mu.Unlock()
		}
	}()
	return s
}

func (s *Store) Add(b *Batch) { s.mu.Lock(); s.m[b.ID] = b; s.mu.Unlock() }
func (s *Store) Get(id string) (*Batch, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, ok := s.m[id]
	return b, ok
}
func (s *Store) Len() int { s.mu.Lock(); defer s.mu.Unlock(); return len(s.m) }
