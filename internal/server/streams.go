package server

import (
	"sync"
	"sync/atomic"
)

// sessionStreamRegistry tracks active realtime connections (WebSocket / SSE / Audio WS)
// by session ID (SID) so logout and password rotation immediately terminate open streams.
type sessionStreamRegistry struct {
	mu     sync.Mutex
	nextID atomic.Uint64
	bySID  map[string]map[uint64]func()
}

func newSessionStreamRegistry() *sessionStreamRegistry {
	return &sessionStreamRegistry{
		bySID: make(map[string]map[uint64]func()),
	}
}

// Register binds revokeFn to sid and returns an idempotent unregister callback.
func (r *sessionStreamRegistry) Register(sid string, revokeFn func()) func() {
	if sid == "" || revokeFn == nil {
		return func() {}
	}
	id := r.nextID.Add(1)
	r.mu.Lock()
	bucket, ok := r.bySID[sid]
	if !ok {
		bucket = make(map[uint64]func())
		r.bySID[sid] = bucket
	}
	bucket[id] = revokeFn
	r.mu.Unlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			r.mu.Lock()
			if b, exists := r.bySID[sid]; exists {
				delete(b, id)
				if len(b) == 0 {
					delete(r.bySID, sid)
				}
			}
			r.mu.Unlock()
		})
	}
}

// RevokeSession removes and invokes all stream revocation callbacks for sid.
func (r *sessionStreamRegistry) RevokeSession(sid string) {
	if sid == "" {
		return
	}
	r.mu.Lock()
	bucket := r.bySID[sid]
	delete(r.bySID, sid)
	r.mu.Unlock()

	for _, fn := range bucket {
		if fn != nil {
			fn()
		}
	}
}

// RevokeAll removes and invokes all stream revocation callbacks across every session.
func (r *sessionStreamRegistry) RevokeAll() {
	r.mu.Lock()
	var fns []func()
	for sid, bucket := range r.bySID {
		for _, fn := range bucket {
			if fn != nil {
				fns = append(fns, fn)
			}
		}
		delete(r.bySID, sid)
	}
	r.mu.Unlock()

	for _, fn := range fns {
		fn()
	}
}
