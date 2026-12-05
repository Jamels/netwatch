package sampling

import "sync"

// RingBuffer is a thread-safe fixed-capacity FIFO buffer preventing unbounded memory growth.
type RingBuffer[T any] struct {
	mu    sync.RWMutex
	items []T
	head  int
	count int
	cap   int
}

func NewRingBuffer[T any](capacity int) *RingBuffer[T] {
	if capacity <= 0 {
		capacity = 3600
	}
	return &RingBuffer[T]{
		items: make([]T, capacity),
		cap:   capacity,
	}
}

func (r *RingBuffer[T]) Push(v T) {
	r.mu.Lock()
	defer r.mu.Unlock()
	idx := (r.head + r.count) % r.cap
	if r.count < r.cap {
		r.items[idx] = v
		r.count++
		return
	}
	r.items[r.head] = v
	r.head = (r.head + 1) % r.cap
}

func (r *RingBuffer[T]) Len() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.count
}

func (r *RingBuffer[T]) Cap() int {
	return r.cap
}

// Snapshot returns items in chronological order (oldest to newest).
func (r *RingBuffer[T]) Snapshot() []T {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]T, r.count)
	for i := 0; i < r.count; i++ {
		out[i] = r.items[(r.head+i)%r.cap]
	}
	return out
}

// LastN returns up to the newest n items in chronological order.
func (r *RingBuffer[T]) LastN(n int) []T {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if n <= 0 || r.count == 0 {
		return nil
	}
	if n > r.count {
		n = r.count
	}
	start := r.count - n
	out := make([]T, n)
	for i := 0; i < n; i++ {
		out[i] = r.items[(r.head+start+i)%r.cap]
	}
	return out
}
