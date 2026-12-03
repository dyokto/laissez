// Package tokencache is a bounded in-memory cache for minted credentials.
// Entries are dropped a fixed margin before the credential expires, and
// concurrent requests for the same key share one mint.
package tokencache

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"
)

// Cache maps a scope key to a minted value. Values never leave memory.
type Cache[V any] struct {
	entriesMax  int
	renewBefore time.Duration
	now         func() time.Time

	mu       sync.Mutex
	entries  map[string]entry[V]
	inflight map[string]*call[V]
}

type entry[V any] struct {
	value     V
	refreshAt time.Time
}

type call[V any] struct {
	done  chan struct{}
	value V
	err   error
}

// New returns a cache holding at most entriesMax values, each dropped
// renewBefore ahead of its expiry.
func New[V any](entriesMax int, renewBefore time.Duration, now func() time.Time) *Cache[V] {
	if entriesMax < 1 {
		entriesMax = 1
	}
	return &Cache[V]{
		entriesMax:  entriesMax,
		renewBefore: renewBefore,
		now:         now,
		entries:     make(map[string]entry[V], entriesMax),
		inflight:    make(map[string]*call[V]),
	}
}

// Get returns the cached value for key, or calls mint. mint returns the
// value and when it expires. A value that expires within renewBefore is
// returned but not cached.
func (c *Cache[V]) Get(ctx context.Context, key string,
	mint func(context.Context) (V, time.Time, error)) (V, error) {
	c.mu.Lock()
	if e, ok := c.entries[key]; ok {
		if c.now().Before(e.refreshAt) {
			c.mu.Unlock()
			return e.value, nil
		}
		delete(c.entries, key)
	}
	if pending, ok := c.inflight[key]; ok {
		c.mu.Unlock()
		return wait(ctx, pending)
	}
	pending := &call[V]{done: make(chan struct{})}
	c.inflight[key] = pending
	c.mu.Unlock()

	value, expires, err := mint(ctx)
	if err == nil && expires.IsZero() {
		err = errors.New("tokencache: minted value has no expiry")
	}
	c.mu.Lock()
	delete(c.inflight, key)
	if err == nil {
		c.store(key, value, expires)
	}
	c.mu.Unlock()
	pending.value, pending.err = value, err
	close(pending.done)
	if err != nil {
		var zero V
		return zero, err
	}
	return value, nil
}

func wait[V any](ctx context.Context, pending *call[V]) (V, error) {
	select {
	case <-pending.done:
		return pending.value, pending.err
	case <-ctx.Done():
		var zero V
		return zero, fmt.Errorf("tokencache: %w", ctx.Err())
	}
}

// store must be called with mu held.
func (c *Cache[V]) store(key string, value V, expires time.Time) {
	now := c.now()
	refreshAt := expires.Add(-c.renewBefore)
	if !now.Before(refreshAt) {
		return
	}
	if len(c.entries) >= c.entriesMax {
		c.evict(now)
	}
	c.entries[key] = entry[V]{value: value, refreshAt: refreshAt}
}

// evict drops stale entries, then the entry closest to refresh, until there
// is room for one more.
func (c *Cache[V]) evict(now time.Time) {
	for k, e := range c.entries {
		if !now.Before(e.refreshAt) {
			delete(c.entries, k)
		}
	}
	for len(c.entries) >= c.entriesMax {
		var oldestKey string
		var oldest time.Time
		for k, e := range c.entries {
			if oldestKey == "" || e.refreshAt.Before(oldest) {
				oldestKey, oldest = k, e.refreshAt
			}
		}
		delete(c.entries, oldestKey)
	}
}

// Len returns the number of cached values.
func (c *Cache[V]) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.entries)
}
