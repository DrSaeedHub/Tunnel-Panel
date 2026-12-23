package auth

import (
	"sync"
	"time"
)

// RateLimiter is a fixed-window-free sliding counter used for login attempts.
// It keeps the timestamps of recent attempts per key and drops the ones that
// have aged out, which avoids the burst-at-the-window-boundary behaviour of a
// naive fixed window.
type RateLimiter struct {
	mu        sync.Mutex
	hits      map[string][]time.Time
	windows   map[string]time.Duration
	blocked   map[string]time.Time
	lastSweep time.Time
	now       func() time.Time // injectable for tests
}

// NewRateLimiter returns an empty limiter.
func NewRateLimiter() *RateLimiter {
	return &RateLimiter{
		hits: map[string][]time.Time{}, windows: map[string]time.Duration{},
		blocked: map[string]time.Time{}, now: time.Now,
	}
}

// IsBlocked reports whether a key is in an explicit temporary block.
func (r *RateLimiter) IsBlocked(key string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	until, ok := r.blocked[key]
	if !ok {
		return false
	}
	if !r.now().Before(until) {
		delete(r.blocked, key)
		delete(r.hits, key)
		delete(r.windows, key)
		return false
	}
	return true
}

// Block refuses a key for duration and drops its recent-attempt history.
func (r *RateLimiter) Block(key string, duration time.Duration) {
	if key == "" || duration <= 0 {
		return
	}
	r.mu.Lock()
	r.blocked[key] = r.now().Add(duration)
	delete(r.hits, key)
	delete(r.windows, key)
	r.mu.Unlock()
}

// Allow records an attempt against key and reports whether it is within limit
// over the trailing window. A non-positive limit disables the check.
func (r *RateLimiter) Allow(key string, limit int, window time.Duration) bool {
	if limit <= 0 || window <= 0 {
		return true
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	now := r.now()
	cutoff := now.Add(-window)
	kept := r.hits[key][:0]
	for _, t := range r.hits[key] {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}

	allowed := len(kept) < limit
	// The attempt is recorded whether or not it is allowed, so hammering the
	// endpoint keeps the window full rather than resetting it.
	kept = append(kept, now)
	r.hits[key] = kept
	r.windows[key] = window

	r.sweepLocked(now)
	return allowed
}

// RecordFailure records a failed attempt and reports whether the configured
// number of failures has now been reached. Unlike Allow, it records only the
// failure that calls it, not successful logins or requests rejected elsewhere.
func (r *RateLimiter) RecordFailure(key string, limit int, window time.Duration) bool {
	if key == "" || limit <= 0 || window <= 0 {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	now := r.now()
	cutoff := now.Add(-window)
	hits := r.hits[key][:0]
	for _, at := range r.hits[key] {
		if at.After(cutoff) {
			hits = append(hits, at)
		}
	}
	hits = append(hits, now)
	r.hits[key] = hits
	r.windows[key] = window
	r.sweepLocked(now)
	return len(hits) >= limit
}

// Reset clears the history for a key, called after a successful login so a user
// who mistyped a few times is not throttled once they get it right.
func (r *RateLimiter) Reset(key string) {
	r.mu.Lock()
	delete(r.hits, key)
	delete(r.windows, key)
	r.mu.Unlock()
}

// sweepLocked drops keys whose entries have all aged out. Without it, a stream
// of distinct usernames or client addresses would grow the map without bound.
func (r *RateLimiter) sweepLocked(now time.Time) {
	if now.Sub(r.lastSweep) < time.Minute {
		return
	}
	r.lastSweep = now
	for key, times := range r.hits {
		cutoff := now.Add(-r.windows[key])
		newest := time.Time{}
		if len(times) > 0 {
			newest = times[len(times)-1]
		}
		if !newest.After(cutoff) {
			delete(r.hits, key)
			delete(r.windows, key)
		}
	}
	for key, until := range r.blocked {
		if !until.After(now) {
			delete(r.blocked, key)
		}
	}
}
