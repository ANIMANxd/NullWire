package server

import (
	"sync"
	"time"
)

// tokenBucket is a lazily-refilled token bucket. It is safe for concurrent
// use; the clock is injectable for deterministic tests.
type tokenBucket struct {
	mu      sync.Mutex
	tokens  float64
	rate    float64 // tokens per second
	burst   float64
	last    time.Time
	nowFunc func() time.Time
}

func newTokenBucket(ratePerSec float64, burst int, nowFunc func() time.Time) *tokenBucket {
	if burst < 1 {
		burst = 1
	}
	if ratePerSec < 0 {
		ratePerSec = 0
	}
	if nowFunc == nil {
		nowFunc = time.Now
	}
	return &tokenBucket{
		tokens:  float64(burst),
		rate:    ratePerSec,
		burst:   float64(burst),
		last:    nowFunc(),
		nowFunc: nowFunc,
	}
}

// Allow consumes one token if available.
func (b *tokenBucket) Allow() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.nowFunc()
	elapsed := now.Sub(b.last).Seconds()
	if elapsed > 0 {
		b.tokens += elapsed * b.rate
		if b.tokens > b.burst {
			b.tokens = b.burst
		}
		b.last = now
	}
	if b.tokens >= 1 {
		b.tokens--
		return true
	}
	return false
}

// full reports whether the bucket has refilled to burst (used to prune
// idle per-IP buckets so the limiter map cannot grow without bound).
func (b *tokenBucket) full() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.nowFunc()
	tokens := b.tokens + now.Sub(b.last).Seconds()*b.rate
	if tokens > b.burst {
		tokens = b.burst
	}
	return tokens >= b.burst
}

// ipHandshakeLimiter rate-limits WebSocket handshake attempts per client
// IP (AGENTS.md §4: max 5 pre-auth handshakes/min/IP by default).
type ipHandshakeLimiter struct {
	mu             sync.Mutex
	burst          int
	ratePerSec     float64
	buckets        map[string]*tokenBucket
	nowFunc        func() time.Time
	pruneThreshold int
}

func newIPHandshakeLimiter(burst int, ratePerSec float64, nowFunc func() time.Time) *ipHandshakeLimiter {
	if burst < 1 {
		burst = 1
	}
	if nowFunc == nil {
		nowFunc = time.Now
	}
	return &ipHandshakeLimiter{
		burst:          burst,
		ratePerSec:     ratePerSec,
		buckets:        make(map[string]*tokenBucket),
		nowFunc:        nowFunc,
		pruneThreshold: 4096,
	}
}

// Allow consumes a handshake token for ip, creating its bucket on first
// sight. When the bucket map grows past the prune threshold, buckets that
// have fully refilled are dropped.
func (l *ipHandshakeLimiter) Allow(ip string) bool {
	l.mu.Lock()
	b, ok := l.buckets[ip]
	if !ok {
		b = newTokenBucket(l.ratePerSec, l.burst, l.nowFunc)
		l.buckets[ip] = b
	}
	if len(l.buckets) > l.pruneThreshold {
		for key, other := range l.buckets {
			if key != ip && other.full() {
				delete(l.buckets, key)
			}
		}
	}
	l.mu.Unlock()
	return b.Allow()
}
