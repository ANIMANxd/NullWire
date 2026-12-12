package server

import (
	"sync"
	"testing"
	"time"
)

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func TestTokenBucketBurstAndRefill(t *testing.T) {
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	b := newTokenBucket(1 /* per sec */, 2 /* burst */, clock.now)
	if !b.Allow() || !b.Allow() {
		t.Fatal("initial burst of 2 should pass")
	}
	if b.Allow() {
		t.Fatal("third immediate token should be denied")
	}
	clock.advance(500 * time.Millisecond)
	if b.Allow() {
		t.Fatal("half a token should not pass")
	}
	clock.advance(500 * time.Millisecond)
	if !b.Allow() {
		t.Fatal("refilled token should pass")
	}
	// Long idle refills only to burst, never beyond.
	clock.advance(time.Hour)
	if !b.Allow() || !b.Allow() {
		t.Fatal("burst should be restored after idle")
	}
	if b.Allow() {
		t.Fatal("bucket must not accumulate beyond burst")
	}
}

func TestIPHandshakeLimiterPerIPAndPrune(t *testing.T) {
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	l := newIPHandshakeLimiter(2 /* burst */, 0.1 /* per sec */, clock.now)
	l.pruneThreshold = 2

	if !l.Allow("10.0.0.1") || !l.Allow("10.0.0.1") {
		t.Fatal("burst for ip1 should pass")
	}
	if l.Allow("10.0.0.1") {
		t.Fatal("ip1 burst exhausted should deny")
	}
	if !l.Allow("10.0.0.2") {
		t.Fatal("ip2 has its own bucket")
	}
	// Refill everything, then a new IP triggers pruning of full buckets.
	clock.advance(time.Minute)
	l.Allow("10.0.0.3") // map size 3 > threshold 2 → prune full buckets first
	l.mu.Lock()
	n := len(l.buckets)
	_, has1 := l.buckets["10.0.0.1"]
	l.mu.Unlock()
	if has1 {
		t.Fatalf("fully-refilled ip1 bucket should have been pruned; buckets=%d", n)
	}
}
