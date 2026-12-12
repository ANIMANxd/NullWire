package mailbox

import (
	"bytes"
	"fmt"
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

func devID(b byte) [16]byte {
	var id [16]byte
	for i := range id {
		id[i] = b + byte(i)
	}
	return id
}

func msgID(n int) [16]byte {
	var id [16]byte
	id[0] = byte(n)
	id[1] = byte(n >> 8)
	for i := 2; i < 16; i++ {
		id[i] = 0xE0
	}
	return id
}

func testConfig() Config {
	return Config{
		PerDeviceMaxBytes: 1024,
		PerDeviceMaxMsgs:  3,
		GlobalMaxBytes:    4096,
		TTL:               time.Hour,
		SweepInterval:     time.Minute,
	}
}

func TestEnqueuePeekFIFOAndCopyIsolation(t *testing.T) {
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	mb := NewWithClock(testConfig(), clock.now)
	dev := devID(0x10)
	f1 := []byte("frame-one")
	if !mb.Enqueue(dev, msgID(1), f1) {
		t.Fatal("enqueue 1 failed")
	}
	if !mb.Enqueue(dev, msgID(2), []byte("frame-two")) {
		t.Fatal("enqueue 2 failed")
	}
	// Mutating the caller's slice after enqueue must not affect storage.
	f1[0] = 'X'
	// Duplicate MsgID for the same device is ignored.
	if mb.Enqueue(dev, msgID(1), []byte("frame-dupe")) {
		t.Fatal("duplicate enqueue unexpectedly accepted")
	}
	got := mb.Peek(dev)
	if len(got) != 2 || string(got[0].Frame) != "frame-one" || string(got[1].Frame) != "frame-two" {
		t.Fatalf("peek FIFO mismatch: %+v", got)
	}
	// Peek does not remove (wipe happens on ACK).
	if mb.Len(dev) != 2 {
		t.Fatalf("Len after Peek = %d, want 2", mb.Len(dev))
	}
	// Mutating a Peek copy must not affect storage.
	got[0].Frame[0] = 'Y'
	if again := mb.Peek(dev); string(again[0].Frame) != "frame-one" {
		t.Fatal("Peek did not return an isolated copy")
	}
}

func TestAckWipesFrameBytesImmediately(t *testing.T) {
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	mb := NewWithClock(testConfig(), clock.now)
	dev := devID(0x20)
	mid := msgID(7)
	if !mb.Enqueue(dev, mid, []byte("secret-envelope-bytes")) {
		t.Fatal("enqueue failed")
	}
	// Retain the mailbox's internal slice to prove clear() zeroing.
	mb.mu.Lock()
	box := mb.boxes[dev]
	stored := box.queue.Front().Value.(*entry).frame
	mb.mu.Unlock()

	if !mb.Ack(dev, mid) {
		t.Fatal("Ack of queued message should report true")
	}
	if mb.Len(dev) != 0 || mb.GlobalBytes() != 0 {
		t.Fatalf("after Ack: Len=%d GlobalBytes=%d, want 0/0", mb.Len(dev), mb.GlobalBytes())
	}
	for i, b := range stored {
		if b != 0 {
			t.Fatalf("stored frame byte %d = %x after Ack, want zeroed", i, b)
		}
	}
	if mb.Ack(dev, mid) {
		t.Fatal("second Ack should report false")
	}
}

func TestPerDeviceCapsEvictOldest(t *testing.T) {
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	cfg := testConfig()
	cfg.PerDeviceMaxMsgs = 3
	cfg.PerDeviceMaxBytes = 1 << 20 // isolate the count cap
	cfg.GlobalMaxBytes = 1 << 20
	mb := NewWithClock(cfg, clock.now)
	dev := devID(0x30)
	for i := 1; i <= 5; i++ {
		mb.Enqueue(dev, msgID(i), []byte(fmt.Sprintf("f%d", i)))
	}
	got := mb.Peek(dev)
	if len(got) != 3 {
		t.Fatalf("Len = %d, want 3 after count-cap eviction", len(got))
	}
	for i, want := range []string{"f3", "f4", "f5"} {
		if string(got[i].Frame) != want {
			t.Fatalf("remaining[%d] = %q, want %q (oldest evicted first)", i, got[i].Frame, want)
		}
	}

	// Byte cap: each frame 100B, cap 250B → at most 2 retained.
	cfg2 := testConfig()
	cfg2.PerDeviceMaxMsgs = 100
	cfg2.PerDeviceMaxBytes = 250
	cfg2.GlobalMaxBytes = 1 << 20
	mb2 := NewWithClock(cfg2, clock.now)
	big := bytes.Repeat([]byte("b"), 100)
	for i := 1; i <= 4; i++ {
		mb2.Enqueue(dev, msgID(i), big)
	}
	if mb2.Bytes(dev) > 250 || mb2.Len(dev) != 2 {
		t.Fatalf("byte cap: Bytes=%d Len=%d, want <=250/2", mb2.Bytes(dev), mb2.Len(dev))
	}
	// A single frame larger than the per-device cap is rejected outright.
	if mb2.Enqueue(dev, msgID(99), bytes.Repeat([]byte("x"), 251)) {
		t.Fatal("oversized single frame accepted")
	}
}

func TestGlobalCapEvictsGloballyOldest(t *testing.T) {
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	cfg := testConfig()
	cfg.PerDeviceMaxBytes = 1 << 20
	cfg.PerDeviceMaxMsgs = 100
	cfg.GlobalMaxBytes = 300 // each frame 100B → at most 3 globally
	mb := NewWithClock(cfg, clock.now)
	a, b := devID(0x40), devID(0x50)
	frame := bytes.Repeat([]byte("g"), 100)
	mb.Enqueue(a, msgID(1), frame)
	mb.Enqueue(b, msgID(2), frame)
	mb.Enqueue(a, msgID(3), frame)
	mb.Enqueue(b, msgID(4), frame) // pushes global to 400 → evict a#1 (global oldest)
	if mb.GlobalBytes() > 300 {
		t.Fatalf("GlobalBytes = %d > 300", mb.GlobalBytes())
	}
	peekA := mb.Peek(a)
	if len(peekA) != 1 || peekA[0].MsgID != msgID(3) {
		t.Fatalf("device A queue = %+v, want only msg 3 (global LRU eviction)", peekA)
	}
	if len(mb.Peek(b)) != 2 {
		t.Fatalf("device B queue len = %d, want 2", len(mb.Peek(b)))
	}
}

func TestTTLExpirySweepAndPeek(t *testing.T) {
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	mb := NewWithClock(testConfig(), clock.now) // TTL 1h
	dev := devID(0x60)
	mb.Enqueue(dev, msgID(1), []byte("old"))
	clock.advance(30 * time.Minute)
	mb.Enqueue(dev, msgID(2), []byte("newer"))
	clock.advance(31 * time.Minute) // msg1 age 61m (expired), msg2 age 31m (alive)

	mb.Sweep()
	got := mb.Peek(dev)
	if len(got) != 1 || string(got[0].Frame) != "newer" {
		t.Fatalf("after Sweep peek = %+v, want only newer", got)
	}

	// Head expiry also applies lazily on Peek without an explicit Sweep.
	clock.advance(31 * time.Minute) // msg2 now 62m old
	if got := mb.Peek(dev); len(got) != 0 {
		t.Fatalf("expired entries delivered by Peek: %+v", got)
	}
	if mb.Len(dev) != 0 || mb.GlobalBytes() != 0 {
		t.Fatal("expired entries not removed")
	}
}

// Regression (Prompt R audit): with a backwards clock jump, a later
// entry can expire before an earlier one. Peek must not deliver the
// expired non-head entry (head-only expiry missed it).
func TestPeekDropsNonHeadExpiredAfterClockJump(t *testing.T) {
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	mb := NewWithClock(testConfig(), clock.now) // TTL 1h
	dev := devID(0x61)
	t0 := clock.now()
	_ = t0
	mb.Enqueue(dev, msgID(1), []byte("early-long-lived"))
	clock.advance(-30 * time.Minute)                       // clock jumps backwards to t0-30m
	mb.Enqueue(dev, msgID(2), []byte("later-short-lived")) // expires t0+30m
	clock.advance(75 * time.Minute)                        // now t0+45m: early age 45m (alive, expires t0+60m); later age 75m (expired)

	got := mb.Peek(dev)
	if len(got) != 1 || string(got[0].Frame) != "early-long-lived" {
		t.Fatalf("Peek = %+v, want only the unexpired early entry", got)
	}
	if mb.Len(dev) != 1 {
		t.Fatalf("Len = %d, want 1 (expired entry removed)", mb.Len(dev))
	}
}

func TestCloseWipesEverythingAndRejectsEnqueue(t *testing.T) {
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	mb := NewWithClock(testConfig(), clock.now)
	dev := devID(0x70)
	mb.Enqueue(dev, msgID(1), []byte("x"))
	mb.Enqueue(dev, msgID(2), []byte("y"))
	mb.Close()
	if mb.Len(dev) != 0 || mb.GlobalBytes() != 0 || len(mb.Peek(dev)) != 0 {
		t.Fatal("Close did not wipe mailbox")
	}
	if mb.Enqueue(dev, msgID(3), []byte("z")) {
		t.Fatal("Enqueue after Close accepted")
	}
	mb.Close() // idempotent
}

func TestConcurrentEnqueueAckPeekConsistency(t *testing.T) {
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	cfg := testConfig()
	cfg.PerDeviceMaxBytes = 1 << 20
	cfg.PerDeviceMaxMsgs = 100000
	cfg.GlobalMaxBytes = 64 << 20
	mb := NewWithClock(cfg, clock.now)

	const workers = 8
	const perWorker = 100
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			dev := devID(byte(0x80 + w))
			for i := 0; i < perWorker; i++ {
				mb.Enqueue(dev, msgID(w*1000+i), []byte("payload"))
				_ = mb.Peek(dev)
				if i%3 == 0 {
					mb.Ack(dev, msgID(w*1000+i))
				}
			}
		}(w)
	}
	wg.Wait()

	total := 0
	for w := 0; w < workers; w++ {
		dev := devID(byte(0x80 + w))
		n := mb.Len(dev)
		if got := len(mb.Peek(dev)); got != n {
			t.Fatalf("device %d: Len=%d but Peek=%d", w, n, got)
		}
		if mb.Bytes(dev) != n*len("payload") {
			t.Fatalf("device %d: Bytes=%d inconsistent with Len=%d", w, mb.Bytes(dev), n)
		}
		total += n
	}
	// Every 3rd (i%3==0 → 34 per worker) was acked; the rest remain.
	want := workers * (perWorker - 34)
	if total != want {
		t.Fatalf("total queued = %d, want %d", total, want)
	}
	if mb.GlobalBytes() != total*len("payload") {
		t.Fatalf("GlobalBytes=%d inconsistent", mb.GlobalBytes())
	}
}
