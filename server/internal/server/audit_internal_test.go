package server

import (
	"encoding/binary"
	"testing"
)

// Regression test (Prompt 07 audit): lookupAndForget previously left IDs
// in the order slice forever, so an ACK-heavy relay grew RAM without
// bound even though the map stayed under its cap.
func TestAckRouteCacheOrderStaysBoundedUnderAcks(t *testing.T) {
	cache := newAckRouteCache(16)
	sender := [16]byte{0xAA}
	mkID := func(i int) [16]byte {
		var id [16]byte
		binary.BigEndian.PutUint64(id[8:], uint64(i))
		return id
	}
	for i := 0; i < 5000; i++ {
		id := mkID(i)
		cache.remember(id, sender)
		if i%2 == 0 {
			got, ok := cache.lookupAndForget(id)
			if !ok || got != sender {
				t.Fatalf("lookup %d failed", i)
			}
		}
	}
	cache.mu.Lock()
	orderLen := len(cache.order)
	mapLen := len(cache.byMsg)
	cache.mu.Unlock()
	if mapLen > 16 {
		t.Fatalf("byMsg grew past cap: %d", mapLen)
	}
	if orderLen > 2*16+64+16 {
		t.Fatalf("order slice unbounded under ACKs: %d entries (map=%d)", orderLen, mapLen)
	}
}

// discardQueued must zero undelivered ciphertext frames when the pump
// exits abnormally (audit fix: previously they were dropped unzeroed).
func TestWSConnDiscardQueuedZeroesFrames(t *testing.T) {
	c := newWSConn(nil, [16]byte{0x01}, 4)
	f1 := []byte("ciphertext-one")
	f2 := []byte("ciphertext-two")
	if !c.Send(f1) || !c.Send(f2) {
		t.Fatal("Send should enqueue")
	}
	c.discardQueued()
	for i, b := range f1 {
		if b != 0 {
			t.Fatalf("f1[%d] not zeroed: %d", i, b)
		}
	}
	for i, b := range f2 {
		if b != 0 {
			t.Fatalf("f2[%d] not zeroed: %d", i, b)
		}
	}
	// Idempotent on an empty queue (must not block).
	c.discardQueued()
	c.Close()
}

// Eviction still enforces the cap FIFO-style when nothing is ACKed.
func TestAckRouteCacheEvictsOldestBeyondCap(t *testing.T) {
	cache := newAckRouteCache(4)
	sender := [16]byte{0xBB}
	mkID := func(i int) [16]byte {
		var id [16]byte
		binary.BigEndian.PutUint64(id[8:], uint64(i))
		return id
	}
	for i := 0; i < 20; i++ {
		cache.remember(mkID(i), sender)
	}
	if len(cache.byMsg) > 4 {
		t.Fatalf("byMsg = %d, want <= 4", len(cache.byMsg))
	}
	if _, ok := cache.lookupAndForget(mkID(0)); ok {
		t.Fatal("oldest entry should have been evicted")
	}
	if _, ok := cache.lookupAndForget(mkID(19)); !ok {
		t.Fatal("newest entry should be present")
	}
}
