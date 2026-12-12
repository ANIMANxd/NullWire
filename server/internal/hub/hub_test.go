package hub_test

import (
	"sync"
	"testing"

	"nullwire/server/internal/hub"
	"nullwire/server/internal/protocol"
)

type fakeConn struct {
	id     [16]byte
	mu     sync.Mutex
	queue  chan []byte
	closed bool
	sent   int
}

func newFakeConn(id [16]byte, queueSize int) *fakeConn {
	return &fakeConn{id: id, queue: make(chan []byte, queueSize)}
}

func (f *fakeConn) DeviceID() [16]byte { return f.id }

func (f *fakeConn) Send(frameBytes []byte) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return false
	}
	select {
	case f.queue <- frameBytes:
		f.sent++
		return true
	default:
		return false
	}
}

func (f *fakeConn) Close() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = true
}

func (f *fakeConn) sentCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.sent
}

func devID(b byte) [16]byte {
	var id [16]byte
	for i := range id {
		id[i] = b + byte(i)
	}
	return id
}

func TestRegistryRegisterSendUnregister(t *testing.T) {
	reg := hub.NewRegistry()
	id := devID(0x10)
	c1 := newFakeConn(id, 4)
	if old := reg.Register(id, c1); old != nil {
		t.Fatal("first register returned old conn")
	}
	if !reg.Online(id) {
		t.Fatal("device not online after register")
	}
	if !reg.SendTo(id, []byte("hello")) {
		t.Fatal("SendTo online device failed")
	}
	if c1.sentCount() != 1 {
		t.Fatal("conn did not receive frame")
	}
	if reg.SendTo(devID(0x99), []byte("x")) {
		t.Fatal("SendTo offline device unexpectedly succeeded")
	}

	// Replacement: newest wins, old returned for closing.
	c2 := newFakeConn(id, 4)
	if old := reg.Register(id, c2); old != hub.Connection(c1) {
		t.Fatal("register did not return replaced conn")
	}
	// Late cleanup from the replaced conn must not evict its successor.
	reg.Unregister(id, c1)
	if !reg.Online(id) {
		t.Fatal("successor evicted by stale unregister")
	}
	reg.Unregister(id, c2)
	if reg.Online(id) {
		t.Fatal("device still online after unregister")
	}
}

func TestRegistryFullQueueReportsFailure(t *testing.T) {
	reg := hub.NewRegistry()
	id := devID(0x20)
	c := newFakeConn(id, 1) // queue holds exactly 1
	reg.Register(id, c)
	if !reg.SendTo(id, []byte("a")) {
		t.Fatal("first send should fit")
	}
	if reg.SendTo(id, []byte("b")) {
		t.Fatal("send to full queue should report failure (caller falls back)")
	}
}

func TestRegistryConcurrentChurn(t *testing.T) {
	reg := hub.NewRegistry()
	var wg sync.WaitGroup
	for w := 0; w < 8; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			id := devID(byte(0x30 + w))
			c := newFakeConn(id, 2)
			for i := 0; i < 200; i++ {
				reg.Register(id, c)
				reg.SendTo(id, []byte("x"))
				reg.Unregister(id, c)
			}
		}(w)
	}
	wg.Wait()
}

func sampleBundle(firstOPK int, opkCount int) protocol.PreKeyPayload {
	p := protocol.PreKeyPayload{
		IdentityEd25519PubKey: [32]byte{1},
		IdentityX25519PubKey:  [32]byte{2},
		SignedPreKeyPubKey:    [32]byte{3},
	}
	for i := range p.SignedPreKeySignature {
		p.SignedPreKeySignature[i] = 4
	}
	for i := 0; i < opkCount; i++ {
		var opk protocol.OneTimePreKey
		opk.KeyID = devID(byte(firstOPK + i))
		opk.PubKey = [32]byte{byte(firstOPK + i)}
		p.OneTimePreKeys = append(p.OneTimePreKeys, opk)
	}
	return p
}

func TestPreKeyFetchPopsFIFOThenFallsBack(t *testing.T) {
	store := hub.NewPreKeyStore()
	id := devID(0x40)
	if _, ok := store.Fetch(id); ok {
		t.Fatal("fetch before upload should miss")
	}
	store.Put(id, sampleBundle(0x50, 3))
	if store.OPKCount(id) != 3 {
		t.Fatalf("OPKCount=%d want 3", store.OPKCount(id))
	}
	for i := 0; i < 3; i++ {
		b, ok := store.Fetch(id)
		if !ok {
			t.Fatal("fetch missing uploaded bundle")
		}
		if len(b.OneTimePreKeys) != 1 {
			t.Fatalf("fetch %d: %d OPKs, want exactly 1", i, len(b.OneTimePreKeys))
		}
		wantID := devID(byte(0x50 + i))
		if b.OneTimePreKeys[0].KeyID != wantID {
			t.Fatalf("fetch %d popped wrong OPK (not FIFO)", i)
		}
		if b.IdentityEd25519PubKey != [32]byte{1} {
			t.Fatal("bundle identity fields corrupted")
		}
	}
	// Depleted: signed-prekey-only fallback, still found.
	b, ok := store.Fetch(id)
	if !ok || len(b.OneTimePreKeys) != 0 {
		t.Fatalf("fallback fetch: ok=%v opks=%d", ok, len(b.OneTimePreKeys))
	}
}

func TestPreKeyPutReplacesBundle(t *testing.T) {
	store := hub.NewPreKeyStore()
	id := devID(0x60)
	store.Put(id, sampleBundle(0x60, 2))
	store.Put(id, sampleBundle(0x70, 1)) // fresh upload on reconnect replaces
	b, _ := store.Fetch(id)
	if len(b.OneTimePreKeys) != 1 || b.OneTimePreKeys[0].KeyID != devID(0x70) {
		t.Fatalf("fetch after replace = %+v, want new bundle's OPK", b.OneTimePreKeys)
	}
	if store.OPKCount(id) != 0 {
		t.Fatalf("OPKCount after pop+replace = %d, want 0", store.OPKCount(id))
	}
}

func TestPreKeyConcurrentFetchPopsDistinctOPKs(t *testing.T) {
	store := hub.NewPreKeyStore()
	id := devID(0x80)
	const n = 50
	store.Put(id, sampleBundle(0x00, n))

	results := make(chan [16]byte, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			b, ok := store.Fetch(id)
			if !ok {
				t.Error("fetch failed")
				return
			}
			if len(b.OneTimePreKeys) == 1 {
				results <- b.OneTimePreKeys[0].KeyID
			}
		}()
	}
	wg.Wait()
	close(results)
	seen := map[[16]byte]int{}
	for kid := range results {
		seen[kid]++
	}
	if len(seen) != n {
		t.Fatalf("distinct popped OPKs = %d, want %d (atomic pop)", len(seen), n)
	}
	for kid, c := range seen {
		if c != 1 {
			t.Fatalf("OPK %x popped %d times", kid, c)
		}
	}
	if store.OPKCount(id) != 0 {
		t.Fatal("OPKs remain after concurrent drain")
	}
}
