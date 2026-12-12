// Package hub holds the relay's in-memory registries: live device
// connections and per-device prekey bundles. Everything is RAM-only
// (AGENTS.md §1.1); nothing here touches disk and nothing is logged.
//
// Connection is implemented by the server package's WebSocket connection
// type, whose Send method enqueues onto a bounded outbound channel and
// never blocks the caller: a slow mobile device causes Send to report
// failure (and the connection to be torn down) instead of stalling
// delivery to other peers.
package hub

import (
	"sync"

	"nullwire/server/internal/protocol"
)

// Connection is a live device connection handle.
//
// Send takes ownership of frameBytes (the caller must not reuse or mutate
// the slice afterwards) and must never block indefinitely: it returns
// false if the connection is closed or its bounded outbound queue is
// full. Implementations must be comparable (pointer receivers) so the
// registry can verify identity on unregister. Close is idempotent.
type Connection interface {
	DeviceID() [16]byte
	Send(frameBytes []byte) bool
	Close()
}

// Registry is a concurrency-safe map of DeviceID -> Connection.
type Registry struct {
	mu    sync.RWMutex
	conns map[[16]byte]Connection
}

// NewRegistry creates an empty Registry.
func NewRegistry() *Registry {
	return &Registry{conns: make(map[[16]byte]Connection)}
}

// Register installs c for id and returns any previously registered
// connection for id (which the caller should Close). A second connection
// for the same device replaces the first: the newest authenticated
// connection wins.
func (r *Registry) Register(id [16]byte, c Connection) (old Connection) {
	r.mu.Lock()
	defer r.mu.Unlock()
	old = r.conns[id]
	r.conns[id] = c
	return old
}

// Unregister removes id only if c is still the registered connection for
// it, so a replaced connection's late cleanup cannot evict its successor.
func (r *Registry) Unregister(id [16]byte, c Connection) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if cur, ok := r.conns[id]; ok && cur == c {
		delete(r.conns, id)
	}
}

// Get returns the live connection for id, if any.
func (r *Registry) Get(id [16]byte) (Connection, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	c, ok := r.conns[id]
	return c, ok
}

// Online reports whether id currently has a registered connection.
func (r *Registry) Online(id [16]byte) bool {
	_, ok := r.Get(id)
	return ok
}

// SendTo enqueues frameBytes to id's connection without blocking. It
// returns false when the device is offline or the connection's outbound
// queue is full/closed, in which case the caller should fall back to the
// mailbox (for messages) or drop the frame (for ephemeral signals).
// frameBytes ownership passes to the connection on success.
func (r *Registry) SendTo(id [16]byte, frameBytes []byte) bool {
	c, ok := r.Get(id)
	if !ok {
		return false
	}
	return c.Send(frameBytes)
}

// storedBundle is a device's uploaded prekey material.
type storedBundle struct {
	identityEd25519PubKey [32]byte
	identityX25519PubKey  [32]byte
	signedPreKeyPubKey    [32]byte
	signedPreKeySignature [64]byte
	oneTimePreKeys        []protocol.OneTimePreKey // FIFO; Fetch pops the front
}

// PreKeyStore is a concurrency-safe RAM-only map of
// DeviceID -> PreKeyBundle. Clients upload a fresh bundle on every
// (re)connect (AGENTS.md §4); Put replaces any previous bundle wholesale.
type PreKeyStore struct {
	mu      sync.Mutex
	bundles map[[16]byte]*storedBundle
}

// NewPreKeyStore creates an empty PreKeyStore.
func NewPreKeyStore() *PreKeyStore {
	return &PreKeyStore{bundles: make(map[[16]byte]*storedBundle)}
}

// Put stores a copy of p as device's bundle, replacing any previous one.
func (s *PreKeyStore) Put(device [16]byte, p protocol.PreKeyPayload) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b := &storedBundle{
		identityEd25519PubKey: p.IdentityEd25519PubKey,
		identityX25519PubKey:  p.IdentityX25519PubKey,
		signedPreKeyPubKey:    p.SignedPreKeyPubKey,
		signedPreKeySignature: p.SignedPreKeySignature,
	}
	if len(p.OneTimePreKeys) > 0 {
		b.oneTimePreKeys = make([]protocol.OneTimePreKey, len(p.OneTimePreKeys))
		copy(b.oneTimePreKeys, p.OneTimePreKeys)
	}
	s.bundles[device] = b
}

// Fetch atomically pops one one-time prekey (FIFO) from device's bundle
// and returns it as a PREKEY_BUNDLE payload (0 or 1 one-time prekeys).
// When one-time prekeys are depleted it gracefully falls back to a
// signed-prekey-only bundle. It returns false only when the device has
// never uploaded a bundle.
func (s *PreKeyStore) Fetch(device [16]byte) (protocol.PreKeyBundlePayload, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, ok := s.bundles[device]
	if !ok {
		return protocol.PreKeyBundlePayload{}, false
	}
	out := protocol.PreKeyBundlePayload{
		IdentityEd25519PubKey: b.identityEd25519PubKey,
		IdentityX25519PubKey:  b.identityX25519PubKey,
		SignedPreKeyPubKey:    b.signedPreKeyPubKey,
		SignedPreKeySignature: b.signedPreKeySignature,
	}
	if len(b.oneTimePreKeys) > 0 {
		opk := b.oneTimePreKeys[0]
		// Zero the popped slot before reslicing so the (±public) key
		// material is not retained in the backing array.
		b.oneTimePreKeys[0] = protocol.OneTimePreKey{}
		b.oneTimePreKeys = b.oneTimePreKeys[1:]
		out.OneTimePreKeys = []protocol.OneTimePreKey{opk}
	}
	return out, true
}

// OPKCount returns the number of remaining one-time prekeys for device
// (internal/operational use and tests; never exposed over the wire beyond
// bundle contents themselves).
func (s *PreKeyStore) OPKCount(device [16]byte) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if b, ok := s.bundles[device]; ok {
		return len(b.oneTimePreKeys)
	}
	return 0
}

// Has reports whether device has ever uploaded a bundle.
func (s *PreKeyStore) Has(device [16]byte) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.bundles[device]
	return ok
}
