// Package mailbox implements the strictly RAM-only offline message buffer
// (AGENTS.md §1.1): E2EE envelopes for offline devices are held only in
// memory, in bounded per-device and global queues, and are zeroed and
// deleted on recipient ACK, on eviction, on TTL expiry, and on shutdown.
// Nothing in this package touches disk, and a server reboot is a clean
// slate by design.
//
// Contents are opaque encoded MSG_DELIVER frames: the mailbox never
// inspects envelope contents. Flush-on-reconnect uses Peek (not a
// destructive drain) so entries survive until the recipient's MSG_ACK
// wipes them — a connection that drops mid-flush simply re-delivers on
// the next reconnect (clients deduplicate by MsgID).
package mailbox

import (
	"container/list"
	"context"
	"sync"
	"time"
)

// Default limits (AGENTS.md §4).
const (
	DefaultPerDeviceMaxBytes = 5 * 1024 * 1024 // 5 MiB
	DefaultPerDeviceMaxMsgs  = 200
	DefaultGlobalMaxBytes    = 256 * 1024 * 1024 // 256 MiB
	DefaultTTL               = 72 * time.Hour
	DefaultSweepInterval     = time.Minute
)

// Config holds mailbox limits. Zero fields fall back to the defaults in
// New/NewWithClock.
type Config struct {
	PerDeviceMaxBytes int
	PerDeviceMaxMsgs  int
	GlobalMaxBytes    int
	TTL               time.Duration
	SweepInterval     time.Duration
}

// DefaultConfig returns the AGENTS.md §4 defaults.
func DefaultConfig() Config {
	return Config{
		PerDeviceMaxBytes: DefaultPerDeviceMaxBytes,
		PerDeviceMaxMsgs:  DefaultPerDeviceMaxMsgs,
		GlobalMaxBytes:    DefaultGlobalMaxBytes,
		TTL:               DefaultTTL,
		SweepInterval:     DefaultSweepInterval,
	}
}

func (c Config) withDefaults() Config {
	d := DefaultConfig()
	if c.PerDeviceMaxBytes <= 0 {
		c.PerDeviceMaxBytes = d.PerDeviceMaxBytes
	}
	if c.PerDeviceMaxMsgs <= 0 {
		c.PerDeviceMaxMsgs = d.PerDeviceMaxMsgs
	}
	if c.GlobalMaxBytes <= 0 {
		c.GlobalMaxBytes = d.GlobalMaxBytes
	}
	if c.TTL <= 0 {
		c.TTL = d.TTL
	}
	if c.SweepInterval <= 0 {
		c.SweepInterval = d.SweepInterval
	}
	return c
}

// entry is one queued frame. frame is owned by the mailbox (copied on
// Enqueue) and is zeroed with clear() before the slice is released.
type entry struct {
	device    [16]byte
	msgID     [16]byte
	frame     []byte
	expiresAt time.Time
	devElem   *list.Element // element of the per-device FIFO list (value: *entry)
	globElem  *list.Element // element of the global insertion-order list
}

// deviceBox is one device's FIFO queue plus a MsgID index for ACKs.
type deviceBox struct {
	queue *list.List // of *entry, FIFO (front = oldest)
	byID  map[[16]byte]*entry
	bytes int
}

// Mailbox is a concurrency-safe RAM-only message buffer. All operations
// are O(1) amortized except Sweep (full scan) and Peek (copies the frames
// it returns).
type Mailbox struct {
	cfg Config
	now func() time.Time

	mu          sync.Mutex
	boxes       map[[16]byte]*deviceBox
	global      *list.List // of *entry, insertion order (front = oldest overall)
	globalBytes int
	globalCount int
	closed      bool
}

// New creates a Mailbox with the real clock.
func New(cfg Config) *Mailbox {
	return NewWithClock(cfg, time.Now)
}

// NewWithClock creates a Mailbox with an injectable clock (tests).
func NewWithClock(cfg Config, now func() time.Time) *Mailbox {
	if now == nil {
		now = time.Now
	}
	return &Mailbox{
		cfg:    cfg.withDefaults(),
		now:    now,
		boxes:  make(map[[16]byte]*deviceBox),
		global: list.New(),
	}
}

// Message is a queued frame handed to the caller by Peek. Frame is a copy
// owned by the caller; the mailbox retains its own copy until ACK/eviction.
type Message struct {
	MsgID [16]byte
	Frame []byte
}

// Enqueue stores a copy of frame for device under msgID. It returns false
// (storing nothing) if the mailbox is closed, if an entry with the same
// device+msgID is already queued (idempotent retry), or if the single
// frame exceeds a byte cap by itself. Per-device and global caps are then
// enforced by evicting oldest-first (wiping evicted frames).
func (m *Mailbox) Enqueue(device, msgID [16]byte, frame []byte) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return false
	}
	if len(frame) > m.cfg.PerDeviceMaxBytes || len(frame) > m.cfg.GlobalMaxBytes {
		return false
	}
	m.expireHeadLocked(m.now())
	box := m.boxLocked(device)
	if _, dup := box.byID[msgID]; dup {
		return false
	}
	cp := make([]byte, len(frame))
	copy(cp, frame)
	e := &entry{
		device:    device,
		msgID:     msgID,
		frame:     cp,
		expiresAt: m.now().Add(m.cfg.TTL),
	}
	e.devElem = box.queue.PushBack(e)
	e.globElem = m.global.PushBack(e)
	box.byID[msgID] = e
	box.bytes += len(cp)
	m.globalBytes += len(cp)
	m.globalCount++

	// Per-device caps: evict this device's oldest entries first.
	for box.bytes > m.cfg.PerDeviceMaxBytes || box.queue.Len() > m.cfg.PerDeviceMaxMsgs {
		front := box.queue.Front()
		if front == nil {
			break
		}
		m.removeLocked(front.Value.(*entry))
	}
	// Global cap: evict the globally oldest entries (any device).
	for m.globalBytes > m.cfg.GlobalMaxBytes {
		front := m.global.Front()
		if front == nil {
			break
		}
		m.removeLocked(front.Value.(*entry))
	}
	return true
}

// Ack removes the queued message for device+msgID, zeroing its frame bytes
// immediately (clear) before releasing them. It reports whether an entry
// was present. Unknown/duplicate ACKs are harmless no-ops.
func (m *Mailbox) Ack(device, msgID [16]byte) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	box, ok := m.boxes[device]
	if !ok {
		return false
	}
	e, ok := box.byID[msgID]
	if !ok {
		return false
	}
	m.removeLocked(e)
	return true
}

// Peek returns copies of the device's queued frames in FIFO order without
// removing them. Entries leave the mailbox only via Ack, eviction, TTL,
// or Close. Expired entries for this device are dropped first — scanning
// the whole device queue rather than only the head prefix, because a
// backwards clock jump can make a later entry expire before an earlier
// one (expiry times are otherwise monotonic in insertion order).
func (m *Mailbox) Peek(device [16]byte) []Message {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	if box, ok := m.boxes[device]; ok {
		for el := box.queue.Front(); el != nil; {
			next := el.Next()
			e := el.Value.(*entry)
			if !now.Before(e.expiresAt) {
				m.removeLocked(e)
			}
			el = next
		}
	}
	box, ok := m.boxes[device]
	if !ok || box.queue.Len() == 0 {
		return nil
	}
	out := make([]Message, 0, box.queue.Len())
	for el := box.queue.Front(); el != nil; el = el.Next() {
		e := el.Value.(*entry)
		cp := make([]byte, len(e.frame))
		copy(cp, e.frame)
		out = append(out, Message{MsgID: e.msgID, Frame: cp})
	}
	return out
}

// Len returns the number of queued messages for device.
func (m *Mailbox) Len(device [16]byte) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	if box, ok := m.boxes[device]; ok {
		return box.queue.Len()
	}
	return 0
}

// Bytes returns the total queued frame bytes for device.
func (m *Mailbox) Bytes(device [16]byte) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	if box, ok := m.boxes[device]; ok {
		return box.bytes
	}
	return 0
}

// GlobalBytes returns the total queued frame bytes across all devices.
func (m *Mailbox) GlobalBytes() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.globalBytes
}

// Sweep removes every expired entry (wiping frames). Called periodically
// by the background sweeper and directly by tests.
func (m *Mailbox) Sweep() {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	for el := m.global.Front(); el != nil; {
		next := el.Next()
		e := el.Value.(*entry)
		if !now.Before(e.expiresAt) {
			m.removeLocked(e)
		}
		el = next
	}
}

// StartSweeper runs Sweep on the configured interval until ctx is done.
func (m *Mailbox) StartSweeper(ctx context.Context) {
	ticker := time.NewTicker(m.cfg.SweepInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			m.Sweep()
		}
	}
}

// Close wipes every queued frame and rejects further enqueues. It is the
// graceful-shutdown zeroing required by AGENTS.md §1.1/§4.
func (m *Mailbox) Close() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return
	}
	m.closed = true
	for el := m.global.Front(); el != nil; el = el.Next() {
		clear(el.Value.(*entry).frame)
	}
	m.boxes = make(map[[16]byte]*deviceBox)
	m.global = list.New()
	m.globalBytes = 0
	m.globalCount = 0
}

func (m *Mailbox) boxLocked(device [16]byte) *deviceBox {
	box, ok := m.boxes[device]
	if !ok {
		box = &deviceBox{queue: list.New(), byID: make(map[[16]byte]*entry)}
		m.boxes[device] = box
	}
	return box
}

// expireHeadLocked drops expired entries from the global head. Expiry
// times are monotonic in insertion order (fixed TTL), so expired entries
// form a prefix of the global list.
func (m *Mailbox) expireHeadLocked(now time.Time) {
	for {
		front := m.global.Front()
		if front == nil {
			return
		}
		e := front.Value.(*entry)
		if now.Before(e.expiresAt) {
			return
		}
		m.removeLocked(e)
	}
}

// removeLocked unlinks e from both lists and its device index, zeroes its
// frame bytes, and adjusts accounting. Caller must hold m.mu.
func (m *Mailbox) removeLocked(e *entry) {
	box := m.boxes[e.device]
	if box != nil {
		box.queue.Remove(e.devElem)
		delete(box.byID, e.msgID)
		box.bytes -= len(e.frame)
		if box.bytes < 0 {
			box.bytes = 0
		}
		if box.queue.Len() == 0 {
			delete(m.boxes, e.device)
		}
	}
	m.global.Remove(e.globElem)
	m.globalBytes -= len(e.frame)
	if m.globalBytes < 0 {
		m.globalBytes = 0
	}
	m.globalCount--
	clear(e.frame)
	e.frame = nil
	e.devElem = nil
	e.globElem = nil
}
