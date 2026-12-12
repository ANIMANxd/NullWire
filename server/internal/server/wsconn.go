package server

import (
	"context"
	"sync"
	"time"

	"github.com/coder/websocket"

	"nullwire/server/internal/hub"
)

// wsConn is the server-side endpoint for one authenticated WebSocket
// connection. It implements hub.Connection: Send enqueues encoded frames
// onto a bounded outbound channel drained by a single write pump (the
// websocket library allows only one concurrent writer, so the pump is the
// sole writer after authentication). A slow consumer fills the queue,
// Send reports failure, and the connection is closed rather than blocking
// delivery to other peers. DeviceID is immutable after construction.
type wsConn struct {
	ws       *websocket.Conn
	deviceID [16]byte
	out      chan []byte
	done     chan struct{}
	ctx      context.Context
	cancel   context.CancelFunc

	// mu serialises the closed check with the non-blocking enqueue so a
	// frame accepted by Send is guaranteed to be seen (and drained) by
	// the pump even if Close races with Send.
	mu     sync.Mutex
	closed bool
}

var _ hub.Connection = (*wsConn)(nil)

func newWSConn(ws *websocket.Conn, deviceID [16]byte, queueSize int) *wsConn {
	if queueSize < 1 {
		queueSize = 1
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &wsConn{
		ws:       ws,
		deviceID: deviceID,
		out:      make(chan []byte, queueSize),
		done:     make(chan struct{}),
		ctx:      ctx,
		cancel:   cancel,
	}
}

// DeviceID returns the authenticated device ID for this connection.
func (c *wsConn) DeviceID() [16]byte { return c.deviceID }

// Send enqueues frameBytes for the write pump without blocking. It takes
// ownership of the slice on success. It returns false if the connection
// is closing/closed or the outbound queue is full (in which case the
// connection is closed: the peer is too slow to be worth buffering for).
func (c *wsConn) Send(frameBytes []byte) bool {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return false
	}
	select {
	case c.out <- frameBytes:
		c.mu.Unlock()
		return true
	default:
		c.mu.Unlock()
		c.Close()
		return false
	}
}

// Close idempotently signals shutdown: the read context is cancelled and
// the pump drains any already-queued frames (bounded by a short timeout)
// before closing the WebSocket cleanly.
func (c *wsConn) Close() {
	c.mu.Lock()
	already := c.closed
	if !already {
		c.closed = true
		close(c.done)
	}
	c.mu.Unlock()
	c.cancel()
}

// pump is the sole writer after authentication. It exits after draining
// queued frames on Close, or immediately (CloseNow) on write failure.
// Writes deliberately do NOT use c.ctx: Close cancels that context to
// unblock the reader, and doing so must not abort frames the pump is in
// the middle of writing (e.g. a final ERROR frame). Each write gets its
// own bounded timeout context instead.
func (c *wsConn) pump() {
	for {
		select {
		case frameBytes := <-c.out:
			if err := c.writeFrame(frameBytes); err != nil {
				clear(frameBytes)
				c.discardQueued()
				c.Close()
				_ = c.ws.CloseNow()
				return
			}
		case <-c.done:
			c.drainAndClose()
			return
		}
	}
}

func (c *wsConn) writeFrame(frameBytes []byte) error {
	// Generous per-write bound: a max-size 2.2 MB frame on a slow mobile
	// link (hundreds of kbit/s) legitimately needs tens of seconds; the
	// timeout exists only to reap writes to dead peers eventually.
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	return c.ws.Write(ctx, websocket.MessageBinary, frameBytes)
}

// discardQueued zeroes and drops any frames still queued when the pump
// exits abnormally (write failure), matching the mailbox wipe discipline
// for ciphertext buffers that will never be delivered.
func (c *wsConn) discardQueued() {
	for {
		select {
		case frameBytes := <-c.out:
			clear(frameBytes)
		default:
			return
		}
	}
}

func (c *wsConn) drainAndClose() {
	for {
		select {
		case frameBytes := <-c.out:
			if err := c.writeFrame(frameBytes); err != nil {
				clear(frameBytes)
				c.discardQueued()
				_ = c.ws.CloseNow()
				return
			}
		default:
			_ = c.ws.Close(websocket.StatusNormalClosure, "")
			return
		}
	}
}
