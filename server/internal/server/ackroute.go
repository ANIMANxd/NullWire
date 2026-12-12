package server

import "sync"

// ackRouteCache is a bounded in-memory MsgID → sender-device map that lets
// the relay forward a recipient's MSG_ACK back to the original sender
// (queued → sent → delivered transitions on the sending client). Entries
// are RAM-only metadata (ids, never payloads), removed on ACK, and the
// oldest entries are evicted past the cap so the cache cannot grow
// unboundedly. Online-delivered and mailbox-queued messages both record a
// route at MSG_SEND time.
type ackRouteCache struct {
	mu        sync.Mutex
	byMsg     map[[16]byte][16]byte
	order     [][16]byte
	maxRoutes int
}

const defaultMaxAckRoutes = 4096

func newAckRouteCache(maxRoutes int) *ackRouteCache {
	if maxRoutes <= 0 {
		maxRoutes = defaultMaxAckRoutes
	}
	return &ackRouteCache{byMsg: make(map[[16]byte][16]byte), maxRoutes: maxRoutes}
}

// remember records the sender for a message id (idempotent per id).
func (c *ackRouteCache) remember(msgID, sender [16]byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.byMsg[msgID]; ok {
		return
	}
	c.byMsg[msgID] = sender
	c.order = append(c.order, msgID)
	for len(c.byMsg) > c.maxRoutes {
		oldest := c.order[0]
		c.order = c.order[1:]
		delete(c.byMsg, oldest)
	}
}

// lookupAndForget returns and removes the recorded sender for msgID.
func (c *ackRouteCache) lookupAndForget(msgID [16]byte) ([16]byte, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	sender, ok := c.byMsg[msgID]
	if ok {
		delete(c.byMsg, msgID)
	}
	return sender, ok
}
