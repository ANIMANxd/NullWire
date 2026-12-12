// Package server implements the NullWire relay's HTTP/WebSocket surface
// (AGENTS.md §1, §4):
//
//   - GET /healthz → exactly {"ok":true} (no counts, stats, or metadata)
//   - /ws → binary WebSocket endpoint with a strict frame read limit,
//     a 3-second pre-auth deadline, per-IP handshake rate limiting, and a
//     per-connection frame token bucket; connections must complete the
//     Ed25519 challenge-response handshake before any other frame is
//     accepted, and unauthenticated sockets are dropped at the deadline
//   - optional static SPA serving (--static-dir) with index.html fallback
//
// Zero-disk / zero-log invariants: this package never writes files (the
// static dir is read-only) and never logs IPs, keys, device IDs, or
// payloads. The HTTP server's error log is discarded and the only log
// lines are coarse operational ones (startup/auth-rejected/shutdown)
// without identifiers. There is no access-log middleware.
package server

import (
	"context"
	cryptorand "crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"

	"nullwire/server/internal/auth"
	"nullwire/server/internal/hub"
	"nullwire/server/internal/mailbox"
	"nullwire/server/internal/protocol"
	"nullwire/server/internal/push"
	"nullwire/server/internal/turn"
)

// Defaults (AGENTS.md §4).
const (
	DefaultAuthTimeout       = 3 * time.Second
	DefaultHandshakeBurst    = 5 // per minute per IP
	DefaultFrameRatePerSec   = 30
	DefaultFrameBurst        = 60
	DefaultOutboundQueueSize = 64
	DefaultAddr              = "127.0.0.1:8080"
	shutdownTimeout          = 5 * time.Second
)

// Config configures a Server. Zero values fall back to the defaults above
// (mailbox sub-limits go through mailbox.Config defaults).
type Config struct {
	Addr      string // listen address for Run
	StaticDir string // optional SPA directory (read-only); empty disables

	AuthTimeout       time.Duration
	HandshakeBurst    int      // handshake tokens per IP (refills at burst/minute)
	FrameRatePerSec   int      // sustained frames/sec per connection
	FrameBurst        int      // frame burst per connection
	OutboundQueueSize int      // frames buffered per connection
	AllowedOrigins    []string // websocket OriginPatterns (empty = same-host default)
	TrustProxy        bool     // honour X-Forwarded-For for per-IP limiting (trusted proxies only)
	Mailbox           mailbox.Config
	// TurnProvider supplies ICE servers for RTC_CONFIG replies. Nil means
	// STUN-only defaults (free public STUN, no TURN credentials).
	TurnProvider turn.Provider
	// Push is the RAM-only VAPID wake dispatcher (Prompt 08). Nil (or a
	// disabled dispatcher) means PUSH_REGISTER frames are validated and
	// dropped, and offline queueing sends no wake-ups.
	Push   *push.Dispatcher
	Logger *log.Logger // nil = discard
}

// Server is the relay HTTP/WebSocket server. Construct with New; serve
// either via Handler (e.g. httptest) or Run (binds cfg.Addr, graceful
// shutdown, wipes the mailbox before returning).
type Server struct {
	cfg       Config
	verifier  *auth.Verifier
	registry  *hub.Registry
	prekeys   *hub.PreKeyStore
	mailbox   *mailbox.Mailbox
	turns     turn.Provider
	push      *push.Dispatcher
	ackRoutes *ackRouteCache
	mux       *http.ServeMux
	logger    *log.Logger
	handshake *ipHandshakeLimiter
	now       func() time.Time

	mu        sync.Mutex
	boundAddr string
}

// New creates a Server. Nil dependencies are replaced with safe defaults
// (empty allowlist verifier, fresh registry/prekey store, default-config
// mailbox) so a minimally-constructed server denies all auth rather than
// panicking.
func New(cfg Config, verifier *auth.Verifier, registry *hub.Registry, prekeys *hub.PreKeyStore, mb *mailbox.Mailbox) *Server {
	cfg = normalizeConfig(cfg)
	if verifier == nil {
		verifier = auth.NewVerifier(auth.NewAllowlist(), nil)
	}
	if registry == nil {
		registry = hub.NewRegistry()
	}
	if prekeys == nil {
		prekeys = hub.NewPreKeyStore()
	}
	if mb == nil {
		mb = mailbox.New(cfg.Mailbox)
	}
	logger := cfg.Logger
	if logger == nil {
		logger = log.New(io.Discard, "", 0)
	}
	turnProvider := cfg.TurnProvider
	if turnProvider == nil {
		turnProvider = turn.NewSTUNOnlyProvider()
	}
	s := &Server{
		cfg:       cfg,
		verifier:  verifier,
		registry:  registry,
		prekeys:   prekeys,
		mailbox:   mb,
		turns:     turnProvider,
		push:      cfg.Push,
		ackRoutes: newAckRouteCache(defaultMaxAckRoutes),
		logger:    logger,
		now:       time.Now,
	}
	s.handshake = newIPHandshakeLimiter(cfg.HandshakeBurst, float64(cfg.HandshakeBurst)/60.0, s.now)
	s.mux = http.NewServeMux()
	s.mux.HandleFunc("/healthz", s.handleHealthz)
	s.mux.HandleFunc("/api/push-config", s.handlePushConfig)
	s.mux.HandleFunc("/ws", s.handleWSHTTP)
	if cfg.StaticDir != "" {
		s.mux.Handle("/", s.staticHandler())
	}
	return s
}

func normalizeConfig(cfg Config) Config {
	if cfg.Addr == "" {
		cfg.Addr = DefaultAddr
	}
	if cfg.AuthTimeout <= 0 {
		cfg.AuthTimeout = DefaultAuthTimeout
	}
	if cfg.HandshakeBurst <= 0 {
		cfg.HandshakeBurst = DefaultHandshakeBurst
	}
	if cfg.FrameRatePerSec <= 0 {
		cfg.FrameRatePerSec = DefaultFrameRatePerSec
	}
	if cfg.FrameBurst <= 0 {
		cfg.FrameBurst = DefaultFrameBurst
	}
	if cfg.OutboundQueueSize <= 0 {
		cfg.OutboundQueueSize = DefaultOutboundQueueSize
	}
	// Mirror mailbox defaults here so AUTH_OK advertises the same caps
	// the mailbox enforces (mailbox.New applies the same fallbacks).
	if cfg.Mailbox.PerDeviceMaxBytes <= 0 {
		cfg.Mailbox.PerDeviceMaxBytes = mailbox.DefaultPerDeviceMaxBytes
	}
	if cfg.Mailbox.PerDeviceMaxMsgs <= 0 {
		cfg.Mailbox.PerDeviceMaxMsgs = mailbox.DefaultPerDeviceMaxMsgs
	}
	if cfg.Mailbox.GlobalMaxBytes <= 0 {
		cfg.Mailbox.GlobalMaxBytes = mailbox.DefaultGlobalMaxBytes
	}
	if cfg.Mailbox.TTL <= 0 {
		cfg.Mailbox.TTL = mailbox.DefaultTTL
	}
	if cfg.Mailbox.SweepInterval <= 0 {
		cfg.Mailbox.SweepInterval = mailbox.DefaultSweepInterval
	}
	return cfg
}

// Handler returns the server's HTTP handler (for httptest or embedding in
// an outer http.Server). Note the mailbox sweeper and shutdown wiping are
// managed by Run, not by Handler.
func (s *Server) Handler() http.Handler { return s.mux }

// BoundAddr returns the address the listener bound in Run ("" before Run).
// It lets tests and operators learn an ephemeral port without logging.
func (s *Server) BoundAddr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.boundAddr
}

// Run binds cfg.Addr, serves until ctx is cancelled, then shuts down
// gracefully and zeroes the RAM mailbox before returning.
func (s *Server) Run(ctx context.Context) error {
	ln, err := net.Listen("tcp", s.cfg.Addr)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.boundAddr = ln.Addr().String()
	s.mu.Unlock()

	// Embedded TURN (when configured) lives/dies with the relay process.
	if starter, ok := s.turns.(turn.Starter); ok {
		if err := starter.Start(ctx); err != nil {
			s.logger.Printf("nullwire-relay: embedded TURN unavailable")
		} else {
			defer func() { _ = starter.Close() }()
		}
	}

	sweepCtx, stopSweep := context.WithCancel(ctx)
	defer stopSweep()
	go s.mailbox.StartSweeper(sweepCtx)
	// Zero the mailbox on every exit path (graceful shutdown included).
	defer s.mailbox.Close()
	if s.push != nil {
		defer s.push.Close() // wipe RAM subscriptions on every exit too
	}

	srv := &http.Server{
		Handler:  s.mux,
		ErrorLog: log.New(io.Discard, "", 0), // never log addrs/keys/payloads
		// Bound slow-loris header reads. This covers reading the request
		// headers (including the WS upgrade request) only; established
		// WebSocket connections are hijacked and unaffected.
		ReadHeaderTimeout: 10 * time.Second,
	}
	serveErr := make(chan error, 1)
	go func() { serveErr <- srv.Serve(ln) }()
	s.logger.Printf("nullwire-relay started (zero-disk mode)")
	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		_ = srv.Shutdown(shutdownCtx)
		cancel()
		err := <-serveErr
		s.logger.Printf("nullwire-relay shutdown complete")
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case err := <-serveErr:
		return err
	}
}

// handlePushConfig serves GET /api/push-config (Bug 5): whether push is
// enabled plus the PUBLIC VAPID key only, so clients can subscribe with
// the relay's current key instead of relying on a build-time env var.
// Zero secrets/metadata: no private key, subject, endpoints, or counts.
func (s *Server) handlePushConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
		return
	}
	enabled := s.push.Enabled()
	body, err := json.Marshal(struct {
		Enabled        bool   `json:"enabled"`
		VapidPublicKey string `json:"vapidPublicKey"`
	}{Enabled: enabled, VapidPublicKey: s.push.PublicKey()})
	if err != nil {
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	// Exactly this body: no counts, stats, version, or metadata.
	_, _ = w.Write([]byte(`{"ok":true}`))
}

// staticHandler serves cfg.StaticDir read-only with SPA fallback: existing
// files are served as-is, extensionless paths fall back to index.html,
// and missing asset-like paths (with an extension) 404.
func (s *Server) staticHandler() http.Handler {
	fsys := os.DirFS(s.cfg.StaticDir)
	fileServer := http.FileServerFS(fsys)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
			return
		}
		clean := path.Clean("/" + r.URL.Path)
		name := strings.TrimPrefix(clean, "/")
		if name != "" {
			if f, err := fsys.Open(name); err == nil {
				_ = f.Close()
				if path.Ext(clean) == ".webmanifest" {
					// Go's mime table sniffs this as text/plain; browsers
					// require the manifest MIME type for installability.
					w.Header().Set("Content-Type", "application/manifest+json")
				}
				fileServer.ServeHTTP(w, r)
				return
			}
		}
		if path.Ext(clean) != "" {
			http.NotFound(w, r)
			return
		}
		// SPA fallback: serve index.html for client-side routes. Serving
		// "/" (not "/index.html") avoids net/http's canonical redirect of
		// .../index.html → ./ which would loop back through here.
		r2 := r.Clone(r.Context())
		r2.URL.Path = "/"
		fileServer.ServeHTTP(w, r2)
	})
}

// clientIP extracts the rate-limiting identity for a request. With
// TrustProxy disabled (default) this is the TCP peer — behind a tunnel
// that terminates on the same host every client would share the proxy's
// address, so deployments behind a trusted proxy/tunnel should enable
// TrustProxy and let it supply X-Forwarded-For.
func (s *Server) clientIP(r *http.Request) string {
	if s.cfg.TrustProxy {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			first := strings.TrimSpace(strings.SplitN(xff, ",", 2)[0])
			if first != "" {
				return first
			}
		}
	}
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return host
	}
	return r.RemoteAddr
}

func (s *Server) handleWSHTTP(w http.ResponseWriter, r *http.Request) {
	if !s.handshake.Allow(s.clientIP(r)) {
		// No identifiers are logged; the status alone tells the client.
		http.Error(w, http.StatusText(http.StatusTooManyRequests), http.StatusTooManyRequests)
		return
	}
	c, err := websocket.Accept(w, r, &websocket.AcceptOptions{OriginPatterns: s.cfg.AllowedOrigins})
	if err != nil {
		return
	}
	s.handleWS(c)
}

// --- shared small helpers -------------------------------------------------

func (s *Server) nowMs() uint64 {
	return uint64(s.now().UnixMilli())
}

func randomMsgID() [16]byte {
	var id [16]byte
	if _, err := cryptorand.Read(id[:]); err != nil {
		// crypto/rand failure is catastrophic; a zero correlation ID is
		// still a well-formed frame and the connection handshake will
		// simply proceed/fail on its other checks.
		return id
	}
	return id
}

// Error codes (docs/PROTOCOL.md §4.12 registry).
const (
	errCodeUnauthorized   uint16 = 0x0001
	errCodeAuthRequired   uint16 = 0x0002
	errCodeMalformedFrame uint16 = 0x0003
	errCodeFrameTooLarge  uint16 = 0x0004
	errCodeRateLimited    uint16 = 0x0005
	errCodeUnknownDevice  uint16 = 0x0006
	errCodeInternal       uint16 = 0x0007
)

// errorFrameBytes builds an encoded ERROR frame. echoMsgID correlates the
// error with the offending frame when known (zero = fresh random ID).
// Reasons are fixed short ASCII strings carrying no identifiers.
func (s *Server) errorFrameBytes(code uint16, reason string, echoMsgID [16]byte) []byte {
	payload, err := protocol.AppendErrorPayload(nil, protocol.ErrorPayload{Code: code, Reason: reason})
	if err != nil {
		payload, _ = protocol.AppendErrorPayload(nil, protocol.ErrorPayload{Code: errCodeInternal, Reason: "internal error"})
	}
	msgID := echoMsgID
	if msgID == protocol.ZeroDeviceID {
		msgID = randomMsgID()
	}
	f := &protocol.Frame{
		Version:        protocol.Version1,
		Type:           protocol.FrameTypeError,
		MsgID:          msgID,
		TargetDeviceID: protocol.ZeroDeviceID,
		TimestampMs:    s.nowMs(),
		Payload:        payload,
	}
	enc, err := protocol.EncodeFrame(f)
	if err != nil {
		return nil
	}
	return enc
}
