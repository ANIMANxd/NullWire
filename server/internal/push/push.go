// Package push implements the NullWire VAPID Web Push dispatcher
// (Prompt 08; PROTOCOL.md §4.10):
//
//   - subscriptions are stored strictly in RAM (DeviceID -> subscription),
//     never on disk; a relay restart forgets them all and clients
//     re-register over PUSH_REGISTER on every WebSocket authentication
//   - wake-ups are metadata-free by construction: the payload is always the
//     fixed generic JSON {"t":"wake"} — no sender, chat, or device IDs and
//     no message content ever leave in a push
//   - sends are debounced per device (default: at most one wake per 15
//     seconds while offline) so a burst of offline messages costs one
//     push-service request and one radio wake-up
//   - a push service answering 404/410 (subscription gone) removes the
//     stored subscription immediately
//
// Privacy/logging: this package logs NOTHING identifying. Endpoints, keys
// and DeviceIDs are never passed to a logger (push errors can embed the
// endpoint URL, so errors are never logged verbatim either); the only lines
// possible are fixed coarse strings.
package push

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	webpush "github.com/SherClockHolmes/webpush-go"

	"nullwire/server/internal/protocol"
)

// WakePayload is the one and only push payload (Prompt 08): fixed, generic,
// and metadata-free. The service worker ignores its contents and always
// displays the same visible notification.
const WakePayload = `{"t":"wake"}`

// Defaults.
const (
	DefaultCooldown   = 15 * time.Second
	DefaultTTLSeconds = 86_400 // 24h: push services retain an undelivered wake at most a day
	sendTimeout       = 10 * time.Second
	wakeTopic         = "nullwire-wake" // collapse pending wakes push-side as well
)

// Subscription is one device's Web Push subscription, kept only in RAM.
type Subscription struct {
	Endpoint string
	P256dh   [protocol.SizeP256dh]byte
	Auth     [protocol.SizePushAuth]byte
}

// Sender delivers one payload to one subscription. It returns the push
// service HTTP status (0 when no response was received) and an error for
// transport failures. The production implementation wraps webpush-go; tests
// inject fakes or point the endpoint at a mock push server.
type Sender interface {
	Send(ctx context.Context, sub Subscription, payload []byte) (status int, err error)
}

// Config configures a Dispatcher. With no Sender injected, a real
// webpush-go sender is built when PublicKey, PrivateKey and Subject are all
// set and the keys decode to the correct lengths; otherwise the dispatcher
// is disabled (Enabled() == false) and Register/Wake are no-ops.
type Config struct {
	PublicKey  string // NULLWIRE_VAPID_PUBLIC_KEY (base64url, 65-byte point)
	PrivateKey string // NULLWIRE_VAPID_PRIVATE_KEY (base64url, 32-byte scalar)
	Subject    string // NULLWIRE_VAPID_SUBJECT (mailto: address or https URL)
	Cooldown   time.Duration
	TTLSeconds int
	HTTPClient webpush.HTTPClient // nil = http.Client with sendTimeout
	Logger     *log.Logger        // nil = discard; only fixed coarse strings are logged
	Sender     Sender             // tests / embeddings; nil = webpush-go
	Now        func() time.Time   // nil = time.Now (tests inject a fake clock)
}

// GenerateVAPIDKeys mints a fresh VAPID key pair for the operator to place
// in NULLWIRE_VAPID_PUBLIC_KEY / NULLWIRE_VAPID_PRIVATE_KEY (see the
// `vapid-gen` CLI subcommand). Keys are returned once, to stdout only;
// the server itself never persists them.
func GenerateVAPIDKeys() (publicKey, privateKey string, err error) {
	// webpush-go returns (private, public); map deliberately.
	priv, pub, err := webpush.GenerateVAPIDKeys()
	if err != nil {
		return "", "", err
	}
	return pub, priv, nil
}

// Dispatcher is the RAM-only subscription registry + debounced sender.
type Dispatcher struct {
	cfg    Config
	sender Sender
	now    func() time.Time
	logger *log.Logger
	ttl    int
	cool   time.Duration

	mu       sync.Mutex
	subs     map[[16]byte]Subscription
	lastSent map[[16]byte]time.Time
}

// New builds a Dispatcher from cfg (see Config for the enabled rules).
func New(cfg Config) *Dispatcher {
	logger := cfg.Logger
	if logger == nil {
		logger = log.New(io.Discard, "", 0)
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	cool := cfg.Cooldown
	if cool <= 0 {
		cool = DefaultCooldown
	}
	ttl := cfg.TTLSeconds
	if ttl <= 0 {
		ttl = DefaultTTLSeconds
	}
	d := &Dispatcher{
		cfg: cfg, now: now, logger: logger, ttl: ttl, cool: cool,
		subs: make(map[[16]byte]Subscription), lastSent: make(map[[16]byte]time.Time),
	}
	if cfg.Sender != nil {
		d.sender = cfg.Sender
		return d
	}
	switch {
	case cfg.PublicKey == "" && cfg.PrivateKey == "" && cfg.Subject == "":
		// Push not configured: silently disabled (the $0 default relay
		// still works; clients just never get woken while offline).
	case cfg.PublicKey == "" || cfg.PrivateKey == "" || cfg.Subject == "":
		logger.Printf("nullwire-relay: push disabled (incomplete VAPID configuration)")
	default:
		if err := validateVAPIDKeys(cfg.PublicKey, cfg.PrivateKey); err != nil {
			logger.Printf("nullwire-relay: push disabled (invalid VAPID configuration)")
			break
		}
		d.sender = &webpushSender{
			publicKey:  cfg.PublicKey,
			privateKey: cfg.PrivateKey,
			subject:    normalizeSubject(cfg.Subject),
			ttl:        ttl,
			client:     cfg.HTTPClient,
		}
	}
	return d
}

// Enabled reports whether this dispatcher can actually send pushes.
func (d *Dispatcher) Enabled() bool { return d != nil && d.sender != nil }

// PublicKey returns the configured VAPID public key for the public
// /api/push-config endpoint. It is public by design (browsers need it to
// subscribe); the private key and subject are never exposed. Returns ""
// when push is disabled.
func (d *Dispatcher) PublicKey() string {
	if !d.Enabled() {
		return ""
	}
	return d.cfg.PublicKey
}

// Register stores (replacing any previous) the subscription for an
// authenticated device. It is RAM-only and is the target of every
// PUSH_REGISTER frame; clients re-send it on every WS auth because a
// relay restart forgets everything. A fresh registration starts a new
// online session, so it clears the debounce timestamp: the next offline
// episode may wake immediately (debounce still bounds bursts *within* an
// offline episode to one wake per cooldown).
func (d *Dispatcher) Register(deviceID [16]byte, p protocol.PushRegisterPayload) {
	d.RegisterSubscription(deviceID, Subscription{Endpoint: p.Endpoint, P256dh: p.P256dh, Auth: p.Auth})
}

// RegisterSubscription is Register for an already-decoded Subscription.
func (d *Dispatcher) RegisterSubscription(deviceID [16]byte, sub Subscription) {
	if d == nil || !d.Enabled() {
		return
	}
	if deviceID == protocol.ZeroDeviceID || !validSubscription(sub) {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.subs[deviceID] = sub
	delete(d.lastSent, deviceID)
}

// Unregister forgets a device's subscription (and its key material).
func (d *Dispatcher) Unregister(deviceID [16]byte) {
	if d == nil {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if sub, ok := d.subs[deviceID]; ok {
		clear(sub.P256dh[:])
		clear(sub.Auth[:])
		sub.Endpoint = ""
		d.subs[deviceID] = sub
	}
	delete(d.subs, deviceID)
	delete(d.lastSent, deviceID)
}

// HasSubscription reports whether a device currently has a stored
// subscription. It reveals nothing about the subscription itself.
func (d *Dispatcher) HasSubscription(deviceID [16]byte) bool {
	if d == nil {
		return false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	_, ok := d.subs[deviceID]
	return ok
}

// Len returns the number of stored subscriptions (RAM map size only).
func (d *Dispatcher) Len() int {
	if d == nil {
		return 0
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.subs)
}

// Close wipes all subscriptions and debounce state (relay shutdown).
func (d *Dispatcher) Close() {
	if d == nil {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	for id, sub := range d.subs {
		clear(sub.P256dh[:])
		clear(sub.Auth[:])
		sub.Endpoint = ""
		d.subs[id] = sub
	}
	d.subs = make(map[[16]byte]Subscription)
	d.lastSent = make(map[[16]byte]time.Time)
}

// Wake asks for a metadata-free wake-up for a device that just had a
// message queued offline. It is non-blocking (the send runs on its own
// goroutine with a timeout) and debounced: if a wake was already sent for
// this device within the cooldown, this is a no-op. Callers (the relay's
// offline path) must only call Wake for disconnected devices.
func (d *Dispatcher) Wake(deviceID [16]byte) {
	sub, ok := d.reserve(deviceID)
	if !ok {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), sendTimeout)
		defer cancel()
		d.dispatch(ctx, deviceID, sub)
	}()
}

// reserve atomically claims the debounce slot for deviceID and returns the
// subscription snapshot to send to. Claiming before sending is what makes
// concurrent Wake calls collapse into a single push.
func (d *Dispatcher) reserve(deviceID [16]byte) (Subscription, bool) {
	if d == nil || !d.Enabled() || deviceID == protocol.ZeroDeviceID {
		return Subscription{}, false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	sub, ok := d.subs[deviceID]
	if !ok {
		return Subscription{}, false
	}
	now := d.now()
	if last, seen := d.lastSent[deviceID]; seen && now.Sub(last) < d.cool {
		return Subscription{}, false
	}
	d.lastSent[deviceID] = now
	return sub, true
}

// wakeNow is the synchronous reserve+dispatch path (tests).
func (d *Dispatcher) wakeNow(ctx context.Context, deviceID [16]byte) bool {
	sub, ok := d.reserve(deviceID)
	if !ok {
		return false
	}
	d.dispatch(ctx, deviceID, sub)
	return true
}

// dispatch performs one send of the fixed WakePayload and applies the
// 404/410 cleanup rule. No identifier is ever logged here.
func (d *Dispatcher) dispatch(ctx context.Context, deviceID [16]byte, sub Subscription) {
	status, err := d.sender.Send(ctx, sub, []byte(WakePayload))
	if status == http.StatusNotFound || status == http.StatusGone {
		d.removeIfCurrent(deviceID, sub)
		return
	}
	if err != nil || status >= 400 {
		// Deliberately no error/status detail beyond the fixed string:
		// transport errors can embed the endpoint URL.
		d.logger.Printf("nullwire-relay: push dispatch failed")
	}
}

// removeIfCurrent deletes the subscription only if it is still the same
// one that was sent to (a re-registration during the send wins).
func (d *Dispatcher) removeIfCurrent(deviceID [16]byte, sent Subscription) {
	d.mu.Lock()
	defer d.mu.Unlock()
	cur, ok := d.subs[deviceID]
	if !ok || cur.Endpoint != sent.Endpoint || cur.P256dh != sent.P256dh || cur.Auth != sent.Auth {
		return
	}
	clear(cur.P256dh[:])
	clear(cur.Auth[:])
	delete(d.subs, deviceID)
	delete(d.lastSent, deviceID)
}

func validSubscription(sub Subscription) bool {
	if len(sub.Endpoint) == 0 || len(sub.Endpoint) > protocol.MaxPushEndpointLen {
		return false
	}
	if !utf8.ValidString(sub.Endpoint) {
		return false
	}
	return sub.P256dh[0] == 0x04
}

func validateVAPIDKeys(publicKey, privateKey string) error {
	pub, err := decodeBase64URL(publicKey)
	if err != nil || len(pub) != protocol.SizeP256dh || pub[0] != 0x04 {
		return errors.New("push: invalid VAPID public key")
	}
	priv, err := decodeBase64URL(privateKey)
	if err != nil || len(priv) != 32 {
		return errors.New("push: invalid VAPID private key")
	}
	return nil
}

func decodeBase64URL(s string) ([]byte, error) {
	if b, err := base64.RawURLEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	if b, err := base64.URLEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.StdEncoding.DecodeString(s)
}

// normalizeSubject converts an operator subject ("mailto:a@b.c", a bare
// address, or an https URL) into the form webpush-go expects: it prefixes
// "mailto:" to anything not starting with "https:", so strip one leading
// "mailto:" here instead of letting it produce "mailto:mailto:...".
func normalizeSubject(subject string) string {
	return strings.TrimPrefix(strings.TrimSpace(subject), "mailto:")
}

// --- production sender (webpush-go) ---------------------------------------

type webpushSender struct {
	publicKey  string
	privateKey string
	subject    string
	ttl        int
	client     webpush.HTTPClient
}

func (s *webpushSender) Send(ctx context.Context, sub Subscription, payload []byte) (int, error) {
	client := s.client
	if client == nil {
		client = &http.Client{Timeout: sendTimeout}
	}
	resp, err := webpush.SendNotificationWithContext(ctx, payload, &webpush.Subscription{
		Endpoint: sub.Endpoint,
		Keys: webpush.Keys{
			P256dh: base64.RawURLEncoding.EncodeToString(sub.P256dh[:]),
			Auth:   base64.RawURLEncoding.EncodeToString(sub.Auth[:]),
		},
	}, &webpush.Options{
		HTTPClient:      client,
		Subscriber:      s.subject,
		VAPIDPublicKey:  s.publicKey,
		VAPIDPrivateKey: s.privateKey,
		TTL:             s.ttl,
		Topic:           wakeTopic,
		Urgency:         webpush.UrgencyHigh,
	})
	if resp != nil {
		status := resp.StatusCode
		if resp.Body != nil {
			// Drain a bounded amount so the connection can be reused;
			// contents are never inspected or logged.
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
		}
		return status, err
	}
	return 0, err
}
