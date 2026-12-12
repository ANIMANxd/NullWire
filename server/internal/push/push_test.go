package push

import (
	"bytes"
	"context"
	"crypto/ecdh"
	cryptorand "crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"nullwire/server/internal/protocol"
)

const canaryEndpoint = "https://push.example.test/sub/CANARY-ENDPOINT-99182"

func deviceID(b byte) [16]byte {
	var id [16]byte
	for i := range id {
		id[i] = b
	}
	return id
}

func makeSubscription(endpoint string) Subscription {
	sub := Subscription{Endpoint: endpoint, Auth: [16]byte{1, 2, 3, 4}}
	sub.P256dh[0] = 0x04
	for i := 1; i < len(sub.P256dh); i++ {
		sub.P256dh[i] = byte(i)
	}
	return sub
}

func protocolPayload(sub Subscription) protocol.PushRegisterPayload {
	return protocol.PushRegisterPayload{Endpoint: sub.Endpoint, P256dh: sub.P256dh, Auth: sub.Auth}
}

type fakeCall struct {
	endpoint string
	payload  []byte
}

type fakeSender struct {
	mu     sync.Mutex
	calls  []fakeCall
	status int
	err    error
}

func (f *fakeSender) Send(_ context.Context, sub Subscription, payload []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	cp := make([]byte, len(payload))
	copy(cp, payload)
	f.calls = append(f.calls, fakeCall{endpoint: sub.Endpoint, payload: cp})
	return f.status, f.err
}

func (f *fakeSender) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

func (f *fakeSender) call(i int) fakeCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls[i]
}

func newTestDispatcher(sender Sender, now *time.Time, logger *log.Logger) *Dispatcher {
	return New(Config{
		Sender:   sender,
		Cooldown: 15 * time.Second,
		Logger:   logger,
		Now:      func() time.Time { return *now },
	})
}

func TestWakeSendsGenericOnlyPayloadOncePerCooldown(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	sender := &fakeSender{status: http.StatusCreated}
	d := newTestDispatcher(sender, &now, nil)
	dev := deviceID(0xAB)
	d.Register(dev, protocolPayload(makeSubscription(canaryEndpoint)))

	if !d.wakeNow(context.Background(), dev) {
		t.Fatal("first wake was debounced")
	}
	// Bursts while offline collapse into the one wake already sent.
	for i := 0; i < 3; i++ {
		if d.wakeNow(context.Background(), dev) {
			t.Fatalf("burst wake %d sent a second push inside the cooldown", i)
		}
	}
	if got := sender.count(); got != 1 {
		t.Fatalf("sender calls = %d, want 1", got)
	}
	payload := string(sender.call(0).payload)
	if payload != `{"t":"wake"}` {
		t.Fatalf("payload = %q, want exactly %q", payload, WakePayload)
	}
	// Zero metadata: no device ID, endpoint, or canary anywhere in the payload.
	for _, canary := range []string{hex.EncodeToString(dev[:]), canaryEndpoint, "CANARY"} {
		if strings.Contains(payload, canary) {
			t.Fatalf("payload leaks %q: %q", canary, payload)
		}
	}

	now = now.Add(14 * time.Second)
	if d.wakeNow(context.Background(), dev) {
		t.Fatal("wake at +14s sent inside the 15s cooldown")
	}
	now = now.Add(1 * time.Second) // exactly +15s
	if !d.wakeNow(context.Background(), dev) {
		t.Fatal("wake at +15s was debounced")
	}
	if got := sender.count(); got != 2 {
		t.Fatalf("sender calls after cooldown = %d, want 2", got)
	}
}

func TestWakeRemovesSubscriptionOn404And410(t *testing.T) {
	for _, status := range []int{http.StatusNotFound, http.StatusGone} {
		now := time.Now()
		sender := &fakeSender{status: status}
		d := newTestDispatcher(sender, &now, nil)
		dev := deviceID(0xCD)
		d.Register(dev, protocolPayload(makeSubscription(canaryEndpoint)))

		if !d.wakeNow(context.Background(), dev) {
			t.Fatalf("status %d: wake did not send", status)
		}
		if d.HasSubscription(dev) || d.Len() != 0 {
			t.Fatalf("status %d: subscription survived a %d response", status, status)
		}
		// And it stays gone: no further sends are attempted.
		now = now.Add(time.Hour)
		if d.wakeNow(context.Background(), dev) {
			t.Fatalf("status %d: wake sent after cleanup", status)
		}
		if got := sender.count(); got != 1 {
			t.Fatalf("status %d: sender calls = %d, want 1", status, got)
		}
	}
}

func TestWakeKeepsSubscriptionOnOtherFailuresAndLogsNothingIdentifying(t *testing.T) {
	now := time.Now()
	sender := &fakeSender{status: http.StatusInternalServerError}
	var logBuf bytes.Buffer
	d := newTestDispatcher(sender, &now, log.New(&logBuf, "", 0))
	dev := deviceID(0xEF)
	sub := makeSubscription(canaryEndpoint)
	d.Register(dev, protocolPayload(sub))

	if !d.wakeNow(context.Background(), dev) {
		t.Fatal("wake did not attempt a send")
	}
	if !d.HasSubscription(dev) {
		t.Fatal("subscription removed on a transient 500")
	}

	// Transport error embedding the endpoint (as net/http errors do):
	// the dispatcher must not echo it into any log line.
	sender.mu.Lock()
	sender.status = 0
	sender.err = errors.New("post " + canaryEndpoint + ": connection refused")
	sender.mu.Unlock()
	now = now.Add(time.Minute)
	if !d.wakeNow(context.Background(), dev) {
		t.Fatal("second wake did not attempt a send")
	}
	if !d.HasSubscription(dev) {
		t.Fatal("subscription removed on a transport error")
	}
	logged := logBuf.String()
	for _, canary := range []string{
		canaryEndpoint, "CANARY", hex.EncodeToString(dev[:]),
		hex.EncodeToString(sub.P256dh[:]), hex.EncodeToString(sub.Auth[:]),
		"connection refused",
	} {
		if strings.Contains(logged, canary) {
			t.Fatalf("log leaked %q: %q", canary, logged)
		}
	}
}

func TestWakeWithoutSubscriptionOrRegistrationSendsNothing(t *testing.T) {
	now := time.Now()
	sender := &fakeSender{status: http.StatusCreated}
	d := newTestDispatcher(sender, &now, nil)

	if d.wakeNow(context.Background(), deviceID(0x11)) {
		t.Fatal("wake for an unknown device sent")
	}
	// Zero DeviceID and malformed subscriptions are refused at Register.
	d.Register(protocol.ZeroDeviceID, protocolPayload(makeSubscription(canaryEndpoint)))
	bad := makeSubscription(canaryEndpoint)
	bad.P256dh[0] = 0x03 // not an uncompressed point
	d.Register(deviceID(0x22), protocolPayload(bad))
	if d.Len() != 0 || sender.count() != 0 {
		t.Fatalf("invalid registrations stored/sent: len=%d calls=%d", d.Len(), sender.count())
	}
}

func TestRegisterReplacesSubscription(t *testing.T) {
	now := time.Now()
	sender := &fakeSender{status: http.StatusCreated}
	d := newTestDispatcher(sender, &now, nil)
	dev := deviceID(0x33)
	d.Register(dev, protocolPayload(makeSubscription("https://push.example.test/sub/old")))
	d.Register(dev, protocolPayload(makeSubscription("https://push.example.test/sub/new")))

	if d.Len() != 1 {
		t.Fatalf("Len = %d, want 1", d.Len())
	}
	if !d.wakeNow(context.Background(), dev) {
		t.Fatal("wake did not send")
	}
	if got := sender.call(0).endpoint; got != "https://push.example.test/sub/new" {
		t.Fatalf("wake used endpoint %q, want the replacement subscription", got)
	}
}

func TestWakeAsyncDebouncesConcurrentCallers(t *testing.T) {
	now := time.Now()
	sender := &fakeSender{status: http.StatusCreated}
	d := newTestDispatcher(sender, &now, nil)
	dev := deviceID(0x44)
	d.Register(dev, protocolPayload(makeSubscription(canaryEndpoint)))

	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			d.Wake(dev)
		}()
	}
	wg.Wait()
	deadline := time.Now().Add(2 * time.Second)
	for sender.count() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if got := sender.count(); got != 1 {
		t.Fatalf("async sender calls = %d, want exactly 1 debounced push", got)
	}
}

func TestDisabledWithoutCompleteVAPIDConfig(t *testing.T) {
	pub, priv, err := GenerateVAPIDKeys()
	if err != nil {
		t.Fatalf("GenerateVAPIDKeys: %v", err)
	}
	cases := []Config{
		{},
		{PublicKey: pub},
		{PrivateKey: priv, Subject: "mailto:test@example.com"},
		{PublicKey: "not-base64!!!", PrivateKey: priv, Subject: "mailto:test@example.com"},
		{PublicKey: pub, PrivateKey: "AAAA", Subject: "mailto:test@example.com"}, // 3 bytes, not 32
	}
	for i, cfg := range cases {
		d := New(cfg)
		if d.Enabled() {
			t.Fatalf("case %d: dispatcher enabled with incomplete/invalid VAPID config", i)
		}
		dev := deviceID(0x55)
		d.Register(dev, protocolPayload(makeSubscription(canaryEndpoint)))
		if d.Len() != 0 || d.HasSubscription(dev) {
			t.Fatalf("case %d: disabled dispatcher stored a subscription", i)
		}
		d.Wake(dev) // must be a harmless no-op
	}
}

func TestGenerateVAPIDKeysShapes(t *testing.T) {
	pub1, priv1, err := GenerateVAPIDKeys()
	if err != nil {
		t.Fatal(err)
	}
	pub2, _, err := GenerateVAPIDKeys()
	if err != nil {
		t.Fatal(err)
	}
	if pub1 == pub2 {
		t.Fatal("two generations produced the same public key")
	}
	pubBytes, err := base64.RawURLEncoding.DecodeString(pub1)
	if err != nil || len(pubBytes) != 65 || pubBytes[0] != 0x04 {
		t.Fatalf("public key = %d bytes (err %v), want 65-byte uncompressed point", len(pubBytes), err)
	}
	privBytes, err := base64.RawURLEncoding.DecodeString(priv1)
	if err != nil || len(privBytes) != 32 {
		t.Fatalf("private key = %d bytes (err %v), want 32", len(privBytes), err)
	}
}

// TestMockPushEndpointVAPIDDebounceAnd410Cleanup drives the real
// webpush-go sender against an httptest push service: the encrypted wake
// request must arrive exactly once per cooldown with the generic headers,
// and a 410 must evict the subscription RAM-side.
func TestMockPushEndpointVAPIDDebounceAnd410Cleanup(t *testing.T) {
	var hits atomic.Int32
	var status atomic.Int32
	status.Store(http.StatusGone)
	var mu sync.Mutex
	var gotMethod, gotEncoding, gotTTL, gotUrgency, gotTopic, gotAuth string
	var gotBodyLen int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		mu.Lock()
		gotMethod = r.Method
		gotEncoding = r.Header.Get("Content-Encoding")
		gotTTL = r.Header.Get("TTL")
		gotUrgency = r.Header.Get("Urgency")
		gotTopic = r.Header.Get("Topic")
		gotAuth = r.Header.Get("Authorization")
		body := make([]byte, r.ContentLength)
		_, _ = r.Body.Read(body)
		gotBodyLen = len(body)
		if bytes.Contains(body, []byte(WakePayload)) {
			t.Errorf("push body contains the plaintext payload (must be encrypted): %q", body)
		}
		mu.Unlock()
		w.WriteHeader(int(status.Load()))
	}))
	defer srv.Close()

	// A real P-256 receiver key pair (valid uncompressed point).
	privKey, err := ecdh.P256().GenerateKey(cryptorand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var p256dh [65]byte
	copy(p256dh[:], privKey.PublicKey().Bytes())
	if p256dh[0] != 0x04 {
		t.Fatalf("receiver public key prefix = %#x, want 0x04", p256dh[0])
	}
	var auth [16]byte
	if _, err := cryptorand.Read(auth[:]); err != nil {
		t.Fatal(err)
	}

	pub, priv, err := GenerateVAPIDKeys()
	if err != nil {
		t.Fatal(err)
	}
	d := New(Config{
		PublicKey: pub, PrivateKey: priv, Subject: "mailto:test@example.com",
		Cooldown: 15 * time.Second,
	})
	if !d.Enabled() {
		t.Fatal("dispatcher with freshly generated VAPID keys is not enabled")
	}
	dev := deviceID(0x66)
	d.Register(dev, protocol.PushRegisterPayload{
		Endpoint: srv.URL + "/push/endpoint-canary", P256dh: p256dh, Auth: auth,
	})

	if !d.wakeNow(context.Background(), dev) {
		t.Fatal("first wake did not send")
	}
	if got := hits.Load(); got != 1 {
		t.Fatalf("mock push endpoint hits = %d, want 1", got)
	}
	mu.Lock()
	if gotMethod != http.MethodPost || gotEncoding != "aes128gcm" {
		t.Fatalf("request = %s %s, want POST aes128gcm", gotMethod, gotEncoding)
	}
	if gotTTL != "86400" || gotUrgency != "high" || gotTopic != wakeTopic {
		t.Fatalf("headers TTL=%q Urgency=%q Topic=%q", gotTTL, gotUrgency, gotTopic)
	}
	if !strings.Contains(gotAuth, "vapid t=") || !strings.Contains(gotAuth, "k="+pub) {
		t.Fatalf("Authorization header missing VAPID token/key: %q", gotAuth)
	}
	if gotBodyLen == 0 {
		t.Fatal("push request had an empty body")
	}
	mu.Unlock()

	// 410 from the push service evicts the subscription immediately.
	if d.HasSubscription(dev) {
		t.Fatal("subscription survived the mock endpoint's 410")
	}
	if d.wakeNow(context.Background(), dev) {
		t.Fatal("wake sent after 410 cleanup")
	}
	if got := hits.Load(); got != 1 {
		t.Fatalf("mock endpoint hits after cleanup = %d, want 1", got)
	}

	// Re-registering (client re-registers on every WS auth) revives
	// delivery against a now-healthy endpoint.
	status.Store(http.StatusCreated)
	d.Register(dev, protocol.PushRegisterPayload{
		Endpoint: srv.URL + "/push/endpoint-canary", P256dh: p256dh, Auth: auth,
	})
	if !d.wakeNow(context.Background(), dev) {
		t.Fatal("wake after re-register did not send")
	}
	if got := hits.Load(); got != 2 {
		t.Fatalf("mock endpoint hits after re-register = %d, want 2", got)
	}
	if !d.HasSubscription(dev) {
		t.Fatal("subscription lost after a successful (201) push")
	}
}
