package server_test

import (
	"context"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"nullwire/server/internal/protocol"
	"nullwire/server/internal/push"
	"nullwire/server/internal/server"
)

// fakePushSender records payloads the relay asked the push dispatcher to
// send. It lives in the test package; the real (webpush-go) path is covered
// against a mock push endpoint in internal/push.
type fakePushSender struct {
	mu       sync.Mutex
	payloads [][]byte
}

func (f *fakePushSender) Send(_ context.Context, _ push.Subscription, payload []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	cp := make([]byte, len(payload))
	copy(cp, payload)
	f.payloads = append(f.payloads, cp)
	return http.StatusCreated, nil
}

func (f *fakePushSender) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.payloads)
}

func (f *fakePushSender) payload(i int) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return string(f.payloads[i])
}

// TestOfflineMessageTriggersOneMetadataFreeWake exercises the whole relay
// path: authenticated PUSH_REGISTER stores the subscription in RAM, a
// message to the now-disconnected device lands in the mailbox and fires
// exactly one debounced {"t":"wake"} push, and further offline messages
// inside the cooldown fire none.
func TestOfflineMessageTriggersOneMetadataFreeWake(t *testing.T) {
	sender := &fakePushSender{}
	dispatcher := push.New(push.Config{Sender: sender})
	alice := newTestDevice(t, 0xA0)
	bob := newTestDevice(t, 0xB0)
	h := newHarness(t, func(cfg *server.Config) { cfg.Push = dispatcher }, [][32]byte{alice.pub, bob.pub}, nil)

	// Bob registers a push subscription, then disconnects.
	bobCl := h.authenticate(t, bob, nil)
	var p256dh [65]byte
	p256dh[0] = 0x04
	regPayload, err := protocol.AppendPushRegisterPayload(nil, protocol.PushRegisterPayload{
		Endpoint: "https://push.example.test/sub/bob", P256dh: p256dh, Auth: [16]byte{9, 9},
	})
	if err != nil {
		t.Fatal(err)
	}
	bobCl.send(t, &protocol.Frame{
		Version: protocol.Version1, Type: protocol.FrameTypePushRegister, MsgID: randomID(t),
		TargetDeviceID: protocol.ZeroDeviceID, TimestampMs: uint64(time.Now().UnixMilli()), Payload: regPayload,
	})
	// Sequential dispatch: the PONG guarantees PUSH_REGISTER was processed.
	pingID := randomID(t)
	bobCl.send(t, &protocol.Frame{
		Version: protocol.Version1, Type: protocol.FrameTypePing, MsgID: pingID,
		TargetDeviceID: protocol.ZeroDeviceID, TimestampMs: uint64(time.Now().UnixMilli()),
	})
	if pong := bobCl.next(t); pong.Type != protocol.FrameTypePong || pong.MsgID != pingID {
		t.Fatalf("expected PONG after PUSH_REGISTER, got %v", pong.Type)
	}
	pollUntil(t, "bob subscription stored in RAM", func() bool { return dispatcher.HasSubscription(bob.deviceID) })

	bobCl.close()
	pollUntil(t, "bob unregistered (offline)", func() bool { return !h.registry.Online(bob.deviceID) })

	aliceCl := h.authenticate(t, alice, nil)
	aliceCl.send(t, msgSendFrame(t, randomID(t), bob.deviceID, alice.deviceID, []byte("wake-bob-1")))
	pollUntil(t, "first offline message queued", func() bool { return h.mailbox.Len(bob.deviceID) == 1 })
	pollUntil(t, "metadata-free wake dispatched", func() bool { return sender.count() == 1 })
	if got := sender.payload(0); got != `{"t":"wake"}` {
		t.Fatalf("push payload = %q, want generic {\"t\":\"wake\"}", got)
	}

	// A second offline message inside the 15s cooldown sends no new wake.
	aliceCl.send(t, msgSendFrame(t, randomID(t), bob.deviceID, alice.deviceID, []byte("wake-bob-2")))
	pollUntil(t, "second offline message queued", func() bool { return h.mailbox.Len(bob.deviceID) == 2 })
	// Give any (buggy) extra dispatch a brief chance to land, then assert.
	time.Sleep(50 * time.Millisecond)
	if got := sender.count(); got != 1 {
		t.Fatalf("pushes after two offline messages = %d, want 1 (debounced)", got)
	}
}

// TestPushConfigEndpoint (Bug 5): GET /api/push-config exposes only the
// public VAPID key + enabled flag — never the private key or subject.
func TestPushConfigEndpoint(t *testing.T) {
	const pub = "BPubKeyCanaryForPushConfigEndpointTestOnly1234567890"
	const priv = "BPrivKeyCanaryMustNeverLeakFromPushConfigEndpoint123"
	sender := &fakePushSender{}
	dispatcher := push.New(push.Config{PublicKey: pub, PrivateKey: priv, Subject: "mailto:ops@example.test", Sender: sender})
	h := newHarness(t, func(cfg *server.Config) { cfg.Push = dispatcher }, nil, nil)

	resp, err := http.Get(h.ts.URL + "/api/push-config")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("push-config status = %d, want 200", resp.StatusCode)
	}
	body, _ := io.ReadAll(resp.Body)
	got := string(body)
	if got != `{"enabled":true,"vapidPublicKey":"`+pub+`"}` {
		t.Fatalf("push-config body = %s", got)
	}
	if strings.Contains(got, priv) || strings.Contains(got, "mailto:") {
		t.Fatalf("push-config leaked secret material: %s", got)
	}

	// Disabled dispatcher (no VAPID config): enabled:false, empty key.
	h2 := newHarness(t, func(cfg *server.Config) { cfg.Push = push.New(push.Config{}) }, nil, nil)
	resp2, err := http.Get(h2.ts.URL + "/api/push-config")
	if err != nil {
		t.Fatal(err)
	}
	defer resp2.Body.Close()
	body2, _ := io.ReadAll(resp2.Body)
	if string(body2) != `{"enabled":false,"vapidPublicKey":""}` {
		t.Fatalf("disabled push-config body = %s", body2)
	}

	// Non-GET is rejected.
	req, _ := http.NewRequest(http.MethodPost, h.ts.URL+"/api/push-config", nil)
	resp3, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp3.Body.Close()
	if resp3.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST push-config status = %d, want 405", resp3.StatusCode)
	}
}
