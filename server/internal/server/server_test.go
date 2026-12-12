package server_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"nullwire/server/internal/auth"
	"nullwire/server/internal/hub"
	"nullwire/server/internal/mailbox"
	"nullwire/server/internal/protocol"
	"nullwire/server/internal/server"
)

// --- test devices & harness ------------------------------------------------

type testDevice struct {
	priv     ed25519.PrivateKey
	pub      [32]byte
	deviceID [16]byte
}

func newTestDevice(t *testing.T, fill byte) testDevice {
	t.Helper()
	pubKey, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var pub [32]byte
	copy(pub[:], pubKey)
	var id [16]byte
	for i := range id {
		id[i] = fill + byte(i*7)
	}
	return testDevice{priv: priv, pub: pub, deviceID: id}
}

type harness struct {
	ts        *httptest.Server
	allowlist *auth.Allowlist
	registry  *hub.Registry
	prekeys   *hub.PreKeyStore
	mailbox   *mailbox.Mailbox
	secret    []byte
}

func newHarness(t *testing.T, mutate func(*server.Config), allowPubs [][32]byte, inviteSecret []byte) *harness {
	t.Helper()
	allow := auth.NewAllowlist(allowPubs...)
	reg := hub.NewRegistry()
	prekeys := hub.NewPreKeyStore()
	mbCfg := mailbox.DefaultConfig()
	mb := mailbox.New(mbCfg)
	cfg := server.Config{Mailbox: mbCfg}
	if mutate != nil {
		mutate(&cfg)
	}
	srv := server.New(cfg, auth.NewVerifier(allow, auth.NewInviteRedeemer(inviteSecret)), reg, prekeys, mb)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return &harness{ts: ts, allowlist: allow, registry: reg, prekeys: prekeys, mailbox: mb, secret: inviteSecret}
}

func (h *harness) wsURL() string {
	return "ws" + strings.TrimPrefix(h.ts.URL, "http") + "/ws"
}

// --- minimal websocket test client ------------------------------------------

type wsClient struct {
	conn   *websocket.Conn
	frames chan protocol.Frame
}

func dialClient(t *testing.T, url string) *wsClient {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, _, err := websocket.Dial(ctx, url, nil)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	cl := &wsClient{conn: conn, frames: make(chan protocol.Frame, 64)}
	go func() {
		defer close(cl.frames)
		for {
			_, data, err := conn.Read(context.Background())
			if err != nil {
				return
			}
			f, err := protocol.DecodeFrame(data)
			if err != nil {
				return
			}
			cl.frames <- f
		}
	}()
	return cl
}

func (c *wsClient) close() { _ = c.conn.CloseNow() }

func (c *wsClient) send(t *testing.T, f *protocol.Frame) {
	t.Helper()
	enc, err := protocol.EncodeFrame(f)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := c.conn.Write(ctx, websocket.MessageBinary, enc); err != nil {
		t.Fatalf("write: %v", err)
	}
}

func (c *wsClient) sendRaw(t *testing.T, data []byte) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := c.conn.Write(ctx, websocket.MessageBinary, data); err != nil {
		t.Fatalf("write raw: %v", err)
	}
}

// next returns the next frame, failing on timeout or unexpected close.
func (c *wsClient) next(t *testing.T) protocol.Frame {
	t.Helper()
	select {
	case f, ok := <-c.frames:
		if !ok {
			t.Fatal("connection closed while waiting for frame")
		}
		return f
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for frame")
		return protocol.Frame{}
	}
}

// collectUntilClosed drains frames until the socket closes (bounded).
func (c *wsClient) collectUntilClosed(t *testing.T) []protocol.Frame {
	t.Helper()
	var out []protocol.Frame
	deadline := time.After(5 * time.Second)
	for {
		select {
		case f, ok := <-c.frames:
			if !ok {
				return out
			}
			out = append(out, f)
		case <-deadline:
			t.Fatal("timed out waiting for socket close")
			return out
		}
	}
}

func randomID(t *testing.T) [16]byte {
	t.Helper()
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		t.Fatal(err)
	}
	return id
}

func (d testDevice) authResponseFrame(t *testing.T, nonce [32]byte, invite *[32]byte) *protocol.Frame {
	t.Helper()
	msg := append(append([]byte{}, nonce[:]...), d.deviceID[:]...)
	p := protocol.AuthResponsePayload{DeviceID: d.deviceID, Ed25519PubKey: d.pub}
	copy(p.Signature[:], ed25519.Sign(d.priv, msg))
	if invite != nil {
		p.InviteToken = *invite
		p.HasInviteToken = true
	}
	payload, err := protocol.AppendAuthResponsePayload(nil, p)
	if err != nil {
		t.Fatal(err)
	}
	return &protocol.Frame{
		Version:        protocol.Version1,
		Type:           protocol.FrameTypeAuthResponse,
		MsgID:          randomID(t),
		TargetDeviceID: protocol.ZeroDeviceID,
		TimestampMs:    uint64(time.Now().UnixMilli()),
		Payload:        payload,
	}
}

// authenticate connects and completes the handshake, returning the client
// positioned just after AUTH_OK.
func (h *harness) authenticate(t *testing.T, dev testDevice, invite *[32]byte) *wsClient {
	t.Helper()
	cl := dialClient(t, h.wsURL())
	challenge := cl.next(t)
	if challenge.Type != protocol.FrameTypeAuthChallenge {
		t.Fatalf("first frame = %v, want AUTH_CHALLENGE", challenge.Type)
	}
	noncePayload, err := protocol.DecodeAuthChallengePayload(challenge.Payload)
	if err != nil {
		t.Fatal(err)
	}
	cl.send(t, dev.authResponseFrame(t, noncePayload.Nonce, invite))
	ok := cl.next(t)
	if ok.Type != protocol.FrameTypeAuthOK {
		t.Fatalf("auth result frame = %v, want AUTH_OK", ok.Type)
	}
	return cl
}

// authenticateExpectReject connects and asserts the socket is closed with
// an UNAUTHORIZED ERROR frame (best effort observed before close).
func (h *harness) authenticateExpectReject(t *testing.T, dev testDevice, invite *[32]byte, corruptSig bool) {
	t.Helper()
	cl := dialClient(t, h.wsURL())
	challenge := cl.next(t)
	noncePayload, err := protocol.DecodeAuthChallengePayload(challenge.Payload)
	if err != nil {
		t.Fatal(err)
	}
	resp := dev.authResponseFrame(t, noncePayload.Nonce, invite)
	if corruptSig {
		// Flip a payload byte inside the signature region (offset 48..112).
		resp.Payload[50] ^= 0xFF
	}
	cl.send(t, resp)
	frames := cl.collectUntilClosed(t)
	sawUnauthorized := false
	for _, f := range frames {
		if f.Type == protocol.FrameTypeError {
			if p, err := protocol.DecodeErrorPayload(f.Payload); err == nil && p.Code == 0x0001 {
				sawUnauthorized = true
			}
		}
	}
	if !sawUnauthorized {
		t.Fatalf("expected UNAUTHORIZED error before close, got %d frames", len(frames))
	}
}

func pollUntil(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func msgSendFrame(t *testing.T, msgID, target [16]byte, senderClaim [16]byte, envelope []byte) *protocol.Frame {
	t.Helper()
	payload, err := protocol.AppendMsgSendPayload(nil, protocol.MsgEnvelopePayload{SenderDeviceID: senderClaim, Envelope: envelope})
	if err != nil {
		t.Fatal(err)
	}
	return &protocol.Frame{
		Version:        protocol.Version1,
		Type:           protocol.FrameTypeMsgSend,
		MsgID:          msgID,
		TargetDeviceID: target,
		TimestampMs:    uint64(time.Now().UnixMilli()),
		Payload:        payload,
	}
}

func errorCodeOf(t *testing.T, f protocol.Frame) uint16 {
	t.Helper()
	if f.Type != protocol.FrameTypeError {
		t.Fatalf("frame %v is not ERROR", f.Type)
	}
	p, err := protocol.DecodeErrorPayload(f.Payload)
	if err != nil {
		t.Fatal(err)
	}
	return p.Code
}

// --- HTTP surface ------------------------------------------------------------

func TestHealthzExactBody(t *testing.T) {
	h := newHarness(t, nil, nil, nil)
	resp, err := http.Get(h.ts.URL + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || string(body) != `{"ok":true}` {
		t.Fatalf("healthz = %d %q, want 200 {\"ok\":true}", resp.StatusCode, body)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/json" {
		t.Fatalf("healthz Content-Type = %q", ct)
	}
}

func TestStaticSPAFallback(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "index.html"), []byte("<html>spa-root</html>"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "asset.txt"), []byte("asset-bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "manifest.webmanifest"), []byte(`{"name":"NullWire"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	h := newHarness(t, func(c *server.Config) { c.StaticDir = dir }, nil, nil)

	// The webmanifest must carry the manifest MIME type, not Go's
	// sniffed text/plain (browsers require it to install the PWA).
	resp, err := http.Get(h.ts.URL + "/manifest.webmanifest")
	if err != nil {
		t.Fatal(err)
	}
	ct := resp.Header.Get("Content-Type")
	resp.Body.Close()
	if ct != "application/manifest+json" {
		t.Fatalf("manifest Content-Type = %q, want application/manifest+json", ct)
	}

	for path, want := range map[string]string{
		"/":                "<html>spa-root</html>",
		"/some/deep/route": "<html>spa-root</html>",
		"/asset.txt":       "asset-bytes",
	} {
		resp, err := http.Get(h.ts.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || string(body) != want {
			t.Fatalf("GET %s = %d %q, want %q", path, resp.StatusCode, body, want)
		}
	}
	// Missing asset-like path 404s; /healthz still wins over the fallback.
	resp, err = http.Get(h.ts.URL + "/missing.css")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("missing asset status = %d, want 404", resp.StatusCode)
	}
	resp2, err := http.Get(h.ts.URL + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	body2, _ := io.ReadAll(resp2.Body)
	resp2.Body.Close()
	if string(body2) != `{"ok":true}` {
		t.Fatalf("healthz under static = %q", body2)
	}
}

// --- authentication ------------------------------------------------------------

func TestUnauthorizedKeyRejectedAndClosed(t *testing.T) {
	h := newHarness(t, nil, nil, nil) // empty allowlist, invites disabled
	dev := newTestDevice(t, 0x10)
	h.authenticateExpectReject(t, dev, nil, false)
}

func TestBadSignatureRejectedAndClosed(t *testing.T) {
	dev := newTestDevice(t, 0x20)
	h := newHarness(t, nil, [][32]byte{dev.pub}, nil)
	h.authenticateExpectReject(t, dev, nil, true)
}

func TestInviteRedeemOnceThroughServer(t *testing.T) {
	secret := []byte("server-test-invite-secret")
	h := newHarness(t, nil, nil, secret)
	friend := newTestDevice(t, 0x30)
	stranger := newTestDevice(t, 0x40)

	token, err := auth.MintInvite(secret, time.Now(), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	tokArr := token

	// Friend redeems and gets AUTH_OK.
	cl := h.authenticate(t, friend, &tokArr)
	cl.close()

	// Friend now authenticates without a token (admitted to allowlist).
	cl2 := h.authenticate(t, friend, nil)
	cl2.close()

	// The same token cannot be replayed by a stranger.
	h.authenticateExpectReject(t, stranger, &tokArr, false)
}

func TestPreAuthTimeoutClosesSocket(t *testing.T) {
	dev := newTestDevice(t, 0x50)
	h := newHarness(t, func(c *server.Config) { c.AuthTimeout = 150 * time.Millisecond }, [][32]byte{dev.pub}, nil)
	cl := dialClient(t, h.wsURL())
	challenge := cl.next(t) // AUTH_CHALLENGE arrives, then we stay silent
	if challenge.Type != protocol.FrameTypeAuthChallenge {
		t.Fatalf("first frame = %v", challenge.Type)
	}
	frames := cl.collectUntilClosed(t)
	if len(frames) != 0 {
		t.Fatalf("unexpected frames after challenge before timeout close: %v", frames)
	}
}

func TestHandshakeRateLimit429(t *testing.T) {
	h := newHarness(t, func(c *server.Config) { c.HandshakeBurst = 2 }, nil, nil)
	for i := 0; i < 2; i++ {
		cl := dialClient(t, h.wsURL())
		_ = cl.next(t) // challenge proves the upgrade succeeded
		cl.close()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, resp, err := websocket.Dial(ctx, h.wsURL(), nil)
	if err == nil {
		t.Fatal("third handshake should be rate limited")
	}
	if resp == nil || resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("third handshake status = %v (err %v), want 429", resp, err)
	}
}

// --- messaging -----------------------------------------------------------------

func TestOnlineDeliveryBypassesMailboxAndOverwritesSender(t *testing.T) {
	alice := newTestDevice(t, 0x60)
	bob := newTestDevice(t, 0x70)
	h := newHarness(t, nil, [][32]byte{alice.pub, bob.pub}, nil)
	aliceCl := h.authenticate(t, alice, nil)
	bobCl := h.authenticate(t, bob, nil)

	envelope := []byte("ciphertext-envelope-hello")
	msgID := randomID(t)
	// Alice (incorrectly) claims Bob himself as sender; relay must overwrite.
	aliceCl.send(t, msgSendFrame(t, msgID, bob.deviceID, bob.deviceID, envelope))

	deliver := bobCl.next(t)
	if deliver.Type != protocol.FrameTypeMsgDeliver {
		t.Fatalf("bob received %v, want MSG_DELIVER", deliver.Type)
	}
	if deliver.MsgID != msgID {
		t.Fatal("MSG_DELIVER MsgID not preserved (ACK correlation broken)")
	}
	p, err := protocol.DecodeMsgDeliverPayload(deliver.Payload)
	if err != nil {
		t.Fatal(err)
	}
	if p.SenderDeviceID != alice.deviceID {
		t.Fatalf("sender = %x, want authenticated alice %x (overwrite failed)", p.SenderDeviceID, alice.deviceID)
	}
	if string(p.Envelope) != string(envelope) {
		t.Fatalf("envelope = %q, want %q", p.Envelope, envelope)
	}
	if h.mailbox.Len(bob.deviceID) != 0 {
		t.Fatal("online delivery touched the mailbox")
	}
}

func TestOfflineQueueFlushOnReconnectAndWipeOnAck(t *testing.T) {
	alice := newTestDevice(t, 0x80)
	bob := newTestDevice(t, 0x90)
	h := newHarness(t, nil, [][32]byte{alice.pub, bob.pub}, nil)
	aliceCl := h.authenticate(t, alice, nil)
	bobCl := h.authenticate(t, bob, nil)
	bobCl.close()
	pollUntil(t, "bob offline", func() bool { return !h.registry.Online(bob.deviceID) })

	id1, id2 := randomID(t), randomID(t)
	aliceCl.send(t, msgSendFrame(t, id1, bob.deviceID, alice.deviceID, []byte("first-offline")))
	aliceCl.send(t, msgSendFrame(t, id2, bob.deviceID, alice.deviceID, []byte("second-offline")))
	pollUntil(t, "both messages queued", func() bool { return h.mailbox.Len(bob.deviceID) == 2 })

	// Reconnect: AUTH_OK then FIFO flush of both queued messages.
	bobCl2 := h.authenticate(t, bob, nil)
	f1 := bobCl2.next(t)
	f2 := bobCl2.next(t)
	for i, f := range []protocol.Frame{f1, f2} {
		if f.Type != protocol.FrameTypeMsgDeliver {
			t.Fatalf("flush frame %d = %v, want MSG_DELIVER", i, f.Type)
		}
	}
	p1, _ := protocol.DecodeMsgDeliverPayload(f1.Payload)
	p2, _ := protocol.DecodeMsgDeliverPayload(f2.Payload)
	if string(p1.Envelope) != "first-offline" || string(p2.Envelope) != "second-offline" {
		t.Fatalf("flush order wrong: %q then %q", p1.Envelope, p2.Envelope)
	}
	// Still queued until ACKs arrive (wipe-on-ACK semantics).
	if h.mailbox.Len(bob.deviceID) != 2 {
		t.Fatal("mailbox drained on flush instead of on ACK")
	}
	for _, acked := range [][16]byte{id1, id2} {
		payload, _ := protocol.AppendMsgAckPayload(nil, protocol.MsgAckPayload{AckedMsgID: acked, Status: protocol.MsgAckDelivered})
		bobCl2.send(t, &protocol.Frame{
			Version: protocol.Version1, Type: protocol.FrameTypeMsgAck,
			MsgID: randomID(t), TargetDeviceID: protocol.ZeroDeviceID,
			TimestampMs: uint64(time.Now().UnixMilli()), Payload: payload,
		})
	}
	pollUntil(t, "mailbox wiped after ACKs", func() bool { return h.mailbox.Len(bob.deviceID) == 0 })
}

type deadConn struct{ id [16]byte }

func (d *deadConn) DeviceID() [16]byte { return d.id }
func (d *deadConn) Send([]byte) bool   { return false }
func (d *deadConn) Close()             {}

func TestSlowConsumerRegistrationFallsBackToMailbox(t *testing.T) {
	alice := newTestDevice(t, 0xA0)
	bob := newTestDevice(t, 0xB0)
	h := newHarness(t, nil, [][32]byte{alice.pub, bob.pub}, nil)
	aliceCl := h.authenticate(t, alice, nil)
	// Bob appears "online" but his connection cannot accept frames.
	h.registry.Register(bob.deviceID, &deadConn{id: bob.deviceID})

	aliceCl.send(t, msgSendFrame(t, randomID(t), bob.deviceID, alice.deviceID, []byte("queued-for-slow-bob")))
	pollUntil(t, "message queued for slow consumer", func() bool { return h.mailbox.Len(bob.deviceID) == 1 })
}

func TestPingPongAndPushRegisterKeepsConnection(t *testing.T) {
	alice := newTestDevice(t, 0xC0)
	h := newHarness(t, nil, [][32]byte{alice.pub}, nil)
	cl := h.authenticate(t, alice, nil)

	pingID := randomID(t)
	cl.send(t, &protocol.Frame{
		Version: protocol.Version1, Type: protocol.FrameTypePing, MsgID: pingID,
		TargetDeviceID: protocol.ZeroDeviceID, TimestampMs: uint64(time.Now().UnixMilli()),
	})
	if pong := cl.next(t); pong.Type != protocol.FrameTypePong || pong.MsgID != pingID {
		t.Fatalf("expected PONG echoing MsgID, got %v", pong.Type)
	}

	// A structurally valid PUSH_REGISTER is accepted (subscription
	// storage lands with the push package in Prompt 08) and the next
	// frame must still be our PONG reply — i.e. no fatal error.
	ep := "https://push.example.test/sub/1"
	var p256dh [65]byte
	p256dh[0] = 0x04
	pushPayload, err := protocol.AppendPushRegisterPayload(nil, protocol.PushRegisterPayload{
		Endpoint: ep, P256dh: p256dh, Auth: [16]byte{1, 2, 3},
	})
	if err != nil {
		t.Fatal(err)
	}
	cl.send(t, &protocol.Frame{
		Version: protocol.Version1, Type: protocol.FrameTypePushRegister, MsgID: randomID(t),
		TargetDeviceID: protocol.ZeroDeviceID, TimestampMs: uint64(time.Now().UnixMilli()), Payload: pushPayload,
	})
	cl.send(t, &protocol.Frame{
		Version: protocol.Version1, Type: protocol.FrameTypePing, MsgID: randomID(t),
		TargetDeviceID: protocol.ZeroDeviceID, TimestampMs: uint64(time.Now().UnixMilli()),
	})
	if f := cl.next(t); f.Type != protocol.FrameTypePong {
		t.Fatalf("after PUSH_REGISTER got %v, want PONG (connection must stay up)", f.Type)
	}
}

func TestRTCSignalForwardedAndOfflineErrors(t *testing.T) {
	alice := newTestDevice(t, 0xD0)
	bob := newTestDevice(t, 0xE0)
	h := newHarness(t, nil, [][32]byte{alice.pub, bob.pub}, nil)
	aliceCl := h.authenticate(t, alice, nil)
	bobCl := h.authenticate(t, bob, nil)

	sigID := randomID(t)
	payload, _ := protocol.AppendRTCSignalPayload(nil, protocol.RTCSignalPayload{
		Subtype: protocol.RTCSignalOffer, EncryptedPayload: []byte("encrypted-sdp"),
	})
	aliceCl.send(t, &protocol.Frame{
		Version: protocol.Version1, Type: protocol.FrameTypeRTCSignal, MsgID: sigID,
		TargetDeviceID: bob.deviceID, TimestampMs: uint64(time.Now().UnixMilli()), Payload: payload,
	})
	got := bobCl.next(t)
	if got.Type != protocol.FrameTypeRTCSignal || got.MsgID != sigID {
		t.Fatalf("bob got %v/%x, want RTC_SIGNAL echo %x", got.Type, got.MsgID, sigID)
	}
	sp, _ := protocol.DecodeRTCSignalPayload(got.Payload)
	if sp.Subtype != protocol.RTCSignalOffer || string(sp.EncryptedPayload) != "encrypted-sdp" {
		t.Fatalf("signal payload mismatch: %+v", sp)
	}

	// Offline peer: non-fatal UNKNOWN_DEVICE error, connection stays up.
	aliceCl.send(t, &protocol.Frame{
		Version: protocol.Version1, Type: protocol.FrameTypeRTCSignal, MsgID: randomID(t),
		TargetDeviceID: randomID(t), TimestampMs: uint64(time.Now().UnixMilli()), Payload: payload,
	})
	if f := aliceCl.next(t); errorCodeOf(t, f) != 0x0006 {
		t.Fatalf("offline signal error code = %x, want UNKNOWN_DEVICE", errorCodeOf(t, f))
	}
}

// --- prekeys ---------------------------------------------------------------------

func TestPreKeyUploadFetchPopsSequentially(t *testing.T) {
	alice := newTestDevice(t, 0xF0)
	bob := newTestDevice(t, 0x11)
	h := newHarness(t, nil, [][32]byte{alice.pub, bob.pub}, nil)
	aliceCl := h.authenticate(t, alice, nil)
	bobCl := h.authenticate(t, bob, nil)

	spk := [32]byte{0x5A}
	upload := protocol.PreKeyUploadPayload{
		IdentityEd25519PubKey: bob.pub,
		IdentityX25519PubKey:  [32]byte{0x22},
		SignedPreKeyPubKey:    spk,
	}
	copy(upload.SignedPreKeySignature[:], ed25519.Sign(bob.priv, spk[:]))
	for i := 0; i < 2; i++ {
		var opk protocol.OneTimePreKey
		opk.KeyID = [16]byte{byte(0xA1 + i)}
		opk.PubKey = [32]byte{byte(0xB1 + i)}
		upload.OneTimePreKeys = append(upload.OneTimePreKeys, opk)
	}
	payload, err := protocol.AppendPreKeyUploadPayload(nil, upload)
	if err != nil {
		t.Fatal(err)
	}
	bobCl.send(t, &protocol.Frame{
		Version: protocol.Version1, Type: protocol.FrameTypePreKeyUpload, MsgID: randomID(t),
		TargetDeviceID: protocol.ZeroDeviceID, TimestampMs: uint64(time.Now().UnixMilli()), Payload: payload,
	})
	// Synchronise: Bob's read loop is sequential, so once his PONG arrives
	// the upload above has certainly been stored.
	bobCl.send(t, &protocol.Frame{
		Version: protocol.Version1, Type: protocol.FrameTypePing, MsgID: randomID(t),
		TargetDeviceID: protocol.ZeroDeviceID, TimestampMs: uint64(time.Now().UnixMilli()),
	})
	if f := bobCl.next(t); f.Type != protocol.FrameTypePong {
		t.Fatalf("upload sync ping reply = %v, want PONG", f.Type)
	}

	fetch := func(target [16]byte) protocol.Frame {
		aliceCl.send(t, &protocol.Frame{
			Version: protocol.Version1, Type: protocol.FrameTypePreKeyFetch, MsgID: randomID(t),
			TargetDeviceID: target, TimestampMs: uint64(time.Now().UnixMilli()),
		})
		return aliceCl.next(t)
	}

	for i := 0; i < 2; i++ {
		f := fetch(bob.deviceID)
		if f.Type != protocol.FrameTypePreKeyBundle {
			t.Fatalf("fetch %d = %v, want PREKEY_BUNDLE", i, f.Type)
		}
		b, err := protocol.DecodePreKeyBundlePayload(f.Payload)
		if err != nil {
			t.Fatal(err)
		}
		if len(b.OneTimePreKeys) != 1 || b.OneTimePreKeys[0].KeyID != upload.OneTimePreKeys[i].KeyID {
			t.Fatalf("fetch %d OPK mismatch: %+v", i, b.OneTimePreKeys)
		}
	}
	// Third fetch: signed-prekey-only fallback (bundle still found).
	f := fetch(bob.deviceID)
	b, err := protocol.DecodePreKeyBundlePayload(f.Payload)
	if err != nil || len(b.OneTimePreKeys) != 0 {
		t.Fatalf("fallback bundle err=%v opks=%d", err, len(b.OneTimePreKeys))
	}
	// Unknown device fetch → UNKNOWN_DEVICE error.
	if f := fetch(randomID(t)); errorCodeOf(t, f) != 0x0006 {
		t.Fatal("fetch of unknown device should yield UNKNOWN_DEVICE")
	}
}

// --- fatal violations & rate limiting ---------------------------------------------

func TestMalformedFrameErrorAndClose(t *testing.T) {
	alice := newTestDevice(t, 0x21)
	h := newHarness(t, nil, [][32]byte{alice.pub}, nil)
	cl := h.authenticate(t, alice, nil)
	cl.sendRaw(t, []byte("not a frame"))
	frames := cl.collectUntilClosed(t)
	sawMalformed := false
	for _, f := range frames {
		if f.Type == protocol.FrameTypeError && errorCodeOf(t, f) == 0x0003 {
			sawMalformed = true
		}
	}
	if !sawMalformed {
		t.Fatalf("expected MALFORMED_FRAME error before close, got %d frames", len(frames))
	}
}

func TestWrongDirectionFrameCloses(t *testing.T) {
	alice := newTestDevice(t, 0x31)
	h := newHarness(t, nil, [][32]byte{alice.pub}, nil)
	cl := h.authenticate(t, alice, nil)
	// MSG_DELIVER is server→client only.
	payload, _ := protocol.AppendMsgDeliverPayload(nil, protocol.MsgEnvelopePayload{SenderDeviceID: alice.deviceID, Envelope: []byte("x")})
	cl.send(t, &protocol.Frame{
		Version: protocol.Version1, Type: protocol.FrameTypeMsgDeliver, MsgID: randomID(t),
		TargetDeviceID: alice.deviceID, TimestampMs: uint64(time.Now().UnixMilli()), Payload: payload,
	})
	_ = cl.collectUntilClosed(t)
}

func TestFrameRateLimitErrorAndClose(t *testing.T) {
	alice := newTestDevice(t, 0x41)
	h := newHarness(t, func(c *server.Config) {
		c.FrameBurst = 3
		c.FrameRatePerSec = 1 // refill negligible during the test
	}, [][32]byte{alice.pub}, nil)
	cl := h.authenticate(t, alice, nil) // consumes 1 token (AUTH_RESPONSE)

	ping := func() {
		cl.send(t, &protocol.Frame{
			Version: protocol.Version1, Type: protocol.FrameTypePing, MsgID: randomID(t),
			TargetDeviceID: protocol.ZeroDeviceID, TimestampMs: uint64(time.Now().UnixMilli()),
		})
	}
	ping() // token 2
	if f := cl.next(t); f.Type != protocol.FrameTypePong {
		t.Fatalf("ping1 reply = %v", f.Type)
	}
	ping() // token 3 (burst exhausted)
	if f := cl.next(t); f.Type != protocol.FrameTypePong {
		t.Fatalf("ping2 reply = %v", f.Type)
	}
	ping() // over burst → RATE_LIMITED + close
	frames := cl.collectUntilClosed(t)
	sawRateLimited := false
	for _, f := range frames {
		if f.Type == protocol.FrameTypeError && errorCodeOf(t, f) == 0x0005 {
			sawRateLimited = true
		}
	}
	if !sawRateLimited {
		t.Fatalf("expected RATE_LIMITED before close, got %d frames", len(frames))
	}
}

// --- graceful shutdown -------------------------------------------------------------

func TestRunGracefulShutdownWipesMailbox(t *testing.T) {
	mb := mailbox.New(mailbox.DefaultConfig())
	dev := [16]byte{0x99}
	if !mb.Enqueue(dev, [16]byte{0x01}, []byte("queued-frame")) {
		t.Fatal("enqueue failed")
	}
	srv := server.New(server.Config{Addr: "127.0.0.1:0", Mailbox: mailbox.DefaultConfig()},
		auth.NewVerifier(auth.NewAllowlist(), nil), hub.NewRegistry(), hub.NewPreKeyStore(), mb)

	ctx, cancel := context.WithCancel(context.Background())
	runErr := make(chan error, 1)
	go func() { runErr <- srv.Run(ctx) }()

	pollUntil(t, "server bound", func() bool { return srv.BoundAddr() != "" })
	addr := srv.BoundAddr()
	if !strings.HasPrefix(addr, "127.0.0.1:") {
		t.Fatalf("bound addr = %q", addr)
	}
	// Health endpoint reachable on the real listener.
	resp, err := http.Get("http://" + addr + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != `{"ok":true}` {
		t.Fatalf("healthz via Run = %q", body)
	}

	cancel()
	select {
	case err := <-runErr:
		if err != nil {
			t.Fatalf("Run returned error on graceful shutdown: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return after context cancel")
	}
	if mb.Len(dev) != 0 || mb.GlobalBytes() != 0 {
		t.Fatal("mailbox not wiped on graceful shutdown")
	}
	if mb.Enqueue(dev, [16]byte{0x02}, []byte("x")) {
		t.Fatal("mailbox accepts enqueue after shutdown wipe")
	}
}

// --- misc correctness helpers -------------------------------------------------------

func TestAuthOKAdvertisesLimits(t *testing.T) {
	alice := newTestDevice(t, 0x51)
	h := newHarness(t, func(c *server.Config) {
		c.Mailbox.PerDeviceMaxBytes = 12345
	}, [][32]byte{alice.pub}, nil)

	cl := dialClient(t, h.wsURL())
	challenge := cl.next(t)
	noncePayload, _ := protocol.DecodeAuthChallengePayload(challenge.Payload)
	cl.send(t, alice.authResponseFrame(t, noncePayload.Nonce, nil))
	okFrame := cl.next(t)
	ok, err := protocol.DecodeAuthOkPayload(okFrame.Payload)
	if err != nil {
		t.Fatal(err)
	}
	if ok.MaxFrameBytes != protocol.MaxFrameBytes {
		t.Fatalf("maxFrameBytes=%d want %d", ok.MaxFrameBytes, protocol.MaxFrameBytes)
	}
	if ok.MaxMailboxBytes != 12345 {
		t.Fatalf("maxMailboxBytes=%d want configured 12345", ok.MaxMailboxBytes)
	}
	if ok.ServerTimeMs == 0 {
		t.Fatal("serverTimeMs is zero")
	}
}
