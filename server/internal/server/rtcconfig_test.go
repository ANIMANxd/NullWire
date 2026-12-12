package server_test

import (
	"context"
	"testing"
	"time"

	"nullwire/server/internal/protocol"
	"nullwire/server/internal/server"
	"nullwire/server/internal/turn"
)

type stubTurnProvider struct{}

func (stubTurnProvider) IceServersFor(_ context.Context, userKey string) ([]turn.IceServer, time.Duration, error) {
	return []turn.IceServer{
		{URL: "stun:stun.cloudflare.com:3478"},
		{URL: "stun:stun.l.google.com:19302"},
		{URL: "turn:127.0.0.1:3478?transport=udp", Username: "1735723200:" + userKey, Credential: "test-credential"},
	}, 12 * time.Hour, nil
}

func rtcConfigRequestFrame(t *testing.T, msgID [16]byte) *protocol.Frame {
	t.Helper()
	payload, err := protocol.AppendRTCConfigRequestPayload(nil)
	if err != nil {
		t.Fatal(err)
	}
	return &protocol.Frame{
		Version:        protocol.Version1,
		Type:           protocol.FrameTypeRTCConfig,
		MsgID:          msgID,
		TargetDeviceID: protocol.ZeroDeviceID,
		TimestampMs:    uint64(time.Now().UnixMilli()),
		Payload:        payload,
	}
}

// TestRTCConfigDelivery verifies RTC_CONFIG credentials are delivered to
// an authenticated peer (MsgID echoed, addressed to the requester), and
// that a pre-auth RTC_CONFIG attempt drops the socket with no disclosure.
func TestRTCConfigDelivery(t *testing.T) {
	alice := newTestDevice(t, 0x62)
	h := newHarness(t, func(c *server.Config) {
		c.TurnProvider = stubTurnProvider{}
	}, [][32]byte{alice.pub}, nil)

	cl := h.authenticate(t, alice, nil)
	reqID := randomID(t)
	cl.send(t, rtcConfigRequestFrame(t, reqID))

	resp := cl.next(t)
	if resp.Type != protocol.FrameTypeRTCConfig {
		t.Fatalf("response type = %v, want RTC_CONFIG", resp.Type)
	}
	if resp.MsgID != reqID {
		t.Fatal("response MsgID must echo the request MsgID")
	}
	if resp.TargetDeviceID != alice.deviceID {
		t.Fatal("response must be addressed to the requesting device")
	}
	p, err := protocol.DecodeRTCConfigPayload(resp.Payload)
	if err != nil {
		t.Fatal(err)
	}
	if p.IsRequest {
		t.Fatal("server response must not decode as a request")
	}
	if p.TTLSeconds != uint32((12 * time.Hour).Seconds()) {
		t.Fatalf("ttlSeconds = %d, want %d", p.TTLSeconds, uint32((12 * time.Hour).Seconds()))
	}
	if len(p.Servers) != 3 {
		t.Fatalf("servers = %d, want 3", len(p.Servers))
	}
	if p.Servers[0].URL != "stun:stun.cloudflare.com:3478" || p.Servers[1].URL != "stun:stun.l.google.com:19302" {
		t.Fatalf("STUN servers missing: %+v", p.Servers)
	}
	turnEntry := p.Servers[2]
	if turnEntry.Credential != "test-credential" {
		t.Fatalf("TURN credential not delivered: %+v", turnEntry)
	}
	// Credential username is scoped to the authenticated device ID.
	aliceHex := ""
	for _, b := range alice.deviceID {
		const hexdigits = "0123456789abcdef"
		aliceHex += string(hexdigits[b>>4]) + string(hexdigits[b&0xf])
	}
	if want := "1735723200:" + aliceHex; turnEntry.Username != want {
		t.Fatalf("username = %q, want device-scoped %q", turnEntry.Username, want)
	}

	// Pre-auth: an RTC_CONFIG request as the first frame must close the
	// socket (only AUTH_RESPONSE is accepted pre-auth) with no config leaked.
	raw := dialClient(t, h.wsURL())
	raw.next(t) // AUTH_CHALLENGE
	raw.send(t, rtcConfigRequestFrame(t, randomID(t)))
	frames := raw.collectUntilClosed(t)
	for _, f := range frames {
		if f.Type == protocol.FrameTypeRTCConfig {
			t.Fatal("RTC_CONFIG leaked before authentication")
		}
	}
}
