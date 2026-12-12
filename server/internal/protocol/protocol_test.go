package protocol_test

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"

	"nullwire/server/internal/protocol"
)

// Direct unit tests for encoder-side validation and boundary behaviour that
// the shared golden vectors (vectors_test.go) do not cover. Vector-level
// valid/malformed cases live in protocol/vectors/frames.json.

func mustHex16(t *testing.T, s string) [16]byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 16 {
		t.Fatalf("bad 16-byte hex %q: len=%d err=%v", s, len(b), err)
	}
	var out [16]byte
	copy(out[:], b)
	return out
}

func TestEncodeRejectsUnsupportedVersion(t *testing.T) {
	f := &protocol.Frame{Version: 0x02, Type: protocol.FrameTypePing, Payload: nil}
	if _, err := protocol.EncodeFrame(f); err == nil || !strings.Contains(err.Error(), "unsupported version") {
		t.Fatalf("expected unsupported version error, got %v", err)
	}
}

func TestEncodeRejectsUnknownFrameType(t *testing.T) {
	f := &protocol.Frame{Version: protocol.Version1, Type: protocol.FrameType(0x7F)}
	if _, err := protocol.EncodeFrame(f); err == nil || !strings.Contains(err.Error(), "unknown frame type") {
		t.Fatalf("expected unknown frame type error, got %v", err)
	}
}

func TestEncodeRejectsOversizedPayload(t *testing.T) {
	f := &protocol.Frame{
		Version: protocol.Version1,
		Type:    protocol.FrameTypeMsgSend,
		Payload: make([]byte, protocol.MaxPayloadLen+1),
	}
	if _, err := protocol.EncodeFrame(f); err == nil || !strings.Contains(err.Error(), "payload length exceeds maximum") {
		t.Fatalf("expected payload length exceeds maximum error, got %v", err)
	}
}

func TestAppendFrameReusesDstPrefix(t *testing.T) {
	f := &protocol.Frame{
		Version:        protocol.Version1,
		Type:           protocol.FrameTypePing,
		MsgID:          mustHex16(t, "000102030405060708090a0b0c0d0e0f"),
		TargetDeviceID: protocol.ZeroDeviceID,
		TimestampMs:    42,
	}
	out, err := protocol.AppendFrame([]byte{0xAA, 0xBB}, f)
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 2+protocol.HeaderSize {
		t.Fatalf("len = %d, want %d", len(out), 2+protocol.HeaderSize)
	}
	if out[0] != 0xAA || out[1] != 0xBB {
		t.Fatal("dst prefix not preserved")
	}
	decoded, err := protocol.DecodeFrame(out[2:])
	if err != nil {
		t.Fatal(err)
	}
	if decoded.MsgID != f.MsgID || decoded.TimestampMs != 42 || len(decoded.Payload) != 0 {
		t.Fatalf("unexpected decoded frame: %+v", decoded)
	}
}

func TestMaxPayloadBoundaryRoundTrip(t *testing.T) {
	// MSG_SEND envelope sized so the payload is exactly MaxPayloadLen.
	envelope := make([]byte, protocol.MaxPayloadLen-protocol.SizeMsgEnvelopeFixed)
	for i := range envelope {
		envelope[i] = byte(i)
	}
	var sender [16]byte
	for i := range sender {
		sender[i] = byte(0xA0 + i)
	}
	payload, err := protocol.AppendMsgSendPayload(nil, protocol.MsgEnvelopePayload{SenderDeviceID: sender, Envelope: envelope})
	if err != nil {
		t.Fatal(err)
	}
	if len(payload) != protocol.MaxPayloadLen {
		t.Fatalf("payload len = %d, want %d", len(payload), protocol.MaxPayloadLen)
	}
	f := &protocol.Frame{
		Version:        protocol.Version1,
		Type:           protocol.FrameTypeMsgSend,
		MsgID:          mustHex16(t, "101112131415161718191a1b1c1d1e1f"),
		TargetDeviceID: protocol.ZeroDeviceID,
		TimestampMs:    1735689600000,
		Payload:        payload,
	}
	enc, err := protocol.EncodeFrame(f)
	if err != nil {
		t.Fatal(err)
	}
	if len(enc) != protocol.MaxFrameBytes {
		t.Fatalf("frame len = %d, want %d", len(enc), protocol.MaxFrameBytes)
	}
	dec, err := protocol.DecodeFrame(enc)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(dec.Payload, payload) {
		t.Fatal("max-payload round trip payload mismatch")
	}
	// One byte larger must be rejected at envelope encode time.
	over := protocol.MsgEnvelopePayload{SenderDeviceID: sender, Envelope: make([]byte, len(envelope)+1)}
	if _, err := protocol.AppendMsgSendPayload(nil, over); err == nil {
		t.Fatal("expected envelope-too-large error")
	}
}

func TestPayloadEncodersRejectInvalidEnumValues(t *testing.T) {
	var id [16]byte
	if _, err := protocol.AppendMsgAckPayload(nil, protocol.MsgAckPayload{AckedMsgID: id, Status: protocol.MsgAckStatus(0x09)}); err == nil || !strings.Contains(err.Error(), "invalid MSG_ACK status") {
		t.Fatalf("expected invalid MSG_ACK status, got %v", err)
	}
	if _, err := protocol.AppendRTCSignalPayload(nil, protocol.RTCSignalPayload{Subtype: protocol.RTCSignalSubtype(0x7F)}); err == nil || !strings.Contains(err.Error(), "invalid RTC signal subtype") {
		t.Fatalf("expected invalid RTC signal subtype, got %v", err)
	}
}

func TestPreKeyBundleEncoderRejectsTwoOPKs(t *testing.T) {
	p := protocol.PreKeyUploadPayload{
		OneTimePreKeys: []protocol.OneTimePreKey{{}, {}},
	}
	if _, err := protocol.AppendPreKeyBundlePayload(nil, p); err == nil || !strings.Contains(err.Error(), "prekey bundle exceeds one one-time prekey") {
		t.Fatalf("expected bundle OPK error, got %v", err)
	}
	// The same value is legal as an upload (cap 100).
	if _, err := protocol.AppendPreKeyUploadPayload(nil, p); err != nil {
		t.Fatalf("upload with 2 OPKs should encode: %v", err)
	}
}

func TestParseFrameTypeRoundTrip(t *testing.T) {
	names := []string{
		"AUTH_CHALLENGE", "AUTH_RESPONSE", "AUTH_OK", "PREKEY_UPLOAD",
		"PREKEY_FETCH", "PREKEY_BUNDLE", "MSG_SEND", "MSG_DELIVER", "MSG_ACK",
		"RTC_SIGNAL", "PUSH_REGISTER", "PING", "PONG", "ERROR",
	}
	for _, name := range names {
		ft, ok := protocol.ParseFrameType(name)
		if !ok {
			t.Errorf("ParseFrameType(%q) not ok", name)
			continue
		}
		if ft.String() != name {
			t.Errorf("FrameType.String() = %q, want %q", ft.String(), name)
		}
	}
	if _, ok := protocol.ParseFrameType("NOPE"); ok {
		t.Error("ParseFrameType(NOPE) unexpectedly ok")
	}
	if protocol.FrameType(0x7F).String() != "UNKNOWN" || protocol.FrameType(0x7F).Valid() {
		t.Error("unknown frame type should be UNKNOWN/invalid")
	}
}
