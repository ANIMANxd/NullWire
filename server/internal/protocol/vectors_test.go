package protocol_test

// Golden-vector tests: load protocol/vectors/frames.json (the cross-language
// contract shared with client/src/protocol) and assert, for every valid
// vector, exact header/payload decoding plus byte-for-byte re-encoding, and
// for every malformed vector, rejection at the stated stage.

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"nullwire/server/internal/protocol"
)

type vectorsFile struct {
	Version     int               `json:"version"`
	Description string            `json:"description"`
	Valid       []validVector     `json:"valid"`
	Malformed   []malformedVector `json:"malformed"`
}

type validVector struct {
	Name              string         `json:"name"`
	FrameTypeName     string         `json:"frameType"`
	Version           int            `json:"version"`
	MsgIDHex          string         `json:"msgIdHex"`
	TargetDeviceIDHex string         `json:"targetDeviceIdHex"`
	TimestampMs       uint64         `json:"timestampMs"`
	PayloadHex        string         `json:"payloadHex"`
	FrameHex          string         `json:"frameHex"`
	Payload           map[string]any `json:"payload"`
}

type malformedVector struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Stage       string `json:"stage"`
	FrameHex    string `json:"frameHex"`
	ExpectError string `json:"expectError"`
}

func loadVectors(t *testing.T) vectorsFile {
	t.Helper()
	// Test working directory is the package directory; walk up to the repo
	// root looking for protocol/vectors/frames.json.
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 8; i++ {
		candidate := filepath.Join(dir, "protocol", "vectors", "frames.json")
		if data, err := os.ReadFile(candidate); err == nil {
			var vf vectorsFile
			if err := json.Unmarshal(data, &vf); err != nil {
				t.Fatalf("parse %s: %v", candidate, err)
			}
			return vf
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	t.Fatal("protocol/vectors/frames.json not found walking up from package dir")
	return vectorsFile{}
}

func decodeHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hex %q: %v", s, err)
	}
	return b
}

func hexField(t *testing.T, payload map[string]any, key string) string {
	t.Helper()
	v, ok := payload[key].(string)
	if !ok {
		t.Fatalf("payload field %q missing/not a string: %v", key, payload[key])
	}
	return v
}

func numField(t *testing.T, payload map[string]any, key string) uint64 {
	t.Helper()
	f, ok := payload[key].(float64)
	if !ok {
		t.Fatalf("payload field %q missing/not a number: %v (%T)", key, payload[key], payload[key])
	}
	return uint64(f)
}

func assertFixedHex(t *testing.T, what string, got []byte, wantHex string) {
	t.Helper()
	want := decodeHex(t, wantHex)
	if !bytes.Equal(got, want) {
		t.Fatalf("%s mismatch:\n got %x\nwant %x", what, got, want)
	}
}

// encodePayloadForType re-encodes the decoded payload value via the typed
// encoder for ft. It returns the payload bytes for byte-for-byte comparison.
func encodePayloadForType(t *testing.T, ft protocol.FrameType, f protocol.Frame) []byte {
	t.Helper()
	var (
		out []byte
		err error
	)
	switch ft {
	case protocol.FrameTypeAuthChallenge:
		p, e := protocol.DecodeAuthChallengePayload(f.Payload)
		if e != nil {
			t.Fatal(e)
		}
		out, err = protocol.AppendAuthChallengePayload(nil, p)
	case protocol.FrameTypeAuthResponse:
		p, e := protocol.DecodeAuthResponsePayload(f.Payload)
		if e != nil {
			t.Fatal(e)
		}
		out, err = protocol.AppendAuthResponsePayload(nil, p)
	case protocol.FrameTypeAuthOK:
		p, e := protocol.DecodeAuthOkPayload(f.Payload)
		if e != nil {
			t.Fatal(e)
		}
		out, err = protocol.AppendAuthOkPayload(nil, p)
	case protocol.FrameTypePreKeyUpload:
		p, e := protocol.DecodePreKeyUploadPayload(f.Payload)
		if e != nil {
			t.Fatal(e)
		}
		out, err = protocol.AppendPreKeyUploadPayload(nil, p)
	case protocol.FrameTypePreKeyBundle:
		p, e := protocol.DecodePreKeyBundlePayload(f.Payload)
		if e != nil {
			t.Fatal(e)
		}
		out, err = protocol.AppendPreKeyBundlePayload(nil, p)
	case protocol.FrameTypePreKeyFetch:
		p, e := protocol.DecodePreKeyFetchPayload(f.Payload)
		if e != nil {
			t.Fatal(e)
		}
		out, err = protocol.AppendPreKeyFetchPayload(nil, p)
	case protocol.FrameTypeMsgSend:
		p, e := protocol.DecodeMsgSendPayload(f.Payload)
		if e != nil {
			t.Fatal(e)
		}
		out, err = protocol.AppendMsgSendPayload(nil, p)
	case protocol.FrameTypeMsgDeliver:
		p, e := protocol.DecodeMsgDeliverPayload(f.Payload)
		if e != nil {
			t.Fatal(e)
		}
		out, err = protocol.AppendMsgDeliverPayload(nil, p)
	case protocol.FrameTypeMsgAck:
		p, e := protocol.DecodeMsgAckPayload(f.Payload)
		if e != nil {
			t.Fatal(e)
		}
		out, err = protocol.AppendMsgAckPayload(nil, p)
	case protocol.FrameTypeRTCSignal:
		p, e := protocol.DecodeRTCSignalPayload(f.Payload)
		if e != nil {
			t.Fatal(e)
		}
		out, err = protocol.AppendRTCSignalPayload(nil, p)
	case protocol.FrameTypePushRegister:
		p, e := protocol.DecodePushRegisterPayload(f.Payload)
		if e != nil {
			t.Fatal(e)
		}
		out, err = protocol.AppendPushRegisterPayload(nil, p)
	case protocol.FrameTypePing:
		p, e := protocol.DecodePingPayload(f.Payload)
		if e != nil {
			t.Fatal(e)
		}
		out, err = protocol.AppendPingPayload(nil, p)
	case protocol.FrameTypePong:
		p, e := protocol.DecodePongPayload(f.Payload)
		if e != nil {
			t.Fatal(e)
		}
		out, err = protocol.AppendPongPayload(nil, p)
	case protocol.FrameTypeError:
		p, e := protocol.DecodeErrorPayload(f.Payload)
		if e != nil {
			t.Fatal(e)
		}
		out, err = protocol.AppendErrorPayload(nil, p)
	case protocol.FrameTypeRTCConfig:
		p, e := protocol.DecodeRTCConfigPayload(f.Payload)
		if e != nil {
			t.Fatal(e)
		}
		out, err = protocol.AppendRTCConfigPayload(nil, p)
	default:
		t.Fatalf("no payload encoder for %v", ft)
	}
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func checkPreKeyFields(t *testing.T, payload map[string]any, p protocol.PreKeyPayload, ft protocol.FrameType) {
	t.Helper()
	assertFixedHex(t, "identityEd25519PubKeyHex", p.IdentityEd25519PubKey[:], hexField(t, payload, "identityEd25519PubKeyHex"))
	assertFixedHex(t, "identityX25519PubKeyHex", p.IdentityX25519PubKey[:], hexField(t, payload, "identityX25519PubKeyHex"))
	assertFixedHex(t, "signedPreKeyPubKeyHex", p.SignedPreKeyPubKey[:], hexField(t, payload, "signedPreKeyPubKeyHex"))
	assertFixedHex(t, "signedPreKeySignatureHex", p.SignedPreKeySignature[:], hexField(t, payload, "signedPreKeySignatureHex"))
	rawOPKs, ok := payload["oneTimePreKeys"].([]any)
	if !ok {
		t.Fatalf("oneTimePreKeys missing/not an array: %T", payload["oneTimePreKeys"])
	}
	if len(rawOPKs) != len(p.OneTimePreKeys) {
		t.Fatalf("%s: decoded %d OPKs, vector expects %d", ft, len(p.OneTimePreKeys), len(rawOPKs))
	}
	for i, raw := range rawOPKs {
		entry, ok := raw.(map[string]any)
		if !ok {
			t.Fatalf("oneTimePreKeys[%d] not an object", i)
		}
		assertFixedHex(t, fmt.Sprintf("oneTimePreKeys[%d].keyIdHex", i), p.OneTimePreKeys[i].KeyID[:], hexField(t, entry, "keyIdHex"))
		assertFixedHex(t, fmt.Sprintf("oneTimePreKeys[%d].pubKeyHex", i), p.OneTimePreKeys[i].PubKey[:], hexField(t, entry, "pubKeyHex"))
	}
}

// checkPayloadFields asserts the typed payload decoded fields against the
// vector's expected payload object.
func checkPayloadFields(t *testing.T, v validVector, f protocol.Frame) {
	t.Helper()
	payload := v.Payload
	if payload == nil {
		payload = map[string]any{}
	}
	switch f.Type {
	case protocol.FrameTypeAuthChallenge:
		p, err := protocol.DecodeAuthChallengePayload(f.Payload)
		if err != nil {
			t.Fatal(err)
		}
		assertFixedHex(t, "nonceHex", p.Nonce[:], hexField(t, payload, "nonceHex"))
	case protocol.FrameTypeAuthResponse:
		p, err := protocol.DecodeAuthResponsePayload(f.Payload)
		if err != nil {
			t.Fatal(err)
		}
		assertFixedHex(t, "deviceIdHex", p.DeviceID[:], hexField(t, payload, "deviceIdHex"))
		assertFixedHex(t, "ed25519PubKeyHex", p.Ed25519PubKey[:], hexField(t, payload, "ed25519PubKeyHex"))
		assertFixedHex(t, "signatureHex", p.Signature[:], hexField(t, payload, "signatureHex"))
		invite := payload["inviteTokenHex"]
		if invite == nil {
			if p.HasInviteToken {
				t.Fatal("inviteTokenHex is null but decoder found an invite token")
			}
		} else {
			inviteHex, ok := invite.(string)
			if !ok {
				t.Fatalf("inviteTokenHex not a string/null: %T", invite)
			}
			if !p.HasInviteToken {
				t.Fatal("inviteTokenHex present but decoder found no invite token")
			}
			assertFixedHex(t, "inviteTokenHex", p.InviteToken[:], inviteHex)
		}
	case protocol.FrameTypeAuthOK:
		p, err := protocol.DecodeAuthOkPayload(f.Payload)
		if err != nil {
			t.Fatal(err)
		}
		if uint64(p.MaxFrameBytes) != numField(t, payload, "maxFrameBytes") {
			t.Fatalf("maxFrameBytes = %d, want %v", p.MaxFrameBytes, payload["maxFrameBytes"])
		}
		if uint64(p.MaxMailboxBytes) != numField(t, payload, "maxMailboxBytes") {
			t.Fatalf("maxMailboxBytes = %d, want %v", p.MaxMailboxBytes, payload["maxMailboxBytes"])
		}
		if p.ServerTimeMs != numField(t, payload, "serverTimeMs") {
			t.Fatalf("serverTimeMs = %d, want %v", p.ServerTimeMs, payload["serverTimeMs"])
		}
	case protocol.FrameTypePreKeyUpload:
		p, err := protocol.DecodePreKeyUploadPayload(f.Payload)
		if err != nil {
			t.Fatal(err)
		}
		checkPreKeyFields(t, payload, p, f.Type)
	case protocol.FrameTypePreKeyBundle:
		p, err := protocol.DecodePreKeyBundlePayload(f.Payload)
		if err != nil {
			t.Fatal(err)
		}
		checkPreKeyFields(t, payload, p, f.Type)
	case protocol.FrameTypePreKeyFetch:
		if _, err := protocol.DecodePreKeyFetchPayload(f.Payload); err != nil {
			t.Fatal(err)
		}
	case protocol.FrameTypeMsgSend, protocol.FrameTypeMsgDeliver:
		var p protocol.MsgEnvelopePayload
		var err error
		if f.Type == protocol.FrameTypeMsgSend {
			p, err = protocol.DecodeMsgSendPayload(f.Payload)
		} else {
			p, err = protocol.DecodeMsgDeliverPayload(f.Payload)
		}
		if err != nil {
			t.Fatal(err)
		}
		assertFixedHex(t, "senderDeviceIdHex", p.SenderDeviceID[:], hexField(t, payload, "senderDeviceIdHex"))
		assertFixedHex(t, "envelopeHex", p.Envelope, hexField(t, payload, "envelopeHex"))
	case protocol.FrameTypeMsgAck:
		p, err := protocol.DecodeMsgAckPayload(f.Payload)
		if err != nil {
			t.Fatal(err)
		}
		assertFixedHex(t, "ackedMsgIdHex", p.AckedMsgID[:], hexField(t, payload, "ackedMsgIdHex"))
		if p.Status.String() != hexField(t, payload, "status") {
			t.Fatalf("status = %v, want %v", p.Status, payload["status"])
		}
	case protocol.FrameTypeRTCSignal:
		p, err := protocol.DecodeRTCSignalPayload(f.Payload)
		if err != nil {
			t.Fatal(err)
		}
		if p.Subtype.String() != hexField(t, payload, "subtype") {
			t.Fatalf("subtype = %v, want %v", p.Subtype, payload["subtype"])
		}
		assertFixedHex(t, "encryptedPayloadHex", p.EncryptedPayload, hexField(t, payload, "encryptedPayloadHex"))
	case protocol.FrameTypePushRegister:
		p, err := protocol.DecodePushRegisterPayload(f.Payload)
		if err != nil {
			t.Fatal(err)
		}
		if p.Endpoint != hexField(t, payload, "endpoint") {
			t.Fatalf("endpoint = %q, want %q", p.Endpoint, payload["endpoint"])
		}
		assertFixedHex(t, "p256dhHex", p.P256dh[:], hexField(t, payload, "p256dhHex"))
		assertFixedHex(t, "authHex", p.Auth[:], hexField(t, payload, "authHex"))
	case protocol.FrameTypePing:
		if _, err := protocol.DecodePingPayload(f.Payload); err != nil {
			t.Fatal(err)
		}
	case protocol.FrameTypePong:
		if _, err := protocol.DecodePongPayload(f.Payload); err != nil {
			t.Fatal(err)
		}
	case protocol.FrameTypeError:
		p, err := protocol.DecodeErrorPayload(f.Payload)
		if err != nil {
			t.Fatal(err)
		}
		if uint64(p.Code) != numField(t, payload, "code") {
			t.Fatalf("code = %d, want %v", p.Code, payload["code"])
		}
		if p.Reason != hexField(t, payload, "reason") {
			t.Fatalf("reason = %q, want %q", p.Reason, payload["reason"])
		}
	case protocol.FrameTypeRTCConfig:
		p, err := protocol.DecodeRTCConfigPayload(f.Payload)
		if err != nil {
			t.Fatal(err)
		}
		wantRequest, _ := payload["isRequest"].(bool)
		if p.IsRequest != wantRequest {
			t.Fatalf("isRequest = %v, want %v", p.IsRequest, wantRequest)
		}
		if !wantRequest {
			if uint64(p.TTLSeconds) != numField(t, payload, "ttlSeconds") {
				t.Fatalf("ttlSeconds = %d, want %v", p.TTLSeconds, payload["ttlSeconds"])
			}
			rawServers, ok := payload["servers"].([]any)
			if !ok {
				t.Fatalf("servers missing/not an array: %T", payload["servers"])
			}
			if len(p.Servers) != len(rawServers) {
				t.Fatalf("decoded %d servers, vector expects %d", len(p.Servers), len(rawServers))
			}
			for i, raw := range rawServers {
				entry, ok := raw.(map[string]any)
				if !ok {
					t.Fatalf("servers[%d] not an object", i)
				}
				if p.Servers[i].URL != hexField(t, entry, "url") {
					t.Fatalf("servers[%d].url = %q, want %q", i, p.Servers[i].URL, entry["url"])
				}
				if p.Servers[i].Username != hexField(t, entry, "username") {
					t.Fatalf("servers[%d].username = %q, want %q", i, p.Servers[i].Username, entry["username"])
				}
				if p.Servers[i].Credential != hexField(t, entry, "credential") {
					t.Fatalf("servers[%d].credential mismatch", i)
				}
			}
		}
	default:
		t.Fatalf("unhandled frame type %v", f.Type)
	}
}

func TestGoldenVectorsValid(t *testing.T) {
	vf := loadVectors(t)
	if len(vf.Valid) == 0 {
		t.Fatal("no valid vectors")
	}
	seenTypes := map[protocol.FrameType]bool{}
	for _, v := range vf.Valid {
		t.Run(v.Name, func(t *testing.T) {
			ft, ok := protocol.ParseFrameType(v.FrameTypeName)
			if !ok {
				t.Fatalf("unknown frameType name %q", v.FrameTypeName)
			}
			seenTypes[ft] = true

			frameBytes := decodeHex(t, v.FrameHex)
			// Cross-check the vector's own header/payload split.
			if len(frameBytes) != protocol.HeaderSize+len(decodeHex(t, v.PayloadHex)) {
				t.Fatalf("frameHex length %d inconsistent with payloadHex", len(frameBytes))
			}

			f, err := protocol.DecodeFrame(frameBytes)
			if err != nil {
				t.Fatalf("DecodeFrame: %v", err)
			}
			if int(f.Version) != v.Version {
				t.Fatalf("version = %d, want %d", f.Version, v.Version)
			}
			if f.Type != ft {
				t.Fatalf("type = %v (%s), want %v (%s)", f.Type, f.Type, ft, v.FrameTypeName)
			}
			assertFixedHex(t, "msgIdHex", f.MsgID[:], v.MsgIDHex)
			assertFixedHex(t, "targetDeviceIdHex", f.TargetDeviceID[:], v.TargetDeviceIDHex)
			if f.TimestampMs != v.TimestampMs {
				t.Fatalf("timestampMs = %d, want %d", f.TimestampMs, v.TimestampMs)
			}
			assertFixedHex(t, "payloadHex", f.Payload, v.PayloadHex)

			// Typed payload fields + payload-level re-encode.
			checkPayloadFields(t, v, f)
			rePayload := encodePayloadForType(t, ft, f)
			assertFixedHex(t, "re-encoded payload", rePayload, v.PayloadHex)

			// Frame-level re-encode must be byte-for-byte identical.
			reFrame, err := protocol.EncodeFrame(&f)
			if err != nil {
				t.Fatalf("EncodeFrame: %v", err)
			}
			if !bytes.Equal(reFrame, frameBytes) {
				t.Fatalf("re-encoded frame mismatch:\n got %x\nwant %x", reFrame, frameBytes)
			}
		})
	}
	// Every FrameType in the §3 registry must have at least one vector.
	for ft := protocol.FrameTypeAuthChallenge; ft <= protocol.FrameTypeRTCConfig; ft++ {
		if !seenTypes[ft] {
			t.Errorf("no valid vector for frame type %s", ft)
		}
	}
}

func TestGoldenVectorsMalformed(t *testing.T) {
	vf := loadVectors(t)
	if len(vf.Malformed) == 0 {
		t.Fatal("no malformed vectors")
	}
	for _, m := range vf.Malformed {
		t.Run(m.Name, func(t *testing.T) {
			frameBytes := decodeHex(t, m.FrameHex)
			switch m.Stage {
			case "frame":
				if _, err := protocol.DecodeFrame(frameBytes); err == nil {
					t.Fatalf("DecodeFrame unexpectedly succeeded for malformed vector %q (%s)", m.Name, m.Description)
				} else if !strings.Contains(err.Error(), m.ExpectError) {
					t.Fatalf("DecodeFrame error %q does not contain expectError %q", err.Error(), m.ExpectError)
				}
			case "payload":
				f, err := protocol.DecodeFrame(frameBytes)
				if err != nil {
					t.Fatalf("DecodeFrame should succeed for payload-stage vector, got %v", err)
				}
				if err := protocol.ValidatePayload(&f); err == nil {
					t.Fatalf("ValidatePayload unexpectedly succeeded for malformed vector %q (%s)", m.Name, m.Description)
				} else if !strings.Contains(err.Error(), m.ExpectError) {
					t.Fatalf("ValidatePayload error %q does not contain expectError %q", err.Error(), m.ExpectError)
				}
			default:
				t.Fatalf("unknown stage %q", m.Stage)
			}
		})
	}
}
