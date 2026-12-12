package protocol

// Payload codecs for docs/PROTOCOL.md §4. Every payload is exact-length
// unless the section states otherwise: decoders reject truncated payloads and
// trailing bytes. Encoders validate before appending anything, so a failed
// encode appends nothing. Variable-length fields (message envelopes, RTC
// ciphertext, push endpoints) are length-checked before any slicing.
//
// Error substrings are part of the cross-language contract and match the
// TypeScript codec in client/src/protocol/payload.ts.

import (
	"encoding/binary"
	"fmt"
	"unicode/utf8"
)

// Payload size limits (docs/PROTOCOL.md §1, §4).
const (
	SizeNonce                = 32
	SizeEd25519PubKey        = 32
	SizeEd25519Signature     = 64
	SizeInviteToken          = 32
	SizeAuthResponseNoInvite = 16 + 32 + 64 // 112
	SizeAuthResponseInvite   = SizeAuthResponseNoInvite + SizeInviteToken

	SizeAuthOK = 4 + 4 + 8 // 16

	SizePreKeyFixed         = 32 + 32 + 32 + 64 + 2 // 162
	SizeOneTimePreKey       = 16 + 32               // keyId || pubKey
	MaxOneTimePreKeysUpload = 100
	MaxOneTimePreKeysBundle = 1

	SizeMsgEnvelopeFixed = 16 + 4 // senderDeviceID || envelopeLen

	SizeMsgAck = 16 + 1 // 17

	SizeP256dh         = 65
	SizePushAuth       = 16
	MaxPushEndpointLen = 4096

	MaxErrorReasonLen = 256
)

// ---- §4.1 AUTH_CHALLENGE -------------------------------------------------

// AuthChallengePayload is the 32-byte server nonce payload.
type AuthChallengePayload struct {
	Nonce [SizeNonce]byte
}

// AppendAuthChallengePayload appends the §4.1 payload to dst.
func AppendAuthChallengePayload(dst []byte, p AuthChallengePayload) ([]byte, error) {
	return append(dst, p.Nonce[:]...), nil
}

// DecodeAuthChallengePayload parses a §4.1 payload.
func DecodeAuthChallengePayload(buf []byte) (AuthChallengePayload, error) {
	var p AuthChallengePayload
	if err := expectPayloadLen(buf, SizeNonce, FrameTypeAuthChallenge); err != nil {
		return p, err
	}
	copy(p.Nonce[:], buf)
	return p, nil
}

// ---- §4.2 AUTH_RESPONSE --------------------------------------------------

// AuthResponsePayload is the client authentication proof. HasInviteToken
// selects the 144-byte form; InviteToken is ignored when false.
type AuthResponsePayload struct {
	DeviceID       [16]byte
	Ed25519PubKey  [SizeEd25519PubKey]byte
	Signature      [SizeEd25519Signature]byte
	InviteToken    [SizeInviteToken]byte
	HasInviteToken bool
}

// AppendAuthResponsePayload appends the §4.2 payload to dst.
func AppendAuthResponsePayload(dst []byte, p AuthResponsePayload) ([]byte, error) {
	dst = append(dst, p.DeviceID[:]...)
	dst = append(dst, p.Ed25519PubKey[:]...)
	dst = append(dst, p.Signature[:]...)
	if p.HasInviteToken {
		dst = append(dst, p.InviteToken[:]...)
	}
	return dst, nil
}

// DecodeAuthResponsePayload parses a §4.2 payload. Invite presence is
// determined by exact length (112 = absent, 144 = present).
func DecodeAuthResponsePayload(buf []byte) (AuthResponsePayload, error) {
	var p AuthResponsePayload
	if len(buf) != SizeAuthResponseNoInvite && len(buf) != SizeAuthResponseInvite {
		return p, invalidLenErr(FrameTypeAuthResponse, len(buf))
	}
	copy(p.DeviceID[:], buf[0:16])
	copy(p.Ed25519PubKey[:], buf[16:48])
	copy(p.Signature[:], buf[48:112])
	if len(buf) == SizeAuthResponseInvite {
		p.HasInviteToken = true
		copy(p.InviteToken[:], buf[112:144])
	}
	return p, nil
}

// ---- §4.3 AUTH_OK --------------------------------------------------------

// AuthOkPayload advertises the server limits after authentication.
type AuthOkPayload struct {
	MaxFrameBytes   uint32
	MaxMailboxBytes uint32
	ServerTimeMs    uint64
}

// AppendAuthOkPayload appends the §4.3 payload to dst.
func AppendAuthOkPayload(dst []byte, p AuthOkPayload) ([]byte, error) {
	var b [SizeAuthOK]byte
	binary.BigEndian.PutUint32(b[0:4], p.MaxFrameBytes)
	binary.BigEndian.PutUint32(b[4:8], p.MaxMailboxBytes)
	binary.BigEndian.PutUint64(b[8:16], p.ServerTimeMs)
	return append(dst, b[:]...), nil
}

// DecodeAuthOkPayload parses a §4.3 payload.
func DecodeAuthOkPayload(buf []byte) (AuthOkPayload, error) {
	var p AuthOkPayload
	if err := expectPayloadLen(buf, SizeAuthOK, FrameTypeAuthOK); err != nil {
		return p, err
	}
	p.MaxFrameBytes = binary.BigEndian.Uint32(buf[0:4])
	p.MaxMailboxBytes = binary.BigEndian.Uint32(buf[4:8])
	p.ServerTimeMs = binary.BigEndian.Uint64(buf[8:16])
	return p, nil
}

// ---- §4.4/§4.6 PREKEY_UPLOAD / PREKEY_BUNDLE -----------------------------

// OneTimePreKey is one keyId || pubKey entry in a prekey payload.
type OneTimePreKey struct {
	KeyID  [16]byte
	PubKey [32]byte
}

// PreKeyPayload is the shared §4.4/§4.6 layout. The upload and bundle forms
// differ only in the maximum permitted one-time prekey count, enforced by
// their respective Append/Decode functions.
type PreKeyPayload struct {
	IdentityEd25519PubKey [32]byte
	IdentityX25519PubKey  [32]byte
	SignedPreKeyPubKey    [32]byte
	SignedPreKeySignature [64]byte
	OneTimePreKeys        []OneTimePreKey
}

// PreKeyUploadPayload and PreKeyBundlePayload alias PreKeyPayload: the wire
// layout is identical, only the count cap differs (see §4.4 vs §4.6).
type PreKeyUploadPayload = PreKeyPayload
type PreKeyBundlePayload = PreKeyPayload

func appendPreKeyPayload(dst []byte, p PreKeyPayload, maxOPK int, ft FrameType) ([]byte, error) {
	if len(p.OneTimePreKeys) > maxOPK {
		if ft == FrameTypePreKeyBundle {
			return dst, fmt.Errorf("%w: prekey bundle exceeds one one-time prekey: %d > %d", ErrInvalidPayload, len(p.OneTimePreKeys), maxOPK)
		}
		return dst, fmt.Errorf("%w: one-time prekey count exceeds maximum: %d > %d", ErrInvalidPayload, len(p.OneTimePreKeys), maxOPK)
	}
	dst = append(dst, p.IdentityEd25519PubKey[:]...)
	dst = append(dst, p.IdentityX25519PubKey[:]...)
	dst = append(dst, p.SignedPreKeyPubKey[:]...)
	dst = append(dst, p.SignedPreKeySignature[:]...)
	var count [2]byte
	binary.BigEndian.PutUint16(count[:], uint16(len(p.OneTimePreKeys)))
	dst = append(dst, count[:]...)
	for _, opk := range p.OneTimePreKeys {
		dst = append(dst, opk.KeyID[:]...)
		dst = append(dst, opk.PubKey[:]...)
	}
	return dst, nil
}

func decodePreKeyPayload(buf []byte, maxOPK int, ft FrameType) (PreKeyPayload, error) {
	var p PreKeyPayload
	if len(buf) < SizePreKeyFixed {
		return p, invalidLenErr(ft, len(buf))
	}
	copy(p.IdentityEd25519PubKey[:], buf[0:32])
	copy(p.IdentityX25519PubKey[:], buf[32:64])
	copy(p.SignedPreKeyPubKey[:], buf[64:96])
	copy(p.SignedPreKeySignature[:], buf[96:160])
	count := int(binary.BigEndian.Uint16(buf[160:162]))
	if count > maxOPK {
		if ft == FrameTypePreKeyBundle {
			return p, fmt.Errorf("%w: prekey bundle exceeds one one-time prekey: %d > %d", ErrInvalidPayload, count, maxOPK)
		}
		return p, fmt.Errorf("%w: one-time prekey count exceeds maximum: %d > %d", ErrInvalidPayload, count, maxOPK)
	}
	if len(buf) != SizePreKeyFixed+count*SizeOneTimePreKey {
		return p, invalidLenErr(ft, len(buf))
	}
	if count > 0 {
		p.OneTimePreKeys = make([]OneTimePreKey, 0, count)
	}
	for i := 0; i < count; i++ {
		off := SizePreKeyFixed + i*SizeOneTimePreKey
		var opk OneTimePreKey
		copy(opk.KeyID[:], buf[off:off+16])
		copy(opk.PubKey[:], buf[off+16:off+48])
		p.OneTimePreKeys = append(p.OneTimePreKeys, opk)
	}
	return p, nil
}

// AppendPreKeyUploadPayload appends a §4.4 payload (max 100 one-time prekeys).
func AppendPreKeyUploadPayload(dst []byte, p PreKeyUploadPayload) ([]byte, error) {
	return appendPreKeyPayload(dst, p, MaxOneTimePreKeysUpload, FrameTypePreKeyUpload)
}

// DecodePreKeyUploadPayload parses a §4.4 payload.
func DecodePreKeyUploadPayload(buf []byte) (PreKeyUploadPayload, error) {
	return decodePreKeyPayload(buf, MaxOneTimePreKeysUpload, FrameTypePreKeyUpload)
}

// AppendPreKeyBundlePayload appends a §4.6 payload (max 1 one-time prekey).
func AppendPreKeyBundlePayload(dst []byte, p PreKeyBundlePayload) ([]byte, error) {
	return appendPreKeyPayload(dst, p, MaxOneTimePreKeysBundle, FrameTypePreKeyBundle)
}

// DecodePreKeyBundlePayload parses a §4.6 payload.
func DecodePreKeyBundlePayload(buf []byte) (PreKeyBundlePayload, error) {
	return decodePreKeyPayload(buf, MaxOneTimePreKeysBundle, FrameTypePreKeyBundle)
}

// ---- §4.5 PREKEY_FETCH ---------------------------------------------------

// PreKeyFetchPayload is the empty §4.5 payload; the requested device is the
// header TargetDeviceID.
type PreKeyFetchPayload struct{}

// AppendPreKeyFetchPayload appends nothing (the §4.5 payload is empty).
func AppendPreKeyFetchPayload(dst []byte, _ PreKeyFetchPayload) ([]byte, error) {
	return dst, nil
}

// DecodePreKeyFetchPayload requires an exactly empty payload.
func DecodePreKeyFetchPayload(buf []byte) (PreKeyFetchPayload, error) {
	if err := expectPayloadLen(buf, 0, FrameTypePreKeyFetch); err != nil {
		return PreKeyFetchPayload{}, err
	}
	return PreKeyFetchPayload{}, nil
}

// ---- §4.7 MSG_SEND / MSG_DELIVER -----------------------------------------

// MsgEnvelopePayload is the shared §4.7 layout. Envelope aliases the input
// buffer on decode (no copy).
type MsgEnvelopePayload struct {
	SenderDeviceID [16]byte
	Envelope       []byte
}

func appendMsgEnvelopePayload(dst []byte, p MsgEnvelopePayload, ft FrameType) ([]byte, error) {
	if len(p.Envelope) > MaxPayloadLen-SizeMsgEnvelopeFixed {
		return dst, fmt.Errorf("%w: envelope too large for %s: %d", ErrInvalidPayload, ft, len(p.Envelope))
	}
	dst = append(dst, p.SenderDeviceID[:]...)
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], uint32(len(p.Envelope)))
	dst = append(dst, b[:]...)
	dst = append(dst, p.Envelope...)
	return dst, nil
}

func decodeMsgEnvelopePayload(buf []byte, ft FrameType) (MsgEnvelopePayload, error) {
	var p MsgEnvelopePayload
	if len(buf) < SizeMsgEnvelopeFixed {
		return p, invalidLenErr(ft, len(buf))
	}
	copy(p.SenderDeviceID[:], buf[0:16])
	envelopeLen := binary.BigEndian.Uint32(buf[16:20])
	if uint64(envelopeLen) != uint64(len(buf)-SizeMsgEnvelopeFixed) {
		return p, fmt.Errorf("%w: envelope length mismatch for %s: declared %d, present %d", ErrInvalidPayload, ft, envelopeLen, len(buf)-SizeMsgEnvelopeFixed)
	}
	p.Envelope = buf[SizeMsgEnvelopeFixed:]
	return p, nil
}

// AppendMsgSendPayload appends a §4.7 payload.
func AppendMsgSendPayload(dst []byte, p MsgEnvelopePayload) ([]byte, error) {
	return appendMsgEnvelopePayload(dst, p, FrameTypeMsgSend)
}

// DecodeMsgSendPayload parses a §4.7 MSG_SEND payload.
func DecodeMsgSendPayload(buf []byte) (MsgEnvelopePayload, error) {
	return decodeMsgEnvelopePayload(buf, FrameTypeMsgSend)
}

// AppendMsgDeliverPayload appends a §4.7 payload.
func AppendMsgDeliverPayload(dst []byte, p MsgEnvelopePayload) ([]byte, error) {
	return appendMsgEnvelopePayload(dst, p, FrameTypeMsgDeliver)
}

// DecodeMsgDeliverPayload parses a §4.7 MSG_DELIVER payload.
func DecodeMsgDeliverPayload(buf []byte) (MsgEnvelopePayload, error) {
	return decodeMsgEnvelopePayload(buf, FrameTypeMsgDeliver)
}

// ---- §4.8 MSG_ACK --------------------------------------------------------

// MsgAckStatus is the §4.8 status byte.
type MsgAckStatus byte

// MsgAckStatus values.
const (
	MsgAckDelivered MsgAckStatus = 0x00
	MsgAckRejected  MsgAckStatus = 0x01
)

// String returns "DELIVERED"/"REJECTED", or "UNKNOWN".
func (s MsgAckStatus) String() string {
	switch s {
	case MsgAckDelivered:
		return "DELIVERED"
	case MsgAckRejected:
		return "REJECTED"
	default:
		return "UNKNOWN"
	}
}

// Valid reports whether s is a defined status.
func (s MsgAckStatus) Valid() bool {
	return s == MsgAckDelivered || s == MsgAckRejected
}

// MsgAckPayload is the §4.8 payload.
type MsgAckPayload struct {
	AckedMsgID [16]byte
	Status     MsgAckStatus
}

// AppendMsgAckPayload appends the §4.8 payload to dst.
func AppendMsgAckPayload(dst []byte, p MsgAckPayload) ([]byte, error) {
	if !p.Status.Valid() {
		return dst, fmt.Errorf("%w: invalid MSG_ACK status: 0x%02x", ErrInvalidPayload, byte(p.Status))
	}
	dst = append(dst, p.AckedMsgID[:]...)
	dst = append(dst, byte(p.Status))
	return dst, nil
}

// DecodeMsgAckPayload parses a §4.8 payload.
func DecodeMsgAckPayload(buf []byte) (MsgAckPayload, error) {
	var p MsgAckPayload
	if err := expectPayloadLen(buf, SizeMsgAck, FrameTypeMsgAck); err != nil {
		return p, err
	}
	copy(p.AckedMsgID[:], buf[0:16])
	p.Status = MsgAckStatus(buf[16])
	if !p.Status.Valid() {
		return p, fmt.Errorf("%w: invalid MSG_ACK status: 0x%02x", ErrInvalidPayload, buf[16])
	}
	return p, nil
}

// ---- §4.9 RTC_SIGNAL -----------------------------------------------------

// RTCSignalSubtype is the §4.9 subtype byte.
type RTCSignalSubtype byte

// RTCSignalSubtype values.
const (
	RTCSignalOffer        RTCSignalSubtype = 0x00
	RTCSignalAnswer       RTCSignalSubtype = 0x01
	RTCSignalICECandidate RTCSignalSubtype = 0x02
	RTCSignalHangup       RTCSignalSubtype = 0x03
)

// String returns the subtype name, or "UNKNOWN".
func (s RTCSignalSubtype) String() string {
	switch s {
	case RTCSignalOffer:
		return "OFFER"
	case RTCSignalAnswer:
		return "ANSWER"
	case RTCSignalICECandidate:
		return "ICE_CANDIDATE"
	case RTCSignalHangup:
		return "HANGUP"
	default:
		return "UNKNOWN"
	}
}

// Valid reports whether s is a defined subtype.
func (s RTCSignalSubtype) Valid() bool {
	return s >= RTCSignalOffer && s <= RTCSignalHangup
}

// RTCSignalPayload is the §4.9 payload. EncryptedPayload aliases the input
// buffer on decode (no copy).
type RTCSignalPayload struct {
	Subtype          RTCSignalSubtype
	EncryptedPayload []byte
}

// AppendRTCSignalPayload appends the §4.9 payload to dst.
func AppendRTCSignalPayload(dst []byte, p RTCSignalPayload) ([]byte, error) {
	if !p.Subtype.Valid() {
		return dst, fmt.Errorf("%w: invalid RTC signal subtype: 0x%02x", ErrInvalidPayload, byte(p.Subtype))
	}
	dst = append(dst, byte(p.Subtype))
	dst = append(dst, p.EncryptedPayload...)
	return dst, nil
}

// DecodeRTCSignalPayload parses a §4.9 payload.
func DecodeRTCSignalPayload(buf []byte) (RTCSignalPayload, error) {
	var p RTCSignalPayload
	if len(buf) < 1 {
		return p, invalidLenErr(FrameTypeRTCSignal, len(buf))
	}
	p.Subtype = RTCSignalSubtype(buf[0])
	if !p.Subtype.Valid() {
		return p, fmt.Errorf("%w: invalid RTC signal subtype: 0x%02x", ErrInvalidPayload, buf[0])
	}
	p.EncryptedPayload = buf[1:]
	return p, nil
}

// ---- §4.10 PUSH_REGISTER -------------------------------------------------

// PushRegisterPayload is the §4.10 payload.
type PushRegisterPayload struct {
	Endpoint string
	P256dh   [SizeP256dh]byte
	Auth     [SizePushAuth]byte
}

// AppendPushRegisterPayload validates and appends the §4.10 payload to dst.
func AppendPushRegisterPayload(dst []byte, p PushRegisterPayload) ([]byte, error) {
	if len(p.Endpoint) == 0 || len(p.Endpoint) > MaxPushEndpointLen {
		return dst, fmt.Errorf("%w: invalid push endpoint length: %d", ErrInvalidPayload, len(p.Endpoint))
	}
	if !utf8.ValidString(p.Endpoint) {
		return dst, fmt.Errorf("%w: invalid push endpoint UTF-8", ErrInvalidPayload)
	}
	if p.P256dh[0] != 0x04 {
		return dst, fmt.Errorf("%w: invalid p256dh prefix: 0x%02x", ErrInvalidPayload, p.P256dh[0])
	}
	var b [2]byte
	binary.BigEndian.PutUint16(b[:], uint16(len(p.Endpoint)))
	dst = append(dst, b[:]...)
	dst = append(dst, p.Endpoint...)
	binary.BigEndian.PutUint16(b[:], uint16(SizeP256dh))
	dst = append(dst, b[:]...)
	dst = append(dst, p.P256dh[:]...)
	binary.BigEndian.PutUint16(b[:], uint16(SizePushAuth))
	dst = append(dst, b[:]...)
	dst = append(dst, p.Auth[:]...)
	return dst, nil
}

// DecodePushRegisterPayload parses a §4.10 payload, bounds-checking every
// length field before slicing and rejecting trailing bytes.
func DecodePushRegisterPayload(buf []byte) (PushRegisterPayload, error) {
	var p PushRegisterPayload
	ft := FrameTypePushRegister
	if len(buf) < 2 {
		return p, invalidLenErr(ft, len(buf))
	}
	endpointLen := int(binary.BigEndian.Uint16(buf[0:2]))
	if endpointLen == 0 || endpointLen > MaxPushEndpointLen {
		return p, fmt.Errorf("%w: invalid push endpoint length: %d", ErrInvalidPayload, endpointLen)
	}
	off := 2
	if len(buf) < off+endpointLen {
		return p, invalidLenErr(ft, len(buf))
	}
	endpointBytes := buf[off : off+endpointLen]
	if !utf8.Valid(endpointBytes) {
		return p, fmt.Errorf("%w: invalid push endpoint UTF-8", ErrInvalidPayload)
	}
	p.Endpoint = string(endpointBytes)
	off += endpointLen
	if len(buf) < off+2 {
		return p, invalidLenErr(ft, len(buf))
	}
	p256dhLen := int(binary.BigEndian.Uint16(buf[off : off+2]))
	off += 2
	if p256dhLen != SizeP256dh {
		return p, fmt.Errorf("%w: invalid p256dh length: %d", ErrInvalidPayload, p256dhLen)
	}
	if len(buf) < off+p256dhLen {
		return p, invalidLenErr(ft, len(buf))
	}
	if buf[off] != 0x04 {
		return p, fmt.Errorf("%w: invalid p256dh prefix: 0x%02x", ErrInvalidPayload, buf[off])
	}
	copy(p.P256dh[:], buf[off:off+p256dhLen])
	off += p256dhLen
	if len(buf) < off+2 {
		return p, invalidLenErr(ft, len(buf))
	}
	authLen := int(binary.BigEndian.Uint16(buf[off : off+2]))
	off += 2
	if authLen != SizePushAuth {
		return p, fmt.Errorf("%w: invalid push auth length: %d", ErrInvalidPayload, authLen)
	}
	if len(buf) < off+authLen {
		return p, invalidLenErr(ft, len(buf))
	}
	copy(p.Auth[:], buf[off:off+authLen])
	off += authLen
	if off != len(buf) {
		return p, invalidLenErr(ft, len(buf))
	}
	return p, nil
}

// ---- §4.11 PING / PONG ---------------------------------------------------

// PingPayload and PongPayload are the empty §4.11 payloads.
type PingPayload struct{}
type PongPayload struct{}

// AppendPingPayload appends nothing (the §4.11 payload is empty).
func AppendPingPayload(dst []byte, _ PingPayload) ([]byte, error) { return dst, nil }

// DecodePingPayload requires an exactly empty payload.
func DecodePingPayload(buf []byte) (PingPayload, error) {
	if err := expectPayloadLen(buf, 0, FrameTypePing); err != nil {
		return PingPayload{}, err
	}
	return PingPayload{}, nil
}

// AppendPongPayload appends nothing (the §4.11 payload is empty).
func AppendPongPayload(dst []byte, _ PongPayload) ([]byte, error) { return dst, nil }

// DecodePongPayload requires an exactly empty payload.
func DecodePongPayload(buf []byte) (PongPayload, error) {
	if err := expectPayloadLen(buf, 0, FrameTypePong); err != nil {
		return PongPayload{}, err
	}
	return PongPayload{}, nil
}

// ---- §4.12 ERROR ---------------------------------------------------------

// ErrorPayload is the §4.12 payload. The codec accepts any uint16 code for
// forward compatibility; the known-code registry is in docs/PROTOCOL.md.
type ErrorPayload struct {
	Code   uint16
	Reason string
}

func validateErrorReasonBytes(b []byte) error {
	if len(b) > MaxErrorReasonLen {
		return fmt.Errorf("%w: invalid ERROR reason length: %d > %d", ErrInvalidPayload, len(b), MaxErrorReasonLen)
	}
	for _, c := range b {
		if c < 0x20 || c > 0x7E {
			return fmt.Errorf("%w: invalid ERROR reason encoding: byte 0x%02x", ErrInvalidPayload, c)
		}
	}
	return nil
}

// AppendErrorPayload validates and appends the §4.12 payload to dst.
func AppendErrorPayload(dst []byte, p ErrorPayload) ([]byte, error) {
	if err := validateErrorReasonBytes([]byte(p.Reason)); err != nil {
		return dst, err
	}
	var b [2]byte
	binary.BigEndian.PutUint16(b[:], p.Code)
	dst = append(dst, b[:]...)
	dst = append(dst, p.Reason...)
	return dst, nil
}

// DecodeErrorPayload parses a §4.12 payload.
func DecodeErrorPayload(buf []byte) (ErrorPayload, error) {
	var p ErrorPayload
	if len(buf) < 2 {
		return p, invalidLenErr(FrameTypeError, len(buf))
	}
	if err := validateErrorReasonBytes(buf[2:]); err != nil {
		return p, err
	}
	p.Code = binary.BigEndian.Uint16(buf[0:2])
	p.Reason = string(buf[2:])
	return p, nil
}

// ---- §4.13 RTC_CONFIG -------------------------------------------------------
//
// Either direction: an empty payload is a client request (authenticated
// peers only — the relay answers post-auth); the response layout is
// serverCount(u16BE) ‖ per-server(urlLen u16 ‖ url ‖ usernameLen u16 ‖
// username ‖ credentialLen u16 ‖ credential) ‖ ttlSeconds(u32BE).
// STUN-only entries carry empty username/credential. Credentials are
// short-lived TURN credentials (RFC 5389 REST auth); ttlSeconds is the
// remaining validity the client should assume.

// MaxRTCConfigServers caps entries in one RTC_CONFIG response.
const MaxRTCConfigServers = 32

// MaxRTCConfigFieldLen caps each url/username/credential field in bytes.
const MaxRTCConfigFieldLen = 256

// RTCConfigServer is one ICE server entry (§4.13).
type RTCConfigServer struct {
	URL        string
	Username   string
	Credential string
}

// RTCConfigPayload is the §4.13 payload. IsRequest is set by decoding an
// empty payload (client → server request).
type RTCConfigPayload struct {
	Servers    []RTCConfigServer
	TTLSeconds uint32
	IsRequest  bool
}

func validateRTCConfigField(value string, field string, allowEmpty bool) error {
	if len(value) > MaxRTCConfigFieldLen || (!allowEmpty && len(value) == 0) {
		return fmt.Errorf("%w: invalid RTC_CONFIG %s length: %d", ErrInvalidPayload, field, len(value))
	}
	if !utf8.ValidString(value) {
		return fmt.Errorf("%w: invalid RTC_CONFIG %s UTF-8", ErrInvalidPayload, field)
	}
	return nil
}

// AppendRTCConfigRequestPayload appends the empty §4.13 request payload.
func AppendRTCConfigRequestPayload(dst []byte) ([]byte, error) {
	return dst, nil
}

// AppendRTCConfigPayload validates and appends a §4.13 response payload.
func AppendRTCConfigPayload(dst []byte, p RTCConfigPayload) ([]byte, error) {
	if p.IsRequest {
		return dst, nil
	}
	if len(p.Servers) > MaxRTCConfigServers {
		return dst, fmt.Errorf("%w: invalid RTC_CONFIG server count: %d", ErrInvalidPayload, len(p.Servers))
	}
	for _, s := range p.Servers {
		if err := validateRTCConfigField(s.URL, "url", false); err != nil {
			return dst, err
		}
		if err := validateRTCConfigField(s.Username, "username", true); err != nil {
			return dst, err
		}
		if err := validateRTCConfigField(s.Credential, "credential", true); err != nil {
			return dst, err
		}
	}
	var b2 [2]byte
	binary.BigEndian.PutUint16(b2[:], uint16(len(p.Servers)))
	dst = append(dst, b2[:]...)
	for _, s := range p.Servers {
		for _, field := range []string{s.URL, s.Username, s.Credential} {
			binary.BigEndian.PutUint16(b2[:], uint16(len(field)))
			dst = append(dst, b2[:]...)
			dst = append(dst, field...)
		}
	}
	var b4 [4]byte
	binary.BigEndian.PutUint32(b4[:], p.TTLSeconds)
	dst = append(dst, b4[:]...)
	return dst, nil
}

// DecodeRTCConfigPayload parses a §4.13 payload (empty = request).
func DecodeRTCConfigPayload(buf []byte) (RTCConfigPayload, error) {
	var p RTCConfigPayload
	if len(buf) == 0 {
		p.IsRequest = true
		return p, nil
	}
	off := 0
	need := func(n int) error {
		if len(buf)-off < n {
			return invalidLenErr(FrameTypeRTCConfig, len(buf))
		}
		return nil
	}
	readField := func(field string, allowEmpty bool) (string, error) {
		if err := need(2); err != nil {
			return "", err
		}
		n := int(binary.BigEndian.Uint16(buf[off : off+2]))
		off += 2
		if err := validateRTCConfigField(string(buf[off:min(len(buf), off+n)]), field, allowEmpty); n <= MaxRTCConfigFieldLen && err != nil {
			// Length problems are reported below by the bounds check;
			// encoding problems keep their specific error.
			if !utf8.ValidString(string(buf[off:min(len(buf), off+n)])) {
				return "", err
			}
		}
		if err := need(n); err != nil {
			return "", err
		}
		value := string(buf[off : off+n])
		off += n
		if err := validateRTCConfigField(value, field, allowEmpty); err != nil {
			return "", err
		}
		return value, nil
	}
	if err := need(2); err != nil {
		return p, err
	}
	count := int(binary.BigEndian.Uint16(buf[off : off+2]))
	off += 2
	if count > MaxRTCConfigServers {
		return p, fmt.Errorf("%w: invalid RTC_CONFIG server count: %d", ErrInvalidPayload, count)
	}
	for i := 0; i < count; i++ {
		url, err := readField("url", false)
		if err != nil {
			return p, err
		}
		username, err := readField("username", true)
		if err != nil {
			return p, err
		}
		credential, err := readField("credential", true)
		if err != nil {
			return p, err
		}
		p.Servers = append(p.Servers, RTCConfigServer{URL: url, Username: username, Credential: credential})
	}
	if err := need(4); err != nil {
		return p, err
	}
	p.TTLSeconds = binary.BigEndian.Uint32(buf[off : off+4])
	off += 4
	if off != len(buf) {
		return p, invalidLenErr(FrameTypeRTCConfig, len(buf))
	}
	return p, nil
}

// ---- helpers / dispatch --------------------------------------------------

func invalidLenErr(ft FrameType, got int) error {
	return fmt.Errorf("%w: invalid payload length for %s: %d", ErrInvalidPayload, ft, got)
}

func expectPayloadLen(buf []byte, want int, ft FrameType) error {
	if len(buf) != want {
		return invalidLenErr(ft, len(buf))
	}
	return nil
}

// ValidatePayload checks that frame's payload is structurally valid for its
// FrameType, discarding the decoded value. It dispatches to the typed
// decoders in this file.
func ValidatePayload(f *Frame) error {
	if f == nil {
		return fmt.Errorf("%w: nil frame", ErrInvalidPayload)
	}
	switch f.Type {
	case FrameTypeAuthChallenge:
		_, err := DecodeAuthChallengePayload(f.Payload)
		return err
	case FrameTypeAuthResponse:
		_, err := DecodeAuthResponsePayload(f.Payload)
		return err
	case FrameTypeAuthOK:
		_, err := DecodeAuthOkPayload(f.Payload)
		return err
	case FrameTypePreKeyUpload:
		_, err := DecodePreKeyUploadPayload(f.Payload)
		return err
	case FrameTypePreKeyFetch:
		_, err := DecodePreKeyFetchPayload(f.Payload)
		return err
	case FrameTypePreKeyBundle:
		_, err := DecodePreKeyBundlePayload(f.Payload)
		return err
	case FrameTypeMsgSend:
		_, err := DecodeMsgSendPayload(f.Payload)
		return err
	case FrameTypeMsgDeliver:
		_, err := DecodeMsgDeliverPayload(f.Payload)
		return err
	case FrameTypeMsgAck:
		_, err := DecodeMsgAckPayload(f.Payload)
		return err
	case FrameTypeRTCSignal:
		_, err := DecodeRTCSignalPayload(f.Payload)
		return err
	case FrameTypePushRegister:
		_, err := DecodePushRegisterPayload(f.Payload)
		return err
	case FrameTypePing:
		_, err := DecodePingPayload(f.Payload)
		return err
	case FrameTypePong:
		_, err := DecodePongPayload(f.Payload)
		return err
	case FrameTypeError:
		_, err := DecodeErrorPayload(f.Payload)
		return err
	case FrameTypeRTCConfig:
		_, err := DecodeRTCConfigPayload(f.Payload)
		return err
	default:
		return fmt.Errorf("%w: 0x%02x", ErrUnknownFrameType, byte(f.Type))
	}
}
