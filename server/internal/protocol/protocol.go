// Package protocol implements the NullWire v1 canonical binary wire protocol
// defined in docs/PROTOCOL.md: a fixed 46-byte header followed by an opaque
// payload, with strict bounds checking on every field.
//
// This package is the Go half of a cross-language contract. Its behaviour is
// pinned byte-for-byte against the TypeScript implementation in
// client/src/protocol and the golden vectors in protocol/vectors/frames.json.
// Any change here MUST update docs/PROTOCOL.md, the vectors, and the
// TypeScript codec together.
//
// Allocation behaviour: decoding performs no copies. Frame.Payload aliases the
// caller's input buffer, and payload decoders alias variable-length fields
// (envelopes) onto their input. Callers must not mutate the input buffer while
// holding a decoded frame. Encoding goes through AppendFrame, which appends
// to a caller-supplied slice and reuses its capacity when possible.
package protocol

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// Protocol constants (docs/PROTOCOL.md §1).
const (
	// Version1 is the only supported protocol version byte.
	Version1 = 0x01
	// HeaderSize is the fixed frame header size in bytes.
	HeaderSize = 46
	// MaxPayloadLen is the hard cap on PayloadLen in bytes.
	MaxPayloadLen = 2_200_000
	// MaxFrameBytes is the maximum total frame size, header included.
	MaxFrameBytes = HeaderSize + MaxPayloadLen
	// DefaultMaxMailboxBytes is the per-device RAM mailbox cap advertised in
	// AUTH_OK by default (enforcement arrives with the relay in Milestone 2).
	DefaultMaxMailboxBytes = 5_242_880
)

// Field offsets within the 46-byte header (docs/PROTOCOL.md §2).
const (
	offsetVersion        = 0
	offsetFrameType      = 1
	offsetMsgID          = 2
	offsetTargetDeviceID = 18
	offsetTimestampMs    = 34
	offsetPayloadLen     = 42
	sizeMsgID            = 16
	sizeTargetDeviceID   = 16
	sizeTimestampMs      = 8
	sizePayloadLen       = 4
)

// ErrKind sentinels. Error strings are part of the cross-language contract:
// the TypeScript codec emits the same substrings and the shared golden
// vectors pin them via expectError.
var (
	ErrTruncatedFrame     = errors.New("nullwire protocol: truncated frame")
	ErrUnsupportedVersion = errors.New("nullwire protocol: unsupported version")
	ErrUnknownFrameType   = errors.New("nullwire protocol: unknown frame type")
	ErrFrameTooLarge      = errors.New("nullwire protocol: payload length exceeds maximum")
	ErrPayloadLenMismatch = errors.New("nullwire protocol: payload length mismatch")
	ErrInvalidPayload     = errors.New("nullwire protocol: invalid payload")
)

// FrameType is the registry enum from docs/PROTOCOL.md §3.
type FrameType byte

// Frame types (registry values 0x01..0x0F).
const (
	FrameTypeAuthChallenge FrameType = 0x01
	FrameTypeAuthResponse  FrameType = 0x02
	FrameTypeAuthOK        FrameType = 0x03
	FrameTypePreKeyUpload  FrameType = 0x04
	FrameTypePreKeyFetch   FrameType = 0x05
	FrameTypePreKeyBundle  FrameType = 0x06
	FrameTypeMsgSend       FrameType = 0x07
	FrameTypeMsgDeliver    FrameType = 0x08
	FrameTypeMsgAck        FrameType = 0x09
	FrameTypeRTCSignal     FrameType = 0x0A
	FrameTypePushRegister  FrameType = 0x0B
	FrameTypePing          FrameType = 0x0C
	FrameTypePong          FrameType = 0x0D
	FrameTypeError         FrameType = 0x0E
	FrameTypeRTCConfig     FrameType = 0x0F
)

// String returns the registry name, or "UNKNOWN" for values outside the
// registry. Valid returns false for values outside the registry.
func (t FrameType) String() string {
	switch t {
	case FrameTypeAuthChallenge:
		return "AUTH_CHALLENGE"
	case FrameTypeAuthResponse:
		return "AUTH_RESPONSE"
	case FrameTypeAuthOK:
		return "AUTH_OK"
	case FrameTypePreKeyUpload:
		return "PREKEY_UPLOAD"
	case FrameTypePreKeyFetch:
		return "PREKEY_FETCH"
	case FrameTypePreKeyBundle:
		return "PREKEY_BUNDLE"
	case FrameTypeMsgSend:
		return "MSG_SEND"
	case FrameTypeMsgDeliver:
		return "MSG_DELIVER"
	case FrameTypeMsgAck:
		return "MSG_ACK"
	case FrameTypeRTCSignal:
		return "RTC_SIGNAL"
	case FrameTypePushRegister:
		return "PUSH_REGISTER"
	case FrameTypePing:
		return "PING"
	case FrameTypePong:
		return "PONG"
	case FrameTypeError:
		return "ERROR"
	case FrameTypeRTCConfig:
		return "RTC_CONFIG"
	default:
		return "UNKNOWN"
	}
}

// Valid reports whether t is in the §3 registry.
func (t FrameType) Valid() bool {
	return t >= FrameTypeAuthChallenge && t <= FrameTypeRTCConfig
}

// ParseFrameType maps a registry name to its value. ok is false for unknown
// names.
func ParseFrameType(name string) (t FrameType, ok bool) {
	switch name {
	case "AUTH_CHALLENGE":
		return FrameTypeAuthChallenge, true
	case "AUTH_RESPONSE":
		return FrameTypeAuthResponse, true
	case "AUTH_OK":
		return FrameTypeAuthOK, true
	case "PREKEY_UPLOAD":
		return FrameTypePreKeyUpload, true
	case "PREKEY_FETCH":
		return FrameTypePreKeyFetch, true
	case "PREKEY_BUNDLE":
		return FrameTypePreKeyBundle, true
	case "MSG_SEND":
		return FrameTypeMsgSend, true
	case "MSG_DELIVER":
		return FrameTypeMsgDeliver, true
	case "MSG_ACK":
		return FrameTypeMsgAck, true
	case "RTC_SIGNAL":
		return FrameTypeRTCSignal, true
	case "PUSH_REGISTER":
		return FrameTypePushRegister, true
	case "PING":
		return FrameTypePing, true
	case "PONG":
		return FrameTypePong, true
	case "ERROR":
		return FrameTypeError, true
	case "RTC_CONFIG":
		return FrameTypeRTCConfig, true
	default:
		return 0, false
	}
}

// ZeroDeviceID is the all-zero target for server-addressed control frames.
var ZeroDeviceID [16]byte

// Frame is a decoded §2 frame. Payload aliases the buffer passed to
// DecodeFrame (no copy); see the package documentation.
type Frame struct {
	Version        uint8
	Type           FrameType
	MsgID          [16]byte
	TargetDeviceID [16]byte
	TimestampMs    uint64
	Payload        []byte
}

// Validate checks the frame-level invariants of docs/PROTOCOL.md §2:
// supported version, known type, payload within the hard cap.
func (f *Frame) Validate() error {
	if f == nil {
		return fmt.Errorf("%w: nil frame", ErrInvalidPayload)
	}
	if f.Version != Version1 {
		return fmt.Errorf("%w: %d", ErrUnsupportedVersion, f.Version)
	}
	if !f.Type.Valid() {
		return fmt.Errorf("%w: 0x%02x", ErrUnknownFrameType, byte(f.Type))
	}
	if len(f.Payload) > MaxPayloadLen {
		return fmt.Errorf("%w: %d > %d", ErrFrameTooLarge, len(f.Payload), MaxPayloadLen)
	}
	return nil
}

// AppendFrame validates f and appends its wire encoding to dst, reusing dst's
// capacity when possible.
func AppendFrame(dst []byte, f *Frame) ([]byte, error) {
	if err := f.Validate(); err != nil {
		return dst, err
	}
	var header [HeaderSize]byte
	header[offsetVersion] = f.Version
	header[offsetFrameType] = byte(f.Type)
	copy(header[offsetMsgID:offsetMsgID+sizeMsgID], f.MsgID[:])
	copy(header[offsetTargetDeviceID:offsetTargetDeviceID+sizeTargetDeviceID], f.TargetDeviceID[:])
	binary.BigEndian.PutUint64(header[offsetTimestampMs:offsetTimestampMs+sizeTimestampMs], f.TimestampMs)
	binary.BigEndian.PutUint32(header[offsetPayloadLen:offsetPayloadLen+sizePayloadLen], uint32(len(f.Payload)))
	dst = append(dst, header[:]...)
	dst = append(dst, f.Payload...)
	return dst, nil
}

// EncodeFrame returns a freshly allocated wire encoding of f.
func EncodeFrame(f *Frame) ([]byte, error) {
	return AppendFrame(make([]byte, 0, HeaderSize+len(f.Payload)), f)
}

// DecodeFrame parses exactly one frame from buf (docs/PROTOCOL.md §2
// rejection rules, checked in the specified order). The returned payload
// aliases buf.
func DecodeFrame(buf []byte) (Frame, error) {
	var f Frame
	if len(buf) < HeaderSize {
		return f, fmt.Errorf("%w: header incomplete", ErrTruncatedFrame)
	}
	f.Version = buf[offsetVersion]
	if f.Version != Version1 {
		return f, fmt.Errorf("%w: %d", ErrUnsupportedVersion, f.Version)
	}
	f.Type = FrameType(buf[offsetFrameType])
	if !f.Type.Valid() {
		return f, fmt.Errorf("%w: 0x%02x", ErrUnknownFrameType, byte(f.Type))
	}
	copy(f.MsgID[:], buf[offsetMsgID:offsetMsgID+sizeMsgID])
	copy(f.TargetDeviceID[:], buf[offsetTargetDeviceID:offsetTargetDeviceID+sizeTargetDeviceID])
	f.TimestampMs = binary.BigEndian.Uint64(buf[offsetTimestampMs : offsetTimestampMs+sizeTimestampMs])
	payloadLen := binary.BigEndian.Uint32(buf[offsetPayloadLen : offsetPayloadLen+sizePayloadLen])
	if payloadLen > MaxPayloadLen {
		return f, fmt.Errorf("%w: %d > %d", ErrFrameTooLarge, payloadLen, MaxPayloadLen)
	}
	avail := len(buf) - HeaderSize
	if uint32(avail) < payloadLen {
		return f, fmt.Errorf("%w: payload incomplete", ErrTruncatedFrame)
	}
	if uint32(avail) > payloadLen {
		return f, fmt.Errorf("nullwire protocol: trailing bytes after frame: %d extra", avail-int(payloadLen))
	}
	f.Payload = buf[HeaderSize : HeaderSize+int(payloadLen)]
	return f, nil
}
