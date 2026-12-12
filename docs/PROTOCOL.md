# PROTOCOL.md — NullWire Canonical Binary Wire Protocol (v1)

> **Status:** Milestone 1 (Prompt 01). This document is the byte-level contract
> implemented identically by `server/internal/protocol/` (Go) and
> `client/src/protocol/` (TypeScript) and verified against the golden vectors
> in `protocol/vectors/frames.json`.
>
> **Scope of this layer:** framing and payload *structure* only. Cryptographic
> verification (Ed25519 signatures, X3DH/Double Ratchet AEAD), allowlist checks,
> routing, and mailbox behaviour are layered on top in later milestones. The
> codec never logs payloads, keys, or endpoints.

## 1. Conventions

| Rule | Value |
| :--- | :--- |
| Byte order | All multi-byte integers are **big-endian** (network byte order). |
| Hex in vectors/docs | Lower-case hex, no `0x` prefix, no separators. |
| Framing unit | Exactly **one frame per WebSocket binary message**. No padding, no trailing bytes. |
| Version | `0x01`. Any other version byte is rejected (`unsupported version`). |
| Unknown frame type | Rejected (`unknown frame type`). |
| Allocation safety | Decoders MUST check `PayloadLen` against the hard cap *before* trusting it or requiring that many bytes from the peer. A decoder must never allocate based on an unchecked length field. |
| Payload opacity | Message/RTC payloads are opaque ciphertext at this layer. Length fields *inside* payloads are still bounds-checked exactly (see §4). |
| No optional header fields | The 46-byte header is fixed. Future versions must bump `Version`. |

### Hard limits

| Constant | Value | Meaning |
| :--- | :--- | :--- |
| `PROTOCOL_VERSION` | `0x01` | Only supported version. |
| `HEADER_SIZE` | `46` | Fixed header size in bytes. |
| `MAX_PAYLOAD_LEN` | `2_200_000` | Hard cap on `PayloadLen` (payload only, excludes header). Frames declaring more are rejected (`payload length exceeds maximum`). |
| `MAX_FRAME_BYTES` | `2_200_046` | `HEADER_SIZE + MAX_PAYLOAD_LEN` — maximum total frame size. Advertised to clients in `AUTH_OK.maxFrameBytes`. |
| `MAX_MAILBOX_BYTES` (default) | `5_242_880` (5 MiB) | Per-device RAM mailbox cap advertised in `AUTH_OK.maxMailboxBytes`. Enforcement is Milestone 2. |
| `MAX_ONE_TIME_PREKEYS_UPLOAD` | `100` | Maximum one-time prekeys in one `PREKEY_UPLOAD`. |
| `MAX_ONE_TIME_PREKEYS_BUNDLE` | `1` | Maximum one-time prekeys in a `PREKEY_BUNDLE` response. |
| `MAX_PUSH_ENDPOINT_LEN` | `4096` | Maximum Web Push endpoint length in bytes (UTF-8). |
| `MAX_ERROR_REASON_LEN` | `256` | Maximum `ERROR` reason length in bytes. |
| `MAX_RTC_CONFIG_SERVERS` | `32` | Maximum ICE server entries in one `RTC_CONFIG` response. |
| `MAX_RTC_CONFIG_FIELD_LEN` | `256` | Maximum bytes per `RTC_CONFIG` url/username/credential field. |

## 2. Frame Header (Fixed 46 Bytes)

| Offset | Size | Field | Type | Description |
| :--- | :--- | :--- | :--- | :--- |
| `0` | 1B | `Version` | `uint8` | Protocol version. MUST be `0x01`. |
| `1` | 1B | `FrameType` | enum | See registry in §3. Unknown values are rejected. |
| `2` | 16B | `MsgID` | `[16]byte` | Random 128-bit frame/message ID. Used for idempotency and `MSG_ACK` correlation. |
| `18` | 16B | `TargetDeviceID` | `[16]byte` | Recipient device ID. `0x00…00` (16 zero bytes) for server-addressed control frames. |
| `34` | 8B | `TimestampMs` | `uint64` BE | Sender (or server, for server-originated frames) Unix time in milliseconds. The codec treats it as an opaque `uint64`; clock sanity is enforced by upper layers. |
| `42` | 4B | `PayloadLen` | `uint32` BE | Exact byte length of the payload that follows the header. MUST be `<= MAX_PAYLOAD_LEN`. |
| `46` | `PayloadLen`B | `Payload` | bytes | Payload per §4. Never logged. |

A frame is exactly `46 + PayloadLen` bytes:

```text
offset 0        1   2               18              34               42          46
       +--------+---+----------------+----------------+----------------+-----------+-----------+
       |Version |Type|     MsgID     | TargetDeviceID |  TimestampMs   | PayloadLen|  Payload  |
       +--------+---+----------------+----------------+----------------+-----------+-----------+
         1B     1B       16B             16B              8B             4B      PayloadLen B
```

### Frame decoding rejection rules (in this order)

1. Buffer shorter than 46 bytes → `truncated frame: header incomplete`.
2. `Version != 0x01` → `unsupported version`.
3. `FrameType` not in the registry → `unknown frame type`.
4. `PayloadLen > 2_200_000` → `payload length exceeds maximum` (checked before availability, so a hostile header claiming a huge length is rejected without waiting for/allocating that many bytes).
5. Buffer shorter than `46 + PayloadLen` → `truncated frame: payload incomplete`.
6. Buffer longer than `46 + PayloadLen` → `trailing bytes after frame` (one frame per message; trailing bytes are never silently ignored).

Encoders apply the same validation to the values they are asked to emit:
unsupported version, unknown type, or a payload over the cap is an error, never a truncated/oversized frame on the wire.

## 3. FrameType Registry

Direction is the normal flow; the codec itself does not police direction or
`TargetDeviceID` routing (the relay does, from Milestone 2). Values not listed
here are reserved and MUST be rejected by decoders.

| Value | Name | Normal direction | Payload (§4) |
| :--- | :--- | :--- | :--- |
| `0x01` | `AUTH_CHALLENGE` | Server → Client | §4.1 |
| `0x02` | `AUTH_RESPONSE` | Client → Server | §4.2 |
| `0x03` | `AUTH_OK` | Server → Client | §4.3 |
| `0x04` | `PREKEY_UPLOAD` | Client → Server | §4.4 |
| `0x05` | `PREKEY_FETCH` | Client → Server | §4.5 |
| `0x06` | `PREKEY_BUNDLE` | Server → Client | §4.6 |
| `0x07` | `MSG_SEND` | Client → Server | §4.7 |
| `0x08` | `MSG_DELIVER` | Server → Client | §4.7 |
| `0x09` | `MSG_ACK` | Client → Server; relay forwards a copy Server → Client to the original sender (Prompt 05, so senders can drop their outbox entry and show `delivered`) | §4.8 |
| `0x0A` | `RTC_SIGNAL` | Either (relay-forwarded) | §4.9 |
| `0x0B` | `PUSH_REGISTER` | Client → Server | §4.10 |
| `0x0C` | `PING` | Either | §4.11 |
| `0x0D` | `PONG` | Either (reply to `PING`) | §4.11 |
| `0x0E` | `ERROR` | Either (normally Server → Client) | §4.12 |
| `0x0F` | `RTC_CONFIG` | Client → Server (empty request); Server → Client (response, authenticated peers only) | §4.13 |

`TargetDeviceID` conventions (enforced above the codec):

- Server-addressed control frames (`AUTH_*`, `PREKEY_UPLOAD`, `PREKEY_FETCH`,
  `PUSH_REGISTER`, `PING`, `PONG`, `ERROR` when server-originated): all-zero.
- `MSG_SEND`: recipient device. `MSG_DELIVER`: the receiving device.
- `MSG_ACK`: all-zero (server-addressed; the acked ID is in the payload).
- `RTC_SIGNAL`: the peer device the signal is forwarded to.
- `PREKEY_FETCH`: the device whose bundle is requested.

## 4. Payload Layouts

All offsets below are relative to the start of the payload (i.e. frame offset
`46`). Every layout is exact-length unless stated otherwise: decoders reject
both truncated payloads and trailing payload bytes.

### 4.1 `AUTH_CHALLENGE` — exactly 32 bytes

| Offset | Size | Field |
| :--- | :--- | :--- |
| `0` | 32B | `nonce` — fresh random server nonce for the Ed25519 challenge-response handshake. |

Validation: `len(payload) == 32`, else `invalid payload length`.

### 4.2 `AUTH_RESPONSE` — exactly 112 or 144 bytes

| Offset | Size | Field |
| :--- | :--- | :--- |
| `0` | 16B | `deviceId` — authenticating device's random 16-byte DeviceID. |
| `16` | 32B | `ed25519PubKey` — device identity Ed25519 public key (allowlist/invite admission is checked by the server, Milestone 2). |
| `48` | 64B | `signature` — Ed25519 signature over the 48-byte message `nonce (32B, from AUTH_CHALLENGE) || deviceId (16B)`. |
| `112` | 0B or 32B | `inviteToken` — present iff the payload is 144 bytes; absent iff 112 bytes. There is deliberately **no flag byte**: presence is determined by exact payload length. |

Validation: `len(payload)` is exactly `112` (no invite) or `144` (invite
present), else `invalid payload length`. Signature verification needs the
server nonce, so it is not part of this codec layer.

### 4.3 `AUTH_OK` — exactly 16 bytes

| Offset | Size | Field | Type |
| :--- | :--- | :--- | :--- |
| `0` | 4B | `maxFrameBytes` | `uint32` BE — maximum total frame bytes a client may send, header included (`2_200_046` by default). |
| `4` | 4B | `maxMailboxBytes` | `uint32` BE — per-device RAM mailbox cap (`5_242_880` by default). |
| `8` | 8B | `serverTimeMs` | `uint64` BE — server Unix time in milliseconds at authentication. |

Validation: `len(payload) == 16`, else `invalid payload length`.

### 4.4 `PREKEY_UPLOAD` — 162 + 48·N bytes (N = 0..100)

| Offset | Size | Field |
| :--- | :--- | :--- |
| `0` | 32B | `identityEd25519PubKey` |
| `32` | 32B | `identityX25519PubKey` |
| `64` | 32B | `signedPreKeyPubKey` (X25519) |
| `96` | 64B | `signedPreKeySignature` — Ed25519 signature by the identity Ed25519 key over the 32-byte `signedPreKeyPubKey` (nothing else is signed). |
| `160` | 2B | `oneTimePreKeyCount` — `uint16` BE, `N`, MUST be `<= 100`. |
| `162` | 48B × N | One-time prekeys, each: `keyId` (16B) ‖ `pubKey` (32B X25519). |

Validation, in order: payload at least 162 bytes (`invalid payload length`);
`N <= 100` (`one-time prekey count exceeds maximum`); total length exactly
`162 + 48·N` (`invalid payload length`). A zero count is legal (signed-prekey-only
bundle).

### 4.5 `PREKEY_FETCH` — exactly 0 bytes

Empty payload. The requested device is the header `TargetDeviceID` (§3).
Validation: `len(payload) == 0`, else `invalid payload length`.

### 4.6 `PREKEY_BUNDLE` — 162 + 48·N bytes (N = 0..1)

Byte layout identical to `PREKEY_UPLOAD` (§4.4) — identity Ed25519 key,
identity X25519 key, signed prekey + signature, count (`uint16` BE), then
`keyId ‖ pubKey` entries — except the count MUST be `0` or `1` (a fetch
response carries at most one one-time prekey; `0` means the server fell back
to signed-prekey-only). Validation: payload at least 162 bytes
(`invalid payload length`); `N <= 1` (`prekey bundle exceeds one one-time prekey`);
total length exactly `162 + 48·N` (`invalid payload length`).

### 4.7 `MSG_SEND` / `MSG_DELIVER` — 20 + envelopeLen bytes

Identical layout for both types; only the header `FrameType` differs.

| Offset | Size | Field |
| :--- | :--- | :--- |
| `0` | 16B | `senderDeviceId` — sending device. On `MSG_SEND` the relay MUST overwrite this with the authenticated device ID before converting to `MSG_DELIVER`; receivers MUST NOT trust a client-supplied sender from the wire (Milestone 2). |
| `16` | 4B | `envelopeLen` — `uint32` BE, byte length of the following opaque envelope. |
| `20` | `envelopeLen`B | `envelope` — opaque E2EE envelope (Double Ratchet ciphertext etc.). May be empty at the codec layer; the crypto layer rejects empty envelopes. |

Validation: payload at least 20 bytes (`invalid payload length`); `envelopeLen`
MUST equal `len(payload) - 20` exactly (`envelope length mismatch`).

### 4.8 `MSG_ACK` — exactly 17 bytes

| Offset | Size | Field |
| :--- | :--- | :--- |
| `0` | 16B | `ackedMsgId` — `MsgID` of the frame being acknowledged. |
| `16` | 1B | `status` — `0x00` = `DELIVERED`, `0x01` = `REJECTED`. Other values are invalid. |

Validation: `len(payload) == 17` (`invalid payload length`); status in
`{0x00, 0x01}` (`invalid MSG_ACK status`). The relay wipes the queued copy
(if any) on receipt and, when it still knows the original sender for that
MsgID (bounded RAM-only route cache), forwards the same payload to them.

### 4.9 `RTC_SIGNAL` — at least 1 byte

| Offset | Size | Field |
| :--- | :--- | :--- |
| `0` | 1B | `subtype` — `0x00` = `OFFER`, `0x01` = `ANSWER`, `0x02` = `ICE_CANDIDATE`, `0x03` = `HANGUP`. Other values are invalid. |
| `1` | rest | `encryptedPayload` — opaque E2EE-encrypted SDP/ICE payload (relay never reads it). May be empty at the codec layer (e.g. `HANGUP`). |

Validation: `len(payload) >= 1` (`invalid payload length`); subtype known
(`invalid RTC signal subtype`).

### 4.10 `PUSH_REGISTER` — 87 + endpointLen bytes

Dynamic layout; every length field is bounds-checked before use and trailing
bytes are rejected.

| Offset | Size | Field |
| :--- | :--- | :--- |
| `0` | 2B | `endpointLen` — `uint16` BE, MUST be `1..4096` (`invalid push endpoint length`). |
| `2` | `endpointLen`B | `endpoint` — Web Push subscription endpoint URL, valid UTF-8 (`invalid push endpoint UTF-8`). |
| next | 2B | `p256dhLen` — `uint16` BE, MUST be exactly `65` (`invalid p256dh length`). |
| next | 65B | `p256dh` — subscriber P-256 public key (uncompressed point); first byte MUST be `0x04` (`invalid p256dh prefix`). |
| next | 2B | `authLen` — `uint16` BE, MUST be exactly `16` (`invalid push auth length`). |
| next | 16B | `auth` — Web Push `auth` secret. |

Total length is therefore `2 + endpointLen + 2 + 65 + 2 + 16 = 87 + endpointLen`.
Running out of bytes at any field is `invalid payload length`. Note: the relay
stores subscriptions in RAM only and never logs endpoints or keys. Clients
re-register on every WebSocket authentication (a relay restart forgets them);
when a message is queued for a disconnected device the relay fires one
debounced (max one per 15s per device) VAPID wake whose payload is always the
fixed generic `{"t":"wake"}` — it carries no sender, chat, or device IDs (the
client service worker displays the same visible notification for every push).
Push-service `404`/`410` responses evict the stored subscription.

### 4.11 `PING` / `PONG` — exactly 0 bytes

Empty payload (heartbeat handled by the transport layer; the server replies
`PONG` to `PING`). Validation: `len(payload) == 0`, else
`invalid payload length`.

### 4.12 `ERROR` — 2 + reasonLen bytes (reasonLen = 0..256)

| Offset | Size | Field |
| :--- | :--- | :--- |
| `0` | 2B | `code` — `uint16` BE error code (registry below). The codec accepts any `uint16` for forward compatibility. |
| `2` | rest | `reason` — short printable-ASCII string, each byte `0x20..0x7E` (no NUL, controls, or non-ASCII; `invalid ERROR reason encoding`), at most 256 bytes (`invalid ERROR reason length`). |

Validation: payload at least 2 bytes (`invalid payload length`); reason
length `<= 256`; every reason byte printable ASCII.

### 4.13 `RTC_CONFIG` — empty (request) or response layout

Direction-dependent payload: an **empty payload is a request**
(Client → Server; the relay answers post-auth only, so credentials are
delivered exclusively to allowlisted peers). The **response**
(Server → Client) layout is:

| Offset | Size | Field |
| :--- | :--- | :--- |
| `0` | 2B | `serverCount` — uint16 BE, `0..32` (`invalid RTC_CONFIG server count`) |
| `2` | var | Per server: `urlLen` u16 ‖ `url` (UTF-8, `1..256` bytes) ‖ `usernameLen` u16 ‖ `username` ‖ `credentialLen` u16 ‖ `credential` |
| end | 4B | `ttlSeconds` — uint32 BE credentials validity horizon |

STUN-only entries carry empty username/credential. Field length violations
(`invalid RTC_CONFIG <field> length`) and non-UTF-8 fields
(`invalid RTC_CONFIG <field> UTF-8`) are rejected; running out of bytes is
`invalid payload length`. TURN credentials here are short-lived RFC 5389
REST-style ephemeral credentials; `ttlSeconds` is the lifetime the client
should assume. The relay never logs URLs, usernames, or credentials.

Known error codes (informational; not enforced by the codec):

| Code | Name |
| :--- | :--- |
| `0x0000` | `OK` (reserved; do not send as an `ERROR`) |
| `0x0001` | `UNAUTHORIZED` |
| `0x0002` | `AUTH_REQUIRED` |
| `0x0003` | `MALFORMED_FRAME` |
| `0x0004` | `FRAME_TOO_LARGE` |
| `0x0005` | `RATE_LIMITED` |
| `0x0006` | `UNKNOWN_DEVICE` |
| `0x0007` | `INTERNAL_ERROR` |
| other | Reserved / future use. |

## 5. Golden Test Vectors (`protocol/vectors/frames.json`)

Both language test suites load this single file and assert, for every valid
vector: decoded header fields, decoded payload fields, and byte-for-byte
re-encoding (`encode(decode(frame)) == frameHex`, plus payload-level
re-encoding). For every malformed vector they assert rejection at the stated
stage with an error containing `expectError`.

Schema:

```jsonc
{
  "version": 1,
  "valid": [
    {
      "name": "auth_challenge",          // unique test name
      "frameType": "AUTH_CHALLENGE",     // registry name (§3)
      "version": 1,
      "msgIdHex": "<32 hex>",            // 16B MsgID
      "targetDeviceIdHex": "<32 hex>",   // 16B TargetDeviceID
      "timestampMs": 1735689600000,      // uint64; values stay < 2^53 for JSON safety
      "payloadHex": "<hex>",             // payload bytes only
      "frameHex": "<hex>",               // full frame = 46B header + payload
      "payload": { /* decoded fields, per type, hex-encoded byte fields */ }
    }
  ],
  "malformed": [
    {
      "name": "truncated_header",
      "description": "…",
      "stage": "frame",                  // "frame": decodeFrame rejects.
                                         // "payload": frame decodes, payload validation rejects.
      "frameHex": "<hex>",
      "expectError": "truncated frame: header incomplete"
    }
  ]
}
```

Per-type `payload` objects:

| FrameType(s) | Fields |
| :--- | :--- |
| `AUTH_CHALLENGE` | `nonceHex` |
| `AUTH_RESPONSE` | `deviceIdHex`, `ed25519PubKeyHex`, `signatureHex`, `inviteTokenHex` (string, or `null` when absent) |
| `AUTH_OK` | `maxFrameBytes`, `maxMailboxBytes`, `serverTimeMs` (numbers) |
| `PREKEY_UPLOAD`, `PREKEY_BUNDLE` | `identityEd25519PubKeyHex`, `identityX25519PubKeyHex`, `signedPreKeyPubKeyHex`, `signedPreKeySignatureHex`, `oneTimePreKeys: [{keyIdHex, pubKeyHex}]` |
| `PREKEY_FETCH`, `PING`, `PONG` | `{}` (empty object) |
| `MSG_SEND`, `MSG_DELIVER` | `senderDeviceIdHex`, `envelopeHex` |
| `MSG_ACK` | `ackedMsgIdHex`, `status` (`"DELIVERED"` / `"REJECTED"`) |
| `RTC_SIGNAL` | `subtype` (`"OFFER"`/`"ANSWER"`/`"ICE_CANDIDATE"`/`"HANGUP"`), `encryptedPayloadHex` |
| `PUSH_REGISTER` | `endpoint` (UTF-8 string), `p256dhHex`, `authHex` |
| `ERROR` | `code` (number), `reason` (string) |
| `RTC_CONFIG` | `servers`: `[{url, username, credential}]`, `ttlSeconds` (number), `isRequest` (boolean; true for the empty request form) |

## 6. Implementation Notes

- **Go** (`server/internal/protocol`): `AppendFrame(dst, frame)` appends to a
  caller-supplied slice (reusing capacity); `DecodeFrame` does not copy the
  payload — `Frame.Payload` aliases the input buffer, which the caller must
  not mutate while the frame is in use. Payload decoders likewise alias
  variable-length byte fields (envelopes) instead of copying them.
- **TypeScript** (`client/src/protocol`): `encodeFrame` allocates exactly one
  output buffer; `decodeFrame` copies the fixed 16-byte ID fields and returns
  the payload as a view (`subarray`) over the input buffer.
- Error strings are part of the cross-language contract: both implementations
  emit the substrings listed in §2/§4 (prefixed with `nullwire protocol:`), and
  the shared vectors pin them via `expectError`.
- Any change to framing MUST update this file, `protocol/vectors/frames.json`,
  and both test suites together (AGENTS.md §7).
