package server

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"

	"github.com/coder/websocket"

	"nullwire/server/internal/protocol"
)

// errCloseConn signals a fatal per-connection protocol failure: the read
// loop sends its ERROR frame (best effort) and closes the socket.
var errCloseConn = errors.New("server: close connection")

// handleWS runs one accepted WebSocket connection through the pre-auth
// handshake and then the authenticated frame loop.
//
// Pre-auth (single attempt, AuthTimeout deadline): the server sends
// AUTH_CHALLENGE, then requires exactly one AUTH_RESPONSE frame whose
// signature verifies and whose key is admitted (allowlist or invite).
// Anything else — timeout, wrong type, bad signature, unauthorized key —
// closes the socket. No routing/mailbox/signalling frame is accepted
// before this succeeds.
//
// Post-auth: frames are token-bucket checked, strictly decoded and
// payload-validated, then dispatched (see dispatch). Fatal violations
// (malformed frames/payloads, wrong-direction frame types, rate limit)
// get an ERROR frame and a closed socket; addressing failures
// (unknown/offline peer for fetches/signals) get a non-fatal ERROR reply
// and the connection stays up.
func (s *Server) handleWS(c *websocket.Conn) {
	c.SetReadLimit(protocol.MaxFrameBytes)
	bucket := newTokenBucket(float64(s.cfg.FrameRatePerSec), s.cfg.FrameBurst, s.now)

	authCtx, cancel := context.WithTimeout(context.Background(), s.cfg.AuthTimeout)
	defer cancel()

	// --- pre-auth handshake (sole writer until the pump takes over) ---
	nonce, err := s.verifier.IssueChallenge()
	if err != nil {
		_ = c.CloseNow()
		return
	}
	challengePayload, _ := protocol.AppendAuthChallengePayload(nil, protocol.AuthChallengePayload{Nonce: nonce})
	challenge := &protocol.Frame{
		Version:        protocol.Version1,
		Type:           protocol.FrameTypeAuthChallenge,
		MsgID:          randomMsgID(),
		TargetDeviceID: protocol.ZeroDeviceID,
		TimestampMs:    s.nowMs(),
		Payload:        challengePayload,
	}
	challengeBytes, err := protocol.EncodeFrame(challenge)
	if err != nil {
		_ = c.CloseNow()
		return
	}
	if err := c.Write(authCtx, websocket.MessageBinary, challengeBytes); err != nil {
		_ = c.CloseNow()
		return
	}
	if !bucket.Allow() {
		s.directError(c, authCtx, errCodeRateLimited, "rate limited", protocol.ZeroDeviceID)
		_ = c.Close(websocket.StatusNormalClosure, "")
		return
	}
	msgType, data, err := c.Read(authCtx)
	if err != nil {
		// Includes the pre-auth deadline expiring: drop the socket.
		_ = c.CloseNow()
		return
	}
	zeroID := protocol.ZeroDeviceID
	if msgType != websocket.MessageBinary {
		s.directError(c, authCtx, errCodeMalformedFrame, "malformed frame", zeroID)
		_ = c.Close(websocket.StatusNormalClosure, "")
		return
	}
	frame, err := protocol.DecodeFrame(data)
	if err != nil {
		s.directError(c, authCtx, errCodeMalformedFrame, "malformed frame", zeroID)
		_ = c.Close(websocket.StatusNormalClosure, "")
		return
	}
	if frame.Type != protocol.FrameTypeAuthResponse {
		s.directError(c, authCtx, errCodeAuthRequired, "authentication required", frame.MsgID)
		_ = c.Close(websocket.StatusNormalClosure, "")
		return
	}
	resp, err := protocol.DecodeAuthResponsePayload(frame.Payload)
	if err != nil {
		s.directError(c, authCtx, errCodeMalformedFrame, "malformed frame", frame.MsgID)
		_ = c.Close(websocket.StatusNormalClosure, "")
		return
	}
	deviceID, _, authErr := s.verifier.Verify(nonce, resp)
	if authErr != nil {
		// Coarse category only — never which key/device/IP failed.
		s.logger.Printf("authentication rejected")
		s.directError(c, authCtx, errCodeUnauthorized, "unauthorized", frame.MsgID)
		_ = c.Close(websocket.StatusNormalClosure, "")
		return
	}

	// --- authenticated connection ---
	conn := newWSConn(c, deviceID, s.cfg.OutboundQueueSize)
	go conn.pump()
	if old := s.registry.Register(deviceID, conn); old != nil {
		old.Close() // newest authenticated connection wins
	}
	defer func() {
		conn.Close()
		s.registry.Unregister(deviceID, conn)
	}()

	// AUTH_OK advertises the enforced limits (docs/PROTOCOL.md §4.3).
	okPayload, _ := protocol.AppendAuthOkPayload(nil, protocol.AuthOkPayload{
		MaxFrameBytes:   protocol.MaxFrameBytes,
		MaxMailboxBytes: uint32(s.cfg.Mailbox.PerDeviceMaxBytes),
		ServerTimeMs:    s.nowMs(),
	})
	okFrame := &protocol.Frame{
		Version:        protocol.Version1,
		Type:           protocol.FrameTypeAuthOK,
		MsgID:          randomMsgID(),
		TargetDeviceID: deviceID,
		TimestampMs:    s.nowMs(),
		Payload:        okPayload,
	}
	if okBytes, err := protocol.EncodeFrame(okFrame); err == nil {
		conn.Send(okBytes)
	}

	// Immediately flush queued offline messages FIFO (docs/PROTOCOL.md
	// §4.7 frames; entries stay in the mailbox until MSG_ACK wipes them).
	for _, queued := range s.mailbox.Peek(deviceID) {
		if !conn.Send(queued.Frame) {
			break
		}
	}

	// --- main read loop ---
	for {
		if !bucket.Allow() {
			conn.Send(s.errorFrameBytes(errCodeRateLimited, "rate limited", zeroID))
			return
		}
		msgType, data, err := c.Read(conn.ctx)
		if err != nil {
			return
		}
		if msgType != websocket.MessageBinary {
			conn.Send(s.errorFrameBytes(errCodeMalformedFrame, "malformed frame", zeroID))
			return
		}
		f, err := protocol.DecodeFrame(data)
		if err != nil {
			code := errCodeMalformedFrame
			reason := "malformed frame"
			if errors.Is(err, protocol.ErrFrameTooLarge) {
				code = errCodeFrameTooLarge
				reason = "frame too large"
			}
			conn.Send(s.errorFrameBytes(code, reason, zeroID))
			return
		}
		if err := s.dispatch(conn, &f); err != nil {
			return
		}
	}
}

// handleRTCConfig answers an authenticated RTC_CONFIG request (empty
// payload) with ICE servers + short-lived TURN credentials for this
// device. Dispatch only runs post-auth, so credential material never
// reaches unauthenticated sockets. Provider failures degrade to a
// non-fatal INTERNAL_ERROR reply (clients fall back to STUN).
func (s *Server) handleRTCConfig(conn *wsConn, f *protocol.Frame) error {
	p, err := protocol.DecodeRTCConfigPayload(f.Payload)
	if err != nil {
		return s.fatalMalformed(conn, f.MsgID)
	}
	if !p.IsRequest {
		// Response-shaped payloads from clients are a direction violation.
		return s.fatalMalformed(conn, f.MsgID)
	}
	servers, ttl, err := s.turns.IceServersFor(conn.ctx, hex.EncodeToString(conn.deviceID[:]))
	if err != nil {
		conn.Send(s.errorFrameBytes(errCodeInternal, "internal error", f.MsgID))
		return nil
	}
	converted := make([]protocol.RTCConfigServer, 0, len(servers))
	for _, srv := range servers {
		converted = append(converted, protocol.RTCConfigServer{
			URL:        srv.URL,
			Username:   srv.Username,
			Credential: srv.Credential,
		})
	}
	payload, err := protocol.AppendRTCConfigPayload(nil, protocol.RTCConfigPayload{
		Servers:    converted,
		TTLSeconds: uint32(ttl.Seconds()),
	})
	if err != nil {
		conn.Send(s.errorFrameBytes(errCodeInternal, "internal error", f.MsgID))
		return nil
	}
	return s.sendFrame(conn, &protocol.Frame{
		Version:        protocol.Version1,
		Type:           protocol.FrameTypeRTCConfig,
		MsgID:          f.MsgID,
		TargetDeviceID: conn.deviceID,
		TimestampMs:    s.nowMs(),
		Payload:        payload,
	})
}

// directError writes an ERROR frame directly (pre-auth, sole writer).
func (s *Server) directError(c *websocket.Conn, ctx context.Context, code uint16, reason string, echo [16]byte) {
	if b := s.errorFrameBytes(code, reason, echo); b != nil {
		_ = c.Write(ctx, websocket.MessageBinary, b)
	}
}

// fatalMalformed sends a fatal MALFORMED_FRAME error and closes the loop.
func (s *Server) fatalMalformed(conn *wsConn, echo [16]byte) error {
	conn.Send(s.errorFrameBytes(errCodeMalformedFrame, "malformed frame", echo))
	return errCloseConn
}

// dispatch handles one authenticated frame. It returns nil to continue the
// read loop, or errCloseConn for fatal violations (after queueing ERROR).
func (s *Server) dispatch(conn *wsConn, f *protocol.Frame) error {
	switch f.Type {
	case protocol.FrameTypePing:
		if _, err := protocol.DecodePingPayload(f.Payload); err != nil {
			return s.fatalMalformed(conn, f.MsgID)
		}
		payload, _ := protocol.AppendPongPayload(nil, protocol.PongPayload{})
		return s.sendFrame(conn, &protocol.Frame{
			Version:        protocol.Version1,
			Type:           protocol.FrameTypePong,
			MsgID:          f.MsgID,
			TargetDeviceID: protocol.ZeroDeviceID,
			TimestampMs:    s.nowMs(),
			Payload:        payload,
		})
	case protocol.FrameTypePong:
		if _, err := protocol.DecodePongPayload(f.Payload); err != nil {
			return s.fatalMalformed(conn, f.MsgID)
		}
		return nil
	case protocol.FrameTypeError:
		if _, err := protocol.DecodeErrorPayload(f.Payload); err != nil {
			return s.fatalMalformed(conn, f.MsgID)
		}
		return nil // client-reported errors are ignored (never logged)
	case protocol.FrameTypeMsgSend:
		return s.handleMsgSend(conn, f)
	case protocol.FrameTypeMsgAck:
		return s.handleMsgAck(conn, f)
	case protocol.FrameTypePreKeyUpload:
		return s.handlePreKeyUpload(conn, f)
	case protocol.FrameTypePreKeyFetch:
		return s.handlePreKeyFetch(conn, f)
	case protocol.FrameTypeRTCSignal:
		return s.handleRTCSignal(conn, f)
	case protocol.FrameTypeRTCConfig:
		return s.handleRTCConfig(conn, f)
	case protocol.FrameTypePushRegister:
		p, err := protocol.DecodePushRegisterPayload(f.Payload)
		if err != nil {
			return s.fatalMalformed(conn, f.MsgID)
		}
		// RAM-only subscription for the authenticated device (clients
		// re-register on every WS auth: a relay restart forgets them).
		// A nil/disabled dispatcher validates-and-drops, as before.
		if s.push != nil {
			s.push.Register(conn.deviceID, p)
		}
		return nil
	default:
		// Server→client types (AUTH_CHALLENGE/AUTH_OK/PREKEY_BUNDLE/
		// MSG_DELIVER) and repeat AUTH_RESPONSE from a client are
		// protocol violations in v1.
		return s.fatalMalformed(conn, f.MsgID)
	}
}

// sendFrame encodes and queues a frame; queue-full/closed is fatal for
// this connection (Send already closed it).
func (s *Server) sendFrame(conn *wsConn, f *protocol.Frame) error {
	enc, err := protocol.EncodeFrame(f)
	if err != nil {
		return s.fatalMalformed(conn, f.MsgID)
	}
	if !conn.Send(enc) {
		return errCloseConn
	}
	return nil
}

func (s *Server) handleMsgSend(conn *wsConn, f *protocol.Frame) error {
	p, err := protocol.DecodeMsgSendPayload(f.Payload)
	if err != nil {
		return s.fatalMalformed(conn, f.MsgID)
	}
	if f.TargetDeviceID == protocol.ZeroDeviceID {
		conn.Send(s.errorFrameBytes(errCodeUnknownDevice, "unknown device", f.MsgID))
		return nil
	}
	// The relay overwrites the claimed sender with the authenticated
	// device ID (docs/PROTOCOL.md §4.7); clients must never trust the
	// sender field of a MSG_SEND on the wire.
	deliverPayload, err := protocol.AppendMsgDeliverPayload(nil, protocol.MsgEnvelopePayload{
		SenderDeviceID: conn.deviceID,
		Envelope:       p.Envelope,
	})
	if err != nil {
		return s.fatalMalformed(conn, f.MsgID)
	}
	deliver := &protocol.Frame{
		Version:        protocol.Version1,
		Type:           protocol.FrameTypeMsgDeliver,
		MsgID:          f.MsgID, // preserved for MSG_ACK correlation
		TargetDeviceID: f.TargetDeviceID,
		TimestampMs:    s.nowMs(),
		Payload:        deliverPayload,
	}
	enc, err := protocol.EncodeFrame(deliver)
	if err != nil {
		return s.fatalMalformed(conn, f.MsgID)
	}
	// Remember who sent this MsgID so the recipient's MSG_ACK can be
	// forwarded back (delivered ticks); metadata only, never payloads.
	s.ackRoutes.remember(f.MsgID, conn.deviceID)
	if s.registry.SendTo(f.TargetDeviceID, enc) {
		return nil // online delivery: mailbox untouched
	}
	// Offline (or slow consumer): queue in RAM only. Enqueue reports
	// false only for a duplicate MsgID (retry) or a closed mailbox, in
	// which case there is nothing further to do.
	if s.mailbox.Enqueue(f.TargetDeviceID, f.MsgID, enc) && s.push != nil {
		// Metadata-free wake-up for the disconnected device. Debounced
		// inside the push package (max one per cooldown per device)
		// and fired on a goroutine, so it never stalls this read loop;
		// the payload is always the fixed {"t":"wake"}.
		s.push.Wake(f.TargetDeviceID)
	}
	return nil
}

func (s *Server) handleMsgAck(conn *wsConn, f *protocol.Frame) error {
	p, err := protocol.DecodeMsgAckPayload(f.Payload)
	if err != nil {
		return s.fatalMalformed(conn, f.MsgID)
	}
	// Both DELIVERED and REJECTED are terminal for the queued copy:
	// Ack zeroes the frame bytes immediately (clear) in RAM.
	s.mailbox.Ack(conn.deviceID, p.AckedMsgID)
	// Forward a copy to the original sender (when known and not the
	// acker itself) so it can advance queued → sent → delivered and drop
	// its outbox entry. The payload carries only the acked MsgID + status.
	if sender, ok := s.ackRoutes.lookupAndForget(p.AckedMsgID); ok && sender != conn.deviceID {
		payload, err := protocol.AppendMsgAckPayload(nil, p)
		if err == nil {
			enc, err := protocol.EncodeFrame(&protocol.Frame{
				Version:        protocol.Version1,
				Type:           protocol.FrameTypeMsgAck,
				MsgID:          f.MsgID,
				TargetDeviceID: sender,
				TimestampMs:    s.nowMs(),
				Payload:        payload,
			})
			if err == nil {
				s.registry.SendTo(sender, enc)
			}
		}
	}
	return nil
}

func (s *Server) handlePreKeyUpload(conn *wsConn, f *protocol.Frame) error {
	p, err := protocol.DecodePreKeyUploadPayload(f.Payload)
	if err != nil {
		return s.fatalMalformed(conn, f.MsgID)
	}
	// The signed prekey signature must verify under the claimed identity
	// Ed25519 key (docs/PROTOCOL.md §4.4); garbage bundles are refused
	// (non-fatally) instead of being stored for other clients to fetch.
	if !ed25519.Verify(ed25519.PublicKey(p.IdentityEd25519PubKey[:]), p.SignedPreKeyPubKey[:], p.SignedPreKeySignature[:]) {
		conn.Send(s.errorFrameBytes(errCodeMalformedFrame, "invalid prekey signature", f.MsgID))
		return nil
	}
	s.prekeys.Put(conn.deviceID, p)
	return nil
}

func (s *Server) handlePreKeyFetch(conn *wsConn, f *protocol.Frame) error {
	if _, err := protocol.DecodePreKeyFetchPayload(f.Payload); err != nil {
		return s.fatalMalformed(conn, f.MsgID)
	}
	if f.TargetDeviceID == protocol.ZeroDeviceID {
		conn.Send(s.errorFrameBytes(errCodeUnknownDevice, "unknown device", f.MsgID))
		return nil
	}
	bundle, ok := s.prekeys.Fetch(f.TargetDeviceID) // atomically pops one OPK
	if !ok {
		conn.Send(s.errorFrameBytes(errCodeUnknownDevice, "unknown device", f.MsgID))
		return nil
	}
	payload, err := protocol.AppendPreKeyBundlePayload(nil, bundle)
	if err != nil {
		conn.Send(s.errorFrameBytes(errCodeInternal, "internal error", f.MsgID))
		return nil
	}
	return s.sendFrame(conn, &protocol.Frame{
		Version:        protocol.Version1,
		Type:           protocol.FrameTypePreKeyBundle,
		MsgID:          f.MsgID,
		TargetDeviceID: conn.deviceID,
		TimestampMs:    s.nowMs(),
		Payload:        payload,
	})
}

func (s *Server) handleRTCSignal(conn *wsConn, f *protocol.Frame) error {
	p, err := protocol.DecodeRTCSignalPayload(f.Payload)
	if err != nil {
		return s.fatalMalformed(conn, f.MsgID)
	}
	if f.TargetDeviceID == protocol.ZeroDeviceID {
		conn.Send(s.errorFrameBytes(errCodeUnknownDevice, "unknown device", f.MsgID))
		return nil
	}
	// Relay-forwarded verbatim (re-encoded only to copy the payload):
	// the SDP/ICE bytes are E2EE ciphertext the relay never reads, and
	// signals are ephemeral — an offline peer gets an ERROR, no mailbox.
	payload, err := protocol.AppendRTCSignalPayload(nil, p)
	if err != nil {
		return s.fatalMalformed(conn, f.MsgID)
	}
	enc, err := protocol.EncodeFrame(&protocol.Frame{
		Version:        protocol.Version1,
		Type:           protocol.FrameTypeRTCSignal,
		MsgID:          f.MsgID,
		TargetDeviceID: f.TargetDeviceID,
		TimestampMs:    s.nowMs(),
		Payload:        payload,
	})
	if err != nil {
		return s.fatalMalformed(conn, f.MsgID)
	}
	if !s.registry.SendTo(f.TargetDeviceID, enc) {
		conn.Send(s.errorFrameBytes(errCodeUnknownDevice, "unknown device", f.MsgID))
	}
	return nil
}
