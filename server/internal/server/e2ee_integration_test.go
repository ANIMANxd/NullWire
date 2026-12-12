package server_test

import (
	"crypto/ed25519"
	"testing"
	"time"

	"nullwire/server/internal/protocol"
)

// TestE2EEOnlineOfflineAckForwardingAndMailboxEmpty is the Go half of the
// Prompt 05 end-to-end integration test: two simulated clients exchange
// prekey bundles through the relay (the contact-exchange step), send a
// message online, then a second message while the recipient is offline.
// It verifies the recipient's MSG_ACK is forwarded to the sender (so the
// sender can advance queued → sent → delivered) and that the RAM mailbox
// returns to len == 0 after the offline flush is ACKed. Envelope bytes
// stay opaque here; full ratchet decryption is verified by the TypeScript
// integration test (client/src/transport/__tests__/integration.test.ts),
// which drives the same relay binary with real vault workers.
func TestE2EEOnlineOfflineAckForwardingAndMailboxEmpty(t *testing.T) {
	alice := newTestDevice(t, 0x61)
	bob := newTestDevice(t, 0x71)
	h := newHarness(t, nil, [][32]byte{alice.pub, bob.pub}, nil)

	aliceCl := h.authenticate(t, alice, nil)
	bobCl := h.authenticate(t, bob, nil)

	// --- contact exchange: Bob uploads a bundle, Alice fetches it --------
	spk := [32]byte{0x5B}
	var bobSig [64]byte
	copy(bobSig[:], ed25519.Sign(bob.priv, spk[:]))
	upload := protocol.PreKeyUploadPayload{
		IdentityEd25519PubKey: bob.pub,
		IdentityX25519PubKey:  [32]byte{0x23},
		SignedPreKeyPubKey:    spk,
		SignedPreKeySignature: bobSig,
	}
	var opk protocol.OneTimePreKey
	opk.KeyID = [16]byte{0xB1}
	opk.PubKey = [32]byte{0xC1}
	upload.OneTimePreKeys = []protocol.OneTimePreKey{opk}
	uploadPayload, err := protocol.AppendPreKeyUploadPayload(nil, upload)
	if err != nil {
		t.Fatal(err)
	}
	bobCl.send(t, &protocol.Frame{
		Version: protocol.Version1, Type: protocol.FrameTypePreKeyUpload, MsgID: randomID(t),
		TargetDeviceID: protocol.ZeroDeviceID, TimestampMs: uint64(time.Now().UnixMilli()), Payload: uploadPayload,
	})
	// Sync: Bob's read loop is sequential, so his PONG proves the upload stored.
	bobCl.send(t, &protocol.Frame{
		Version: protocol.Version1, Type: protocol.FrameTypePing, MsgID: randomID(t),
		TargetDeviceID: protocol.ZeroDeviceID, TimestampMs: uint64(time.Now().UnixMilli()),
	})
	if f := bobCl.next(t); f.Type != protocol.FrameTypePong {
		t.Fatalf("prekey upload sync = %v, want PONG", f.Type)
	}

	aliceCl.send(t, &protocol.Frame{
		Version: protocol.Version1, Type: protocol.FrameTypePreKeyFetch, MsgID: randomID(t),
		TargetDeviceID: bob.deviceID, TimestampMs: uint64(time.Now().UnixMilli()),
	})
	fetched := aliceCl.next(t)
	if fetched.Type != protocol.FrameTypePreKeyBundle {
		t.Fatalf("alice fetch = %v, want PREKEY_BUNDLE", fetched.Type)
	}
	bundle, err := protocol.DecodePreKeyBundlePayload(fetched.Payload)
	if err != nil {
		t.Fatal(err)
	}
	if bundle.IdentityEd25519PubKey != bob.pub || len(bundle.OneTimePreKeys) != 1 {
		t.Fatalf("fetched bundle mismatch: %+v", bundle)
	}
	if !ed25519.Verify(ed25519.PublicKey(bundle.IdentityEd25519PubKey[:]), bundle.SignedPreKeyPubKey[:], bundle.SignedPreKeySignature[:]) {
		t.Fatal("fetched signed-prekey signature does not verify")
	}

	ack := func(cl *wsClient, acked [16]byte) {
		payload, _ := protocol.AppendMsgAckPayload(nil, protocol.MsgAckPayload{AckedMsgID: acked, Status: protocol.MsgAckDelivered})
		cl.send(t, &protocol.Frame{
			Version: protocol.Version1, Type: protocol.FrameTypeMsgAck, MsgID: randomID(t),
			TargetDeviceID: protocol.ZeroDeviceID, TimestampMs: uint64(time.Now().UnixMilli()), Payload: payload,
		})
	}
	expectForwardedAck := func(wantMsgID [16]byte) {
		f := aliceCl.next(t)
		if f.Type != protocol.FrameTypeMsgAck {
			t.Fatalf("alice ack frame = %v, want MSG_ACK forwarded", f.Type)
		}
		if f.TargetDeviceID != alice.deviceID {
			t.Fatal("forwarded MSG_ACK not addressed to the original sender")
		}
		p, err := protocol.DecodeMsgAckPayload(f.Payload)
		if err != nil {
			t.Fatal(err)
		}
		if p.AckedMsgID != wantMsgID || p.Status != protocol.MsgAckDelivered {
			t.Fatalf("forwarded ack = %+v, want delivered for %x", p, wantMsgID)
		}
	}

	// --- online message + forwarded ACK ------------------------------------
	onlineID := randomID(t)
	aliceCl.send(t, msgSendFrame(t, onlineID, bob.deviceID, alice.deviceID, []byte("online-envelope")))
	deliver := bobCl.next(t)
	if deliver.Type != protocol.FrameTypeMsgDeliver || deliver.MsgID != onlineID {
		t.Fatalf("bob online delivery = %v, want MSG_DELIVER %x", deliver.Type, onlineID)
	}
	if h.mailbox.Len(bob.deviceID) != 0 {
		t.Fatal("online delivery touched the mailbox")
	}
	ack(bobCl, onlineID)
	expectForwardedAck(onlineID)

	// --- offline message: mailbox → flush on reconnect → wipe on ACK -----
	bobCl.close()
	pollUntil(t, "bob offline", func() bool { return !h.registry.Online(bob.deviceID) })

	offlineID := randomID(t)
	aliceCl.send(t, msgSendFrame(t, offlineID, bob.deviceID, alice.deviceID, []byte("offline-envelope")))
	pollUntil(t, "offline message queued", func() bool { return h.mailbox.Len(bob.deviceID) == 1 })

	bobCl2 := h.authenticate(t, bob, nil)
	flushed := bobCl2.next(t)
	if flushed.Type != protocol.FrameTypeMsgDeliver || flushed.MsgID != offlineID {
		t.Fatalf("bob reconnect flush = %v, want MSG_DELIVER %x", flushed.Type, offlineID)
	}
	if h.mailbox.Len(bob.deviceID) != 1 {
		t.Fatal("mailbox drained on flush instead of on ACK")
	}
	ack(bobCl2, offlineID)
	pollUntil(t, "mailbox empty after ACK", func() bool { return h.mailbox.Len(bob.deviceID) == 0 })
	expectForwardedAck(offlineID)
	if h.mailbox.Len(bob.deviceID) != 0 || h.mailbox.GlobalBytes() != 0 {
		t.Fatal("mailbox not empty at end of integration flow")
	}
}
