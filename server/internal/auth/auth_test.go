package auth_test

import (
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	"nullwire/server/internal/auth"
	"nullwire/server/internal/protocol"
)

type testDevice struct {
	priv     ed25519.PrivateKey
	pub      [32]byte
	deviceID [16]byte
}

func newTestDevice(t *testing.T, fill byte) testDevice {
	t.Helper()
	pubKey, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	var pub [32]byte
	copy(pub[:], pubKey)
	var id [16]byte
	for i := range id {
		id[i] = fill + byte(i)
	}
	return testDevice{priv: priv, pub: pub, deviceID: id}
}

func (d testDevice) response(t *testing.T, nonce [32]byte, invite *[32]byte) protocol.AuthResponsePayload {
	t.Helper()
	msg := append(append([]byte{}, nonce[:]...), d.deviceID[:]...)
	p := protocol.AuthResponsePayload{
		DeviceID:      d.deviceID,
		Ed25519PubKey: d.pub,
	}
	copy(p.Signature[:], ed25519.Sign(d.priv, msg))
	if invite != nil {
		p.InviteToken = *invite
		p.HasInviteToken = true
	}
	return p
}

func TestParseAllowlistEnvValid(t *testing.T) {
	a1 := strings.Repeat("aa", 32)
	a2 := strings.Repeat("01", 32)
	allow, err := auth.ParseAllowlistEnv(a1 + ", " + a2 + "\n" + a1)
	if err != nil {
		t.Fatal(err)
	}
	if allow.Len() != 2 {
		t.Fatalf("Len = %d, want 2 (dup collapsed)", allow.Len())
	}
	var k [32]byte
	copy(k[:], bytesFromHex(t, a2))
	if !allow.Contains(k) {
		t.Fatal("expected second key present")
	}
	empty, err := auth.ParseAllowlistEnv("")
	if err != nil || empty.Len() != 0 {
		t.Fatalf("empty env: len=%d err=%v", empty.Len(), err)
	}
}

func bytesFromHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestParseAllowlistEnvInvalidDoesNotLeakKey(t *testing.T) {
	badEntry := "deadbeef-secret-ish"
	_, err := auth.ParseAllowlistEnv(strings.Repeat("aa", 32) + "," + badEntry)
	if err == nil {
		t.Fatal("expected error")
	}
	if strings.Contains(err.Error(), badEntry) || strings.Contains(err.Error(), "deadbeef") {
		t.Fatalf("error leaks key material: %v", err)
	}
	if !strings.Contains(err.Error(), "position 2") {
		t.Fatalf("error should name position only: %v", err)
	}
}

func TestVerifyAllowlistedKey(t *testing.T) {
	dev := newTestDevice(t, 0x10)
	v := auth.NewVerifier(auth.NewAllowlist(dev.pub), nil)
	nonce, err := v.IssueChallenge()
	if err != nil {
		t.Fatal(err)
	}
	id, pub, err := v.Verify(nonce, dev.response(t, nonce, nil))
	if err != nil {
		t.Fatal(err)
	}
	if id != dev.deviceID || pub != dev.pub {
		t.Fatalf("returned id/pub mismatch: %x %x", id, pub)
	}
}

func TestVerifyBadSignatureRejected(t *testing.T) {
	dev := newTestDevice(t, 0x20)
	v := auth.NewVerifier(auth.NewAllowlist(dev.pub), nil)
	nonce, _ := v.IssueChallenge()
	resp := dev.response(t, nonce, nil)
	resp.Signature[0] ^= 0xFF
	if _, _, err := v.Verify(nonce, resp); !errors.Is(err, auth.ErrBadSignature) {
		t.Fatalf("want ErrBadSignature, got %v", err)
	}
	// Signature over the wrong device ID also fails.
	other := newTestDevice(t, 0x30)
	resp2 := dev.response(t, nonce, nil)
	copy(resp2.DeviceID[:], other.deviceID[:]) // signed for dev.deviceID
	if _, _, err := v.Verify(nonce, resp2); !errors.Is(err, auth.ErrBadSignature) {
		t.Fatalf("wrong-device signature: want ErrBadSignature, got %v", err)
	}
}

func TestVerifyUnauthorizedKeyRejected(t *testing.T) {
	dev := newTestDevice(t, 0x40)
	v := auth.NewVerifier(auth.NewAllowlist(), auth.NewInviteRedeemer([]byte("secret")))
	nonce, _ := v.IssueChallenge()
	if _, _, err := v.Verify(nonce, dev.response(t, nonce, nil)); !errors.Is(err, auth.ErrUnauthorized) {
		t.Fatalf("want ErrUnauthorized, got %v", err)
	}
	// A zero DeviceID is rejected outright even with a valid signature.
	resp := dev.response(t, nonce, nil)
	resp.DeviceID = [16]byte{}
	msg := append(append([]byte{}, nonce[:]...), resp.DeviceID[:]...)
	copy(resp.Signature[:], ed25519.Sign(dev.priv, msg))
	if _, _, err := v.Verify(nonce, resp); !errors.Is(err, auth.ErrInvalidDeviceID) {
		t.Fatalf("zero device: want ErrInvalidDeviceID, got %v", err)
	}
}

func TestVerifyInviteRedeemsOnceAndAdmitsKey(t *testing.T) {
	secret := []byte("invite-secret-for-test")
	redeemer := auth.NewInviteRedeemer(secret)
	allow := auth.NewAllowlist()
	v := auth.NewVerifier(allow, redeemer)

	friend := newTestDevice(t, 0x50)
	stranger := newTestDevice(t, 0x60)

	token, err := auth.MintInvite(secret, time.Now(), time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	// 1) Friend redeems the invite and is admitted.
	nonce, _ := v.IssueChallenge()
	if _, _, err := v.Verify(nonce, friend.response(t, nonce, &token)); err != nil {
		t.Fatalf("invite redemption should succeed: %v", err)
	}
	if !allow.Contains(friend.pub) {
		t.Fatal("friend key not admitted to allowlist after redemption")
	}

	// 2) Friend reconnects without any invite (now allowlisted).
	nonce, _ = v.IssueChallenge()
	if _, _, err := v.Verify(nonce, friend.response(t, nonce, nil)); err != nil {
		t.Fatalf("admitted key should authenticate without invite: %v", err)
	}

	// 3) Replay of the same token by a different key fails.
	nonce, _ = v.IssueChallenge()
	if _, _, err := v.Verify(nonce, stranger.response(t, nonce, &token)); !errors.Is(err, auth.ErrUnauthorized) {
		t.Fatalf("invite replay: want ErrUnauthorized, got %v", err)
	}
}

func TestVerifyExpiredAndForgedInvitesRejected(t *testing.T) {
	secret := []byte("invite-secret-for-test")
	dev := newTestDevice(t, 0x70)

	cases := []struct {
		name  string
		token [32]byte
	}{
		{"expired", mustMint(t, secret, time.Now().Add(-2*time.Hour), time.Hour)},
		{"wrong secret", mustMint(t, []byte("other-secret"), time.Now(), time.Hour)},
	}
	// Corrupted tag.
	forged := mustMint(t, secret, time.Now(), time.Hour)
	forged[31] ^= 0x01
	cases = append(cases, struct {
		name  string
		token [32]byte
	}{"corrupted tag", forged})

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v := auth.NewVerifier(auth.NewAllowlist(), auth.NewInviteRedeemer(secret))
			nonce, _ := v.IssueChallenge()
			if _, _, err := v.Verify(nonce, dev.response(t, nonce, &tc.token)); !errors.Is(err, auth.ErrUnauthorized) {
				t.Fatalf("want ErrUnauthorized, got %v", err)
			}
		})
	}

	// Invites disabled (empty secret redeemer): even a well-formed token fails.
	v := auth.NewVerifier(auth.NewAllowlist(), auth.NewInviteRedeemer(nil))
	nonce, _ := v.IssueChallenge()
	tok := mustMint(t, secret, time.Now(), time.Hour)
	if _, _, err := v.Verify(nonce, dev.response(t, nonce, &tok)); !errors.Is(err, auth.ErrUnauthorized) {
		t.Fatalf("disabled invites: want ErrUnauthorized, got %v", err)
	}
}

func mustMint(t *testing.T, secret []byte, now time.Time, ttl time.Duration) [32]byte {
	t.Helper()
	tok, err := auth.MintInvite(secret, now, ttl)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func TestMintInviteValidationAndBoundary(t *testing.T) {
	if _, err := auth.MintInvite(nil, time.Now(), time.Hour); !errors.Is(err, auth.ErrInviteBadSecret) {
		t.Fatalf("empty secret: %v", err)
	}
	if _, err := auth.MintInvite([]byte("s"), time.Now(), 0); !errors.Is(err, auth.ErrInviteBadTTL) {
		t.Fatalf("zero ttl: %v", err)
	}
	secret := []byte("boundary-secret")
	base := time.Unix(1_700_000_000, 0)
	tok := mustMint(t, secret, base, time.Hour)
	// Valid one second before expiry, invalid at/after expiry.
	if !auth.NewInviteRedeemer(secret).Redeem(tok, base.Add(time.Hour-time.Second)) {
		t.Fatal("token should redeem 1s before expiry")
	}
	if auth.NewInviteRedeemer(secret).Redeem(tok, base.Add(time.Hour)) {
		t.Fatal("token must not redeem at expiry")
	}
}

func TestAllowlistedKeyDoesNotConsumeInvite(t *testing.T) {
	secret := []byte("invite-secret-for-test")
	redeemer := auth.NewInviteRedeemer(secret)
	dev := newTestDevice(t, 0x80)
	v := auth.NewVerifier(auth.NewAllowlist(dev.pub), redeemer)
	token := mustMint(t, secret, time.Now(), time.Hour)
	nonce, _ := v.IssueChallenge()
	if _, _, err := v.Verify(nonce, dev.response(t, nonce, &token)); err != nil {
		t.Fatal(err)
	}
	// The token was not consumed by the allowlisted login: a stranger can
	// still redeem it.
	stranger := newTestDevice(t, 0x90)
	v2 := auth.NewVerifier(auth.NewAllowlist(), redeemer)
	nonce, _ = v2.IssueChallenge()
	if _, _, err := v2.Verify(nonce, stranger.response(t, nonce, &token)); err != nil {
		t.Fatalf("unconsumed invite should still redeem for stranger: %v", err)
	}
}
