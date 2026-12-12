// Package auth implements the NullWire relay authentication layer:
// Ed25519 challenge-response handshakes verified against an in-memory
// allowlist of authorized device public keys, plus single-use HMAC invite
// tokens that admit new keys without a server restart.
//
// Nothing in this package touches disk. The allowlist and redeemed-invite
// set live only in RAM; a server restart forgets invite admissions (the
// admin re-issues allowlist keys via NULLWIRE_ALLOWLIST_KEYS or mints fresh
// invites). No function logs keys, tokens, signatures, or device IDs.
package auth

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"nullwire/server/internal/protocol"
)

// Error categories for authentication failures. The relay maps all of these
// to a single generic client-facing "unauthorized" error so as not to leak
// which check failed; the categories exist for coarse internal handling
// and tests.
var (
	// ErrBadSignature means the Ed25519 signature over nonce||DeviceID did
	// not verify against the claimed public key.
	ErrBadSignature = errors.New("auth: bad signature")
	// ErrUnauthorized means the key is neither allowlisted nor admitted by
	// a valid invite token (or the invite token itself was invalid,
	// expired, or already redeemed).
	ErrUnauthorized = errors.New("auth: unauthorized")
	// ErrInvalidDeviceID means the claimed DeviceID was all zeros.
	ErrInvalidDeviceID = errors.New("auth: invalid device id")
	// ErrChallengeFailed means a fresh server nonce could not be drawn.
	ErrChallengeFailed = errors.New("auth: challenge generation failed")
)

// Allowlist is a concurrency-safe in-memory set of authorized Ed25519
// public keys (32 bytes each).
type Allowlist struct {
	mu   sync.RWMutex
	keys map[[32]byte]struct{}
}

// NewAllowlist creates an Allowlist containing the given public keys.
func NewAllowlist(pubkeys ...[32]byte) *Allowlist {
	a := &Allowlist{keys: make(map[[32]byte]struct{}, len(pubkeys))}
	for _, k := range pubkeys {
		a.keys[k] = struct{}{}
	}
	return a
}

// ParseAllowlistEnv parses the NULLWIRE_ALLOWLIST_KEYS format: a
// comma- and/or whitespace-separated list of 64-character hex-encoded
// Ed25519 public keys. An empty string yields an empty allowlist. Error
// messages never echo key material; they identify only the offending
// entry's position.
func ParseAllowlistEnv(s string) (*Allowlist, error) {
	a := NewAllowlist()
	fields := strings.FieldsFunc(s, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t' || r == '\n' || r == '\r'
	})
	for i, f := range fields {
		raw, err := hex.DecodeString(f)
		if err != nil || len(raw) != 32 {
			return nil, fmt.Errorf("auth: invalid allowlist key at position %d: want 64 hex characters", i+1)
		}
		var key [32]byte
		copy(key[:], raw)
		a.Add(key)
	}
	return a, nil
}

// Add admits a public key into the allowlist (invite redemption path).
func (a *Allowlist) Add(pub [32]byte) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.keys[pub] = struct{}{}
}

// Contains reports whether pub is allowlisted.
func (a *Allowlist) Contains(pub [32]byte) bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	_, ok := a.keys[pub]
	return ok
}

// Len returns the number of allowlisted keys (internal/operational use
// only; never exposed over the wire).
func (a *Allowlist) Len() int {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return len(a.keys)
}

// Verifier performs challenge issuance and AUTH_RESPONSE verification for
// one handshake at a time (each Verify call is independent; the caller
// supplies the nonce it issued for that connection).
type Verifier struct {
	allow   *Allowlist
	invites *InviteRedeemer

	// Now returns the current time; injectable for tests. Defaults to
	// time.Now.
	Now func() time.Time
}

// NewVerifier creates a Verifier backed by the given allowlist and invite
// redeemer. Either may be nil (nil allowlist admits nobody by key; nil
// redeemer disables invite redemption, as does a redeemer built with an
// empty secret).
func NewVerifier(allow *Allowlist, invites *InviteRedeemer) *Verifier {
	if allow == nil {
		allow = NewAllowlist()
	}
	return &Verifier{allow: allow, invites: invites, Now: time.Now}
}

// Allowlist exposes the backing allowlist (e.g. for invite admission
// bookkeeping by the caller).
func (v *Verifier) Allowlist() *Allowlist { return v.allow }

// IssueChallenge draws a fresh 32-byte server nonce for AUTH_CHALLENGE.
func (v *Verifier) IssueChallenge() ([protocol.SizeNonce]byte, error) {
	var nonce [protocol.SizeNonce]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nonce, ErrChallengeFailed
	}
	return nonce, nil
}

// Verify checks an AUTH_RESPONSE payload against the nonce this server
// issued for the connection. On success it returns the authenticated
// DeviceID and Ed25519 public key. The signature is over
// nonce (32B) || DeviceID (16B) per docs/PROTOCOL.md §4.2.
//
// Admission order: an already-allowlisted key is accepted without
// consuming any invite token that may also be present. Otherwise, if an
// invite token is present it is redeemed (single-use); successful
// redemption admits the key into the in-memory allowlist.
func (v *Verifier) Verify(nonce [protocol.SizeNonce]byte, resp protocol.AuthResponsePayload) (deviceID [16]byte, pub [32]byte, err error) {
	deviceID = resp.DeviceID
	pub = resp.Ed25519PubKey
	if deviceID == protocol.ZeroDeviceID {
		return deviceID, pub, ErrInvalidDeviceID
	}
	msg := make([]byte, 0, protocol.SizeNonce+16)
	msg = append(msg, nonce[:]...)
	msg = append(msg, deviceID[:]...)
	if !ed25519.Verify(ed25519.PublicKey(pub[:]), msg, resp.Signature[:]) {
		return deviceID, pub, ErrBadSignature
	}
	if v.allow.Contains(pub) {
		return deviceID, pub, nil
	}
	if resp.HasInviteToken && v.invites != nil && v.invites.Redeem(resp.InviteToken, v.Now()) {
		v.allow.Add(pub)
		return deviceID, pub, nil
	}
	return deviceID, pub, ErrUnauthorized
}
