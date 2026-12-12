package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"sync"
	"time"
)

// Invite tokens (docs/PROTOCOL.md §4.2: the optional 32-byte InviteToken in
// AUTH_RESPONSE).
//
// Wire layout of the 32-byte token:
//
//	expiryUnix  uint64 BE (8B)  — Unix seconds at which the invite expires
//	jti         [8]byte random  — distinguishes tokens minted together
//	tag         16B             — HMAC-SHA256(secret, domain||expiry||jti)[:16]
//
// The admin mints tokens offline with the `invite` CLI subcommand (same
// NULLWIRE_INVITE_SECRET the server was started with), so new friends can
// be admitted without restarting the server. Verification is stateless
// apart from the in-memory redeemed set, which makes each token single-use
// for the lifetime of the server process. Everything is RAM-only: after a
// restart, previously redeemed tokens become redeemable again until their
// expiry (and previously admitted keys must be re-admitted via the env
// allowlist or a fresh invite) — an accepted consequence of the zero-disk
// invariant, mitigated by short TTLs.

const inviteDomain = "NullWire-invite-v1"

const (
	inviteExpiryLen = 8
	inviteJtiLen    = 8
	inviteTagLen    = 16
	// InviteTokenLen is the fixed wire size of an invite token.
	InviteTokenLen = inviteExpiryLen + inviteJtiLen + inviteTagLen // 32
)

var (
	// ErrInviteBadSecret is returned by MintInvite when no secret is set.
	ErrInviteBadSecret = errors.New("auth: invite secret is empty")
	// ErrInviteBadTTL is returned by MintInvite for a non-positive TTL.
	ErrInviteBadTTL = errors.New("auth: invite ttl must be positive")
)

// mintTag computes the truncated HMAC tag for the given expiry/jti pair.
func mintTag(secret []byte, expiryBytes []byte, jti []byte) []byte {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(inviteDomain))
	mac.Write(expiryBytes)
	mac.Write(jti)
	sum := mac.Sum(nil)
	tag := make([]byte, inviteTagLen)
	copy(tag, sum[:inviteTagLen])
	return tag
}

// MintInvite creates a fresh invite token expiring at now+ttl, signed with
// secret. Exported for the CLI subcommand and tests.
func MintInvite(secret []byte, now time.Time, ttl time.Duration) ([InviteTokenLen]byte, error) {
	var token [InviteTokenLen]byte
	if len(secret) == 0 {
		return token, ErrInviteBadSecret
	}
	if ttl <= 0 {
		return token, ErrInviteBadTTL
	}
	expiry := now.Add(ttl).Unix()
	var expiryBytes [inviteExpiryLen]byte
	binary.BigEndian.PutUint64(expiryBytes[:], uint64(expiry))
	jti := token[inviteExpiryLen : inviteExpiryLen+inviteJtiLen]
	if _, err := rand.Read(jti); err != nil {
		return token, err
	}
	copy(token[0:inviteExpiryLen], expiryBytes[:])
	copy(token[inviteExpiryLen+inviteJtiLen:], mintTag(secret, expiryBytes[:], jti))
	return token, nil
}

// InviteRedeemer verifies invite tokens against a shared secret and tracks
// redeemed tokens in RAM to enforce single-use semantics. A redeemer with
// an empty secret never redeems anything (invites disabled).
type InviteRedeemer struct {
	mu       sync.Mutex
	secret   []byte
	redeemed map[[sha256.Size]byte]uint64 // sha256(token) -> expiryUnix
}

// NewInviteRedeemer creates a redeemer for the given secret (copied). An
// empty secret disables redemption.
func NewInviteRedeemer(secret []byte) *InviteRedeemer {
	cp := make([]byte, len(secret))
	copy(cp, secret)
	return &InviteRedeemer{secret: cp, redeemed: make(map[[sha256.Size]byte]uint64)}
}

// Redeem reports whether token is a valid, unexpired, not-yet-redeemed
// invite. The first successful redemption consumes the token; any replay
// (by any key) fails. Expired redemption records are pruned opportunistically.
func (r *InviteRedeemer) Redeem(token [InviteTokenLen]byte, now time.Time) bool {
	if r == nil || len(r.secret) == 0 {
		return false
	}
	expiryBytes := token[0:inviteExpiryLen]
	expiry := binary.BigEndian.Uint64(expiryBytes)
	nowUnix := uint64(now.Unix())
	// Token is valid strictly before its expiry second.
	if nowUnix >= expiry || expiry == 0 {
		return false
	}
	jti := token[inviteExpiryLen : inviteExpiryLen+inviteJtiLen]
	wantTag := mintTag(r.secret, expiryBytes, jti)
	gotTag := token[inviteExpiryLen+inviteJtiLen:]
	if subtle.ConstantTimeCompare(wantTag, gotTag) != 1 {
		return false
	}
	key := sha256.Sum256(token[:])
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, seen := r.redeemed[key]; seen {
		return false
	}
	// Prune expired records so the map stays bounded by live invites.
	for k, exp := range r.redeemed {
		if exp <= nowUnix {
			delete(r.redeemed, k)
		}
	}
	r.redeemed[key] = expiry
	return true
}
