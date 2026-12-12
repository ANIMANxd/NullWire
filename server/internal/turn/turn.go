// Package turn provides ICE configuration for NullWire calls (Prompt 07):
// public STUN servers plus short-lived TURN credentials, delivered to
// authenticated peers only via the RTC_CONFIG control frame.
//
// Two credential sources exist, both time-limited (12h default TTL):
//   - EmbeddedProvider: an embedded pion/turn/v4 server inside the relay
//     binary (ideal on OCI Always Free egress). Credentials use the
//     RFC 5389 TURN REST ephemeral scheme (HMAC-SHA1 over
//     "expiry:userID") understood by pion's LongTermTURNRESTAuthHandler.
//   - CloudflareProvider: Cloudflare Realtime TURN credentials generated
//     over the Cloudflare API (1 TB/mo free tier), behind a hard monthly
//     request quota guard so a misconfigured or abusive client population
//     can never burn opaque API quota.
//
// Nothing here logs credentials, usernames, or peer identifiers. All
// credential material is RAM-only; a relay restart mints fresh secrets
// (zero-disk invariant).
package turn

import (
	"context"
	"crypto/hmac"
	"crypto/sha1" //nolint:gosec // TURN REST auth is HMAC-SHA1 by spec (RFC 5389)
	"encoding/base64"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/pion/logging"
	pionturn "github.com/pion/turn/v4"
)

// DefaultSTUNServers are the free public STUN endpoints advertised to
// clients (AGENTS.md §1.6: free public STUN is the $0 default).
var DefaultSTUNServers = []string{
	"stun:stun.cloudflare.com:3478",
	"stun:stun.l.google.com:19302",
}

// DefaultCredentialTTL is the lifetime of issued TURN credentials.
const DefaultCredentialTTL = 12 * time.Hour

// IceServer is one RTCIceServer entry for RTC_CONFIG delivery.
type IceServer struct {
	URL        string
	Username   string
	Credential string
}

// Provider supplies ICE servers for one authenticated device.
type Provider interface {
	// IceServersFor returns the servers (STUN always included) to offer
	// the given device. userKey is the authenticated device ID hex.
	IceServersFor(ctx context.Context, userKey string) ([]IceServer, time.Duration, error)
}

// Starter is implemented by providers owning a background server
// (the embedded TURN server); the relay starts/closes them with its
// own lifecycle.
type Starter interface {
	Start(ctx context.Context) error
	Close() error
}

// GenerateEphemeralCredentials mints TURN REST credentials for userKey
// using sharedSecret, valid for ttl from now (injected for tests).
func GenerateEphemeralCredentials(sharedSecret, userKey string, ttl time.Duration, now time.Time) (username string, password string, err error) {
	// pion's generator stamps time.Now() internally; for the deterministic
	// test path we compute the identical scheme here so `now` is honoured.
	// Username format and HMAC match GenerateLongTermTURNRESTCredentials
	// exactly (verified against pion's auth handler in tests).
	expiry := now.Add(ttl).Unix()
	username = strconv.FormatInt(expiry, 10) + ":" + userKey
	password = ephemeralPassword(username, sharedSecret)
	return username, password, nil
}

// ephemeralPassword is base64(HMAC-SHA1(sharedSecret, username)) — byte-
// identical to pion's longTermCredentials (asserted in tests via
// GenerateLongTermTURNRESTCredentials parity).
func ephemeralPassword(username, sharedSecret string) string {
	mac := hmac.New(sha1.New, []byte(sharedSecret))
	_, _ = mac.Write([]byte(username))
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

// discardLoggerFactory silences every pion logger. TURN usernames embed
// the device ID ("expiry:deviceHex") and allocations carry client IPs;
// pion's default factory would otherwise Errorf failed-auth usernames
// (and, at raised levels, trace allocation traffic) to stderr. The relay
// logs only coarse identifier-free lines (AGENTS.md §1.1), so TURN gets
// no operational logging at all.
func discardLoggerFactory() *logging.DefaultLoggerFactory {
	return &logging.DefaultLoggerFactory{
		Writer:          io.Discard,
		DefaultLogLevel: logging.LogLevelDisabled,
		ScopeLevels:     map[string]logging.LogLevel{},
	}
}

// AuthHandlerFor returns the pion auth handler enforcing the same
// ephemeral scheme GenerateEphemeralCredentials issues.
func AuthHandlerFor(sharedSecret string) pionturn.AuthHandler {
	return pionturn.LongTermTURNRESTAuthHandler(sharedSecret, discardLoggerFactory().NewLogger("turn"))
}

// ValidateEphemeralCredentials reports whether (username, password) is a
// well-formed, unexpired ephemeral credential pair for sharedSecret at
// time now (constant-time password comparison). The TURN server itself
// validates integrity via AuthHandlerFor during allocation; this helper
// exists for tests and operators.
func ValidateEphemeralCredentials(sharedSecret, username, password string, now time.Time) bool {
	exp, user, found := splitUsername(username)
	if !found || user == "" {
		return false
	}
	if exp < now.Unix() {
		return false
	}
	expected := ephemeralPassword(username, sharedSecret)
	return hmac.Equal([]byte(expected), []byte(password))
}

func splitUsername(username string) (expiry int64, user string, ok bool) {
	ts, rest, found := strings.Cut(username, ":")
	if !found {
		return 0, "", false
	}
	v, err := strconv.ParseInt(ts, 10, 64)
	if err != nil {
		return 0, "", false
	}
	return v, rest, true
}

// STUNOnlyProvider serves just the public STUN endpoints (the $0 default
// when no TURN is configured).
type STUNOnlyProvider struct{}

// NewSTUNOnlyProvider returns the default provider.
func NewSTUNOnlyProvider() *STUNOnlyProvider { return &STUNOnlyProvider{} }

// IceServersFor implements Provider.
func (p *STUNOnlyProvider) IceServersFor(_ context.Context, _ string) ([]IceServer, time.Duration, error) {
	servers := make([]IceServer, 0, len(DefaultSTUNServers))
	for _, url := range DefaultSTUNServers {
		servers = append(servers, IceServer{URL: url})
	}
	return servers, DefaultCredentialTTL, nil
}
