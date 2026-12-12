package turn

import (
	"context"
	"crypto/hmac"
	"crypto/sha1" //nolint:gosec // TURN REST auth is HMAC-SHA1 by spec
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	pionturn "github.com/pion/turn/v4"
)

const testSecret = "test-turn-secret"

func TestGenerateEphemeralCredentialsSchemeAndExpiry(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	username, password, err := GenerateEphemeralCredentials(testSecret, "device-1", 12*time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	wantExpiry := strconv.FormatInt(now.Add(12*time.Hour).Unix(), 10)
	if want := wantExpiry + ":device-1"; username != want {
		t.Fatalf("username = %q, want %q", username, want)
	}
	// Password is exactly base64(HMAC-SHA1(secret, username)).
	mac := hmac.New(sha1.New, []byte(testSecret))
	_, _ = mac.Write([]byte(username))
	wantPassword := base64.StdEncoding.EncodeToString(mac.Sum(nil))
	if password != wantPassword {
		t.Fatalf("password = %q, want %q", password, wantPassword)
	}
	// Valid at issuance +1h, invalid after the 12h TTL.
	if !ValidateEphemeralCredentials(testSecret, username, password, now.Add(time.Hour)) {
		t.Fatal("credential should validate 1h after issuance")
	}
	if ValidateEphemeralCredentials(testSecret, username, password, now.Add(13*time.Hour)) {
		t.Fatal("credential must be rejected 13h after issuance (12h TTL)")
	}
	// Wrong secret / tampered password never validates.
	if ValidateEphemeralCredentials("other-secret", username, password, now) {
		t.Fatal("credential must not validate under a different secret")
	}
	if ValidateEphemeralCredentials(testSecret, username, password+"x", now) {
		t.Fatal("tampered password must not validate")
	}

	// Parity with pion's own generator (same second boundary tolerated via
	// the injected-clock scheme: pion stamps time.Now(); compare password
	// derivation for the generated username instead of clock values).
	pionUser, pionPass, err := pionturn.GenerateLongTermTURNRESTCredentials(testSecret, "device-1", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if got := ephemeralPassword(pionUser, testSecret); got != pionPass {
		t.Fatal("ephemeralPassword diverges from pion's TURN REST scheme")
	}
	// Pion's auth handler accepts a fresh credential and rejects an expired one.
	handler := AuthHandlerFor(testSecret)
	if _, ok := handler(pionUser, "nullwire", nil); !ok {
		t.Fatal("pion REST handler should accept a fresh credential")
	}
	expiredUser, _, err := GenerateEphemeralCredentials(testSecret, "device-1", time.Hour, time.Now().Add(-3*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := handler(expiredUser, "nullwire", nil); ok {
		t.Fatal("pion REST handler must reject expired credentials")
	}
}

func TestEmbeddedProviderLifecycleAndCredentials(t *testing.T) {
	provider := NewEmbeddedProvider(EmbeddedConfig{
		Addr:   "127.0.0.1:0",
		Secret: testSecret,
	})
	if err := provider.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = provider.Close() }()
	if provider.BoundAddr() == "" {
		t.Fatal("bound address empty after Start")
	}
	servers, ttl, err := provider.IceServersFor(context.Background(), "abcd-device")
	if err != nil {
		t.Fatal(err)
	}
	if ttl != DefaultCredentialTTL {
		t.Fatalf("ttl = %v, want %v", ttl, DefaultCredentialTTL)
	}
	var turnEntry *IceServer
	stunCount := 0
	for i := range servers {
		switch {
		case servers[i].URL == "stun:stun.cloudflare.com:3478":
			stunCount++
		case len(servers[i].URL) >= 5 && servers[i].URL[:5] == "turn:":
			turnEntry = &servers[i]
		}
	}
	if stunCount != 1 {
		t.Fatalf("cloudflare STUN missing (count=%d)", stunCount)
	}
	if turnEntry == nil {
		t.Fatalf("no TURN entry in %v", servers)
	}
	if !ValidateEphemeralCredentials(testSecret, turnEntry.Username, turnEntry.Credential, time.Now()) {
		t.Fatalf("embedded credential invalid: %s", turnEntry.Username)
	}
	if turnEntry.Credential == "" {
		t.Fatal("embedded credential password empty")
	}
	// Double start is a no-op; double close is safe.
	if err := provider.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := provider.Close(); err != nil {
		t.Fatal(err)
	}
	if err := provider.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestEmbeddedProviderRequiresSecret(t *testing.T) {
	provider := NewEmbeddedProvider(EmbeddedConfig{Addr: "127.0.0.1:0"})
	if err := provider.Start(context.Background()); err == nil {
		t.Fatal("Start without secret must fail")
	}
}

type cfStub struct {
	hits atomic.Int64
}

func (s *cfStub) handler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s.hits.Add(1)
		if got := r.Header.Get("Authorization"); got != "Bearer test-api-token" {
			tRespError(w, "bad auth")
			return
		}
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		if _, ok := body["ttl"]; !ok {
			tRespError(w, "missing ttl")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"success":true,"result":{"iceServers":[{"urls":["turn:cf.example.com:3478?transport=udp","turns:cf.example.com:5349?transport=tcp"],"username":"cf-user","credential":"cf-pass"}]}}`))
	}
}

func tRespError(w http.ResponseWriter, msg string) {
	w.WriteHeader(http.StatusBadRequest)
	_, _ = w.Write([]byte(`{"success":false,"errors":[{"message":"` + msg + `"}]}`))
}

func TestCloudflareProviderCacheAndQuotaGuard(t *testing.T) {
	stub := &cfStub{}
	srv := httptest.NewServer(stub.handler())
	defer srv.Close()

	provider := NewCloudflareProvider(CloudflareConfig{
		TokenID:      "acct-123",
		APIToken:     "test-api-token",
		MonthlyLimit: 1,
		BaseURL:      srv.URL,
	})
	servers, ttl, err := provider.IceServersFor(context.Background(), "device-x")
	if err != nil {
		t.Fatal(err)
	}
	if ttl != DefaultCredentialTTL {
		t.Fatalf("ttl = %v", ttl)
	}
	foundTurn := false
	for _, s := range servers {
		if s.Credential == "cf-pass" {
			foundTurn = true
		}
	}
	if !foundTurn {
		t.Fatalf("cloudflare TURN servers missing: %v", servers)
	}
	// Cached: second call must not hit the API again.
	if _, _, err := provider.IceServersFor(context.Background(), "device-y"); err != nil {
		t.Fatal(err)
	}
	if stub.hits.Load() != 1 {
		t.Fatalf("expected 1 API hit (cached), got %d", stub.hits.Load())
	}
	// Expire the cache: quota (limit 1) now blocks regeneration.
	provider.mu.Lock()
	provider.expires = time.Now().Add(-time.Hour)
	provider.mu.Unlock()
	if _, _, err := provider.IceServersFor(context.Background(), "device-z"); err == nil {
		t.Fatal("expected ErrQuotaExceeded after cache expiry at limit=1")
	} else if err.Error() != ErrQuotaExceeded.Error() {
		t.Fatalf("err = %v, want quota exceeded", err)
	}
	if stub.hits.Load() != 1 {
		t.Fatalf("quota guard must prevent further API hits, got %d", stub.hits.Load())
	}
}

func TestQuotaGuardMonthRollover(t *testing.T) {
	now := time.Date(2026, 1, 15, 12, 0, 0, 0, time.UTC)
	guard := NewQuotaGuard(2)
	guard.now = func() time.Time { return now }
	guard.periodKey = guard.currentPeriod()
	if !guard.Allow() || !guard.Allow() {
		t.Fatal("first two generations should be allowed")
	}
	if guard.Allow() {
		t.Fatal("third generation must be denied at limit=2")
	}
	now = time.Date(2026, 2, 1, 0, 0, 1, 0, time.UTC)
	if !guard.Allow() {
		t.Fatal("new UTC month must reset the quota")
	}
	if guard.Used() != 1 {
		t.Fatalf("used = %d, want 1 after rollover", guard.Used())
	}
}

func TestCombinedProviderFallsBackOnQuota(t *testing.T) {
	stub := &cfStub{}
	srv := httptest.NewServer(stub.handler())
	defer srv.Close()
	cf := NewCloudflareProvider(CloudflareConfig{
		TokenID:      "acct",
		APIToken:     "test-api-token",
		MonthlyLimit: 1,
		BaseURL:      srv.URL,
	})
	// Burn the single quota slot + expire cache so CF leg always fails.
	if _, _, err := cf.IceServersFor(context.Background(), "d"); err != nil {
		t.Fatal(err)
	}
	cf.mu.Lock()
	cf.expires = time.Now().Add(-time.Hour)
	cf.mu.Unlock()

	combined := NewCombinedProvider(cf, NewSTUNOnlyProvider())
	servers, _, err := combined.IceServersFor(context.Background(), "device-1")
	if err != nil {
		t.Fatal(err)
	}
	if len(servers) != len(DefaultSTUNServers) {
		t.Fatalf("expected STUN-only fallback, got %v", servers)
	}
}

func TestSTUNOnlyProviderDefaults(t *testing.T) {
	servers, ttl, err := NewSTUNOnlyProvider().IceServersFor(context.Background(), "anyone")
	if err != nil {
		t.Fatal(err)
	}
	if ttl != DefaultCredentialTTL {
		t.Fatalf("ttl = %v", ttl)
	}
	if len(servers) != 2 || servers[0].URL != "stun:stun.cloudflare.com:3478" || servers[1].URL != "stun:stun.l.google.com:19302" {
		t.Fatalf("unexpected defaults: %v", servers)
	}
	for _, s := range servers {
		if s.Username != "" || s.Credential != "" {
			t.Fatal("STUN entries must carry no credentials")
		}
	}
}
