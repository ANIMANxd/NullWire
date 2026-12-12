package turn

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"
)

// ErrQuotaExceeded is returned when the monthly Cloudflare credential
// generation quota guard trips. Providers may fall back to STUN-only.
var ErrQuotaExceeded = errors.New("turn: cloudflare monthly quota exceeded")

const defaultCloudflareBaseURL = "https://api.cloudflare.com/client/v4"

// DefaultMonthlyCloudflareLimit is the hard monthly cap on credential
// *generations* (cache hits are free). Cloudflare's free Realtime TURN
// tier is bandwidth-based (1 TB/mo); this request cap exists so a busy
// relay can never burn unbounded API calls — actual credential sets are
// cached until shortly before expiry.
const DefaultMonthlyCloudflareLimit = 100_000

// QuotaGuard is a RAM-only monthly request quota with UTC month rollover.
type QuotaGuard struct {
	mu        sync.Mutex
	limit     int
	used      int
	periodKey string // YYYY-MM (UTC)
	now       func() time.Time
}

// NewQuotaGuard creates a guard allowing at most limit generations/month.
func NewQuotaGuard(limit int) *QuotaGuard {
	if limit <= 0 {
		limit = DefaultMonthlyCloudflareLimit
	}
	g := &QuotaGuard{limit: limit, now: time.Now}
	g.periodKey = g.currentPeriod()
	return g
}

func (g *QuotaGuard) currentPeriod() string {
	return g.now().UTC().Format("2006-01")
}

// Allow consumes one generation slot if quota remains this month.
func (g *QuotaGuard) Allow() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	key := g.currentPeriod()
	if key != g.periodKey {
		g.periodKey = key
		g.used = 0
	}
	if g.used >= g.limit {
		return false
	}
	g.used++
	return true
}

// Used reports generations consumed in the current period.
func (g *QuotaGuard) Used() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.currentPeriod() != g.periodKey {
		return 0
	}
	return g.used
}

// CloudflareConfig configures the Cloudflare Realtime TURN provider.
type CloudflareConfig struct {
	// TokenID is the Cloudflare account ID segment used as the account
	// path parameter (NULLWIRE_CF_TURN_TOKEN_ID).
	TokenID string
	// APIToken is the bearer API token (NULLWIRE_CF_TURN_API_TOKEN).
	APIToken string
	// TTL is the requested credential lifetime (default 12h).
	TTL time.Duration
	// MonthlyLimit caps generations per UTC month (default 100k).
	MonthlyLimit int
	// BaseURL overrides the API base (tests).
	BaseURL string
	// HTTPClient overrides the HTTP client (tests).
	HTTPClient *http.Client
}

// CloudflareProvider generates TURN credentials via the Cloudflare
// Realtime API, cached until shortly before expiry and guarded by a
// hard monthly quota.
type CloudflareProvider struct {
	cfg     CloudflareConfig
	quota   *QuotaGuard
	now     func() time.Time
	mu      sync.Mutex
	cached  []IceServer
	expires time.Time
}

// NewCloudflareProvider creates the provider (credentials are generated
// lazily on first use and cached).
func NewCloudflareProvider(cfg CloudflareConfig) *CloudflareProvider {
	if cfg.TTL <= 0 {
		cfg.TTL = DefaultCredentialTTL
	}
	if cfg.BaseURL == "" {
		cfg.BaseURL = defaultCloudflareBaseURL
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 10 * time.Second}
	}
	return &CloudflareProvider{cfg: cfg, quota: NewQuotaGuard(cfg.MonthlyLimit), now: time.Now}
}

// Quota exposes the guard (tests/observability without logging identifiers).
func (p *CloudflareProvider) Quota() *QuotaGuard { return p.quota }

type cfGenerateResponse struct {
	Success bool `json:"success"`
	Result  struct {
		IceServers []struct {
			URLs       json.RawMessage `json:"urls"`
			Username   string          `json:"username"`
			Credential string          `json:"credential"`
		} `json:"iceServers"`
	} `json:"result"`
	Errors []struct {
		Message string `json:"message"`
	} `json:"errors"`
}

func urlsFromRaw(raw json.RawMessage) []string {
	var single string
	if err := json.Unmarshal(raw, &single); err == nil {
		return []string{single}
	}
	var multi []string
	if err := json.Unmarshal(raw, &multi); err == nil {
		return multi
	}
	return nil
}

// generateLocked performs one API generation (quota checked by caller).
func (p *CloudflareProvider) generateLocked(ctx context.Context) ([]IceServer, error) {
	url := fmt.Sprintf("%s/accounts/%s/realtime/turn/credentials/generate-remote", p.cfg.BaseURL, p.cfg.TokenID)
	body, _ := json.Marshal(map[string]any{"ttl": int(p.cfg.TTL.Seconds())})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+p.cfg.APIToken)
	req.Header.Set("Content-Type", "application/json")
	resp, err := p.cfg.HTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("turn: cloudflare request: %w", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("turn: cloudflare status %d", resp.StatusCode)
	}
	var parsed cfGenerateResponse
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, fmt.Errorf("turn: cloudflare decode: %w", err)
	}
	if !parsed.Success {
		return nil, fmt.Errorf("turn: cloudflare generation rejected")
	}
	servers := make([]IceServer, 0, len(DefaultSTUNServers)+2)
	for _, stun := range DefaultSTUNServers {
		servers = append(servers, IceServer{URL: stun})
	}
	for _, entry := range parsed.Result.IceServers {
		for _, u := range urlsFromRaw(entry.URLs) {
			servers = append(servers, IceServer{URL: u, Username: entry.Username, Credential: entry.Credential})
		}
	}
	if len(servers) <= len(DefaultSTUNServers) {
		return nil, fmt.Errorf("turn: cloudflare returned no TURN servers")
	}
	return servers, nil
}

// IceServersFor implements Provider with cache + quota guard. When the
// quota is exhausted it returns ErrQuotaExceeded so callers can serve
// STUN-only (the CombinedProvider does exactly that).
func (p *CloudflareProvider) IceServersFor(ctx context.Context, _ string) ([]IceServer, time.Duration, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.now()
	if p.cached != nil && now.Before(p.expires.Add(-5*time.Minute)) {
		return append([]IceServer(nil), p.cached...), p.cfg.TTL, nil
	}
	if !p.quota.Allow() {
		return nil, 0, ErrQuotaExceeded
	}
	servers, err := p.generateLocked(ctx)
	if err != nil {
		// Do not cache failures, but do not refund the slot either: a
		// flapping upstream must not become an unbounded retry loop.
		return nil, 0, err
	}
	p.cached = servers
	p.expires = now.Add(p.cfg.TTL)
	return append([]IceServer(nil), servers...), p.cfg.TTL, nil
}

// CombinedProvider merges several providers (e.g. embedded + Cloudflare),
// de-duplicating by URL+username and tolerating individual failures
// (a quota-exhausted Cloudflare leg falls back to the remaining legs).
// If every leg fails it returns STUN-only servers rather than an error,
// so calls degrade to host/srflx instead of failing outright.
type CombinedProvider struct {
	providers []Provider
}

// NewCombinedProvider overwraps providers in priority order.
func NewCombinedProvider(providers ...Provider) *CombinedProvider {
	return &CombinedProvider{providers: providers}
}

// IceServersFor implements Provider.
func (p *CombinedProvider) IceServersFor(ctx context.Context, userKey string) ([]IceServer, time.Duration, error) {
	seen := make(map[string]struct{})
	var out []IceServer
	var ttl time.Duration
	var lastErr error
	for _, provider := range p.providers {
		servers, providerTTL, err := provider.IceServersFor(ctx, userKey)
		if err != nil {
			lastErr = err
			continue
		}
		if providerTTL > 0 && (ttl == 0 || providerTTL < ttl) {
			ttl = providerTTL
		}
		for _, s := range servers {
			key := s.URL + "\x00" + s.Username
			if _, dup := seen[key]; dup {
				continue
			}
			seen[key] = struct{}{}
			out = append(out, s)
		}
	}
	if len(out) == 0 {
		if lastErr != nil {
			return nil, 0, lastErr
		}
		return nil, 0, fmt.Errorf("turn: no providers configured")
	}
	if ttl <= 0 {
		ttl = DefaultCredentialTTL
	}
	return out, ttl, nil
}

// Start starts every leg implementing Starter.
func (p *CombinedProvider) Start(ctx context.Context) error {
	for _, provider := range p.providers {
		if starter, ok := provider.(Starter); ok {
			if err := starter.Start(ctx); err != nil {
				return err
			}
		}
	}
	return nil
}

// Close closes every leg implementing Starter.
func (p *CombinedProvider) Close() error {
	var first error
	for _, provider := range p.providers {
		if starter, ok := provider.(Starter); ok {
			if err := starter.Close(); err != nil && first == nil {
				first = err
			}
		}
	}
	return first
}
