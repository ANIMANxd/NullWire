package turn

import (
	"context"
	"fmt"
	"net"
	"sync"
	"time"

	pionturn "github.com/pion/turn/v4"
)

// EmbeddedConfig configures the embedded pion TURN server.
type EmbeddedConfig struct {
	// Addr is the UDP listen address (host:port). Port 0 is allowed for
	// tests; the advertised TURN URL then uses the bound port.
	Addr string
	// Realm is the TURN realm (default "nullwire").
	Realm string
	// Secret signs ephemeral credentials (HMAC-SHA1). Required.
	Secret string
	// TTL is the credential lifetime (default 12h).
	TTL time.Duration
	// AdvertiseAddr, when set, replaces the listen host in the TURN URL
	// handed to clients (e.g. a public IP behind NAT). Port always comes
	// from the bound listener.
	AdvertiseAddr string
}

// EmbeddedProvider is a Provider backed by an embedded pion/turn server
// running inside the relay binary.
type EmbeddedProvider struct {
	cfg     EmbeddedConfig
	mu      sync.Mutex
	server  *pionturn.Server
	conn    net.PacketConn
	bound   string // host:port actually bound (for URL generation)
	now     func() time.Time
	started bool
}

// NewEmbeddedProvider creates an embedded TURN provider (not yet listening;
// call Start, or let the relay lifecycle start it via the Starter path).
func NewEmbeddedProvider(cfg EmbeddedConfig) *EmbeddedProvider {
	if cfg.Realm == "" {
		cfg.Realm = "nullwire"
	}
	if cfg.TTL <= 0 {
		cfg.TTL = DefaultCredentialTTL
	}
	if cfg.Addr == "" {
		cfg.Addr = "0.0.0.0:3478"
	}
	return &EmbeddedProvider{cfg: cfg, now: time.Now}
}

// Start binds the UDP listener and serves TURN until Close.
func (p *EmbeddedProvider) Start(_ context.Context) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.started {
		return nil
	}
	if p.cfg.Secret == "" {
		return fmt.Errorf("turn: embedded server requires a secret")
	}
	conn, err := net.ListenPacket("udp", p.cfg.Addr)
	if err != nil {
		return fmt.Errorf("turn: listen: %w", err)
	}
	server, err := pionturn.NewServer(pionturn.ServerConfig{
		PacketConnConfigs: []pionturn.PacketConnConfig{
			{
				PacketConn:            conn,
				RelayAddressGenerator: &pionturn.RelayAddressGeneratorNone{Address: conn.LocalAddr().(*net.UDPAddr).IP.String()},
			},
		},
		Realm:         p.cfg.Realm,
		AuthHandler:   AuthHandlerFor(p.cfg.Secret),
		LoggerFactory: discardLoggerFactory(),
	})
	if err != nil {
		_ = conn.Close()
		return fmt.Errorf("turn: server: %w", err)
	}
	p.conn = conn
	p.server = server
	p.bound = conn.LocalAddr().String()
	p.started = true
	return nil
}

// Close stops the embedded server and releases the UDP listener.
func (p *EmbeddedProvider) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.started {
		return nil
	}
	p.started = false
	var err error
	if p.server != nil {
		err = p.server.Close()
		p.server = nil
	}
	if p.conn != nil {
		_ = p.conn.Close()
		p.conn = nil
	}
	return err
}

// BoundAddr returns the bound host:port ("" before Start).
func (p *EmbeddedProvider) BoundAddr() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.bound
}

// turnURL builds the advertised TURN URL from the bound port and the
// configured advertise host (falling back to the bound host).
func (p *EmbeddedProvider) turnURL() string {
	host := ""
	port := 3478
	p.mu.Lock()
	bound := p.bound
	p.mu.Unlock()
	if bound != "" {
		if h, portStr, err := net.SplitHostPort(bound); err == nil {
			host = h
			var parsed int
			if _, err := fmt.Sscanf(portStr, "%d", &parsed); err == nil && parsed > 0 {
				port = parsed
			}
		}
	}
	if p.cfg.AdvertiseAddr != "" {
		if h, portStr, err := net.SplitHostPort(p.cfg.AdvertiseAddr); err == nil {
			host = h
			var parsed int
			if _, err := fmt.Sscanf(portStr, "%d", &parsed); err == nil && parsed > 0 {
				port = parsed
			}
		} else {
			host = p.cfg.AdvertiseAddr
		}
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	return fmt.Sprintf("turn:%s:%d?transport=udp", host, port)
}

// IceServersFor implements Provider: STUN defaults plus a fresh ephemeral
// TURN URL/credential pair for this device.
func (p *EmbeddedProvider) IceServersFor(_ context.Context, userKey string) ([]IceServer, time.Duration, error) {
	if p.cfg.Secret == "" {
		return nil, 0, fmt.Errorf("turn: embedded provider requires a secret")
	}
	username, password, err := GenerateEphemeralCredentials(p.cfg.Secret, userKey, p.cfg.TTL, p.now())
	if err != nil {
		return nil, 0, err
	}
	servers := make([]IceServer, 0, len(DefaultSTUNServers)+1)
	for _, url := range DefaultSTUNServers {
		servers = append(servers, IceServer{URL: url})
	}
	servers = append(servers, IceServer{URL: p.turnURL(), Username: username, Credential: password})
	return servers, p.cfg.TTL, nil
}
