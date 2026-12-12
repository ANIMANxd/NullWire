// Command nullwire-relay is the NullWire zero-disk relay server.
//
// Usage:
//
//	nullwire-relay [serve] [--addr HOST:PORT] [--static-dir DIR]
//	nullwire-relay invite [--ttl DURATION]
//
// The default (no subcommand, or "serve") runs the WebSocket relay until
// SIGINT/SIGTERM, then gracefully shuts down and zeroes the RAM mailbox.
// Configuration comes from flags and environment:
//
//	NULLWIRE_ALLOWLIST_KEYS   comma/space separated hex Ed25519 public keys
//	NULLWIRE_INVITE_SECRET    HMAC secret for offline invite tokens
//	NULLWIRE_ADDR             listen address (default 127.0.0.1:8080)
//	NULLWIRE_STATIC_DIR       optional SPA directory to serve read-only
//	NULLWIRE_TURN_SECRET      HMAC secret for embedded TURN credentials
//	                          (falls back to NULLWIRE_INVITE_SECRET)
//	NULLWIRE_TURN_ADDR        embedded TURN UDP listen address (default :3478)
//	NULLWIRE_TURN_ADVERTISE   host:port advertised to clients instead of the bind
//	NULLWIRE_CF_TURN_TOKEN_ID / NULLWIRE_CF_TURN_API_TOKEN
//	                          Cloudflare Realtime TURN account + API token
//	NULLWIRE_CF_TURN_MONTHLY_LIMIT
//	                          Cloudflare generation quota/month (default 100000)
//	NULLWIRE_ALLOWED_ORIGINS  comma-separated WebSocket Origin host patterns
//	                          (default: same-host only; set e.g. "*.loca.lt" when
//	                          exposing the relay through a tunnel whose public
//	                          host differs from the bind host)
//	NULLWIRE_HANDSHAKE_BURST  per-IP pre-auth handshake burst (default 5/min;
//	                          raise when many clients share one tunnel source IP)
//
// The "invite" subcommand mints a signed, expiring, single-use invite
// token (prints only the token, hex, to stdout) using
// NULLWIRE_INVITE_SECRET, so the admin can admit a new friend without
// restarting the server. The secret itself is never printed or logged.
//
// Zero-disk invariant: this binary never writes files and its logs carry
// only coarse operational status — no IPs, keys, device IDs, or payloads.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"nullwire/server/internal/auth"
	"nullwire/server/internal/hub"
	"nullwire/server/internal/mailbox"
	"nullwire/server/internal/server"
	"nullwire/server/internal/turn"
)

func main() {
	os.Exit(run(os.Args[1:], os.Getenv, os.Stdout, os.Stderr))
}

// run is the testable core of main. getenv is os.Getenv in production.
func run(args []string, getenv func(string) string, stdout, stderr *os.File) int {
	logger := log.New(stderr, "", log.LstdFlags)
	if len(args) > 0 {
		switch args[0] {
		case "invite":
			return runInvite(args[1:], getenv, stdout, stderr)
		case "serve":
			args = args[1:]
		case "-h", "--help", "help":
			fmt.Fprintln(stdout, "usage: nullwire-relay [serve] [--addr HOST:PORT] [--static-dir DIR] | invite [--ttl DURATION]")
			return 0
		default:
			fmt.Fprintln(stderr, "nullwire-relay: unknown subcommand (want serve or invite)")
			return 2
		}
	}
	return runServe(args, getenv, logger)
}

func runServe(args []string, getenv func(string) string, logger *log.Logger) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(logger.Writer())
	addr := fs.String("addr", getenv("NULLWIRE_ADDR"), "listen address HOST:PORT")
	staticDir := fs.String("static-dir", getenv("NULLWIRE_STATIC_DIR"), "optional SPA directory to serve read-only")
	enableTurn := fs.Bool("enable-turn", false, "embed a Pion TURN server in this binary")
	turnAddr := fs.String("turn-addr", getenv("NULLWIRE_TURN_ADDR"), "embedded TURN UDP address HOST:PORT (default 0.0.0.0:3478)")
	turnAdvertise := fs.String("turn-advertise", getenv("NULLWIRE_TURN_ADVERTISE"), "TURN host:port advertised to clients (NAT setups)")
	turnSecretFlag := fs.String("turn-secret", "", "HMAC secret for embedded TURN credentials (env NULLWIRE_TURN_SECRET, else invite secret)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintln(logger.Writer(), "nullwire-relay: unexpected arguments to serve")
		return 2
	}

	allowlist, err := auth.ParseAllowlistEnv(getenv("NULLWIRE_ALLOWLIST_KEYS"))
	if err != nil {
		// Position-only error; never echoes key material.
		fmt.Fprintln(logger.Writer(), "nullwire-relay: invalid NULLWIRE_ALLOWLIST_KEYS")
		return 1
	}
	inviteSecret := getenv("NULLWIRE_INVITE_SECRET")
	if allowlist.Len() == 0 && inviteSecret == "" {
		fmt.Fprintln(logger.Writer(), "nullwire-relay: warning: no allowlist keys and no invite secret configured; no device can authenticate")
	}

	// TURN provider assembly: embedded (flag) and/or Cloudflare (env),
	// combined when both are configured; nil = STUN-only defaults.
	var turnProviders []turn.Provider
	if *enableTurn {
		secret := *turnSecretFlag
		if secret == "" {
			secret = getenv("NULLWIRE_TURN_SECRET")
		}
		if secret == "" {
			secret = inviteSecret
		}
		if secret == "" {
			fmt.Fprintln(logger.Writer(), "nullwire-relay: --enable-turn needs a TURN/invite secret; embedded TURN disabled")
		} else {
			listenAddr := *turnAddr
			if listenAddr == "" {
				listenAddr = "0.0.0.0:3478"
			}
			turnProviders = append(turnProviders, turn.NewEmbeddedProvider(turn.EmbeddedConfig{
				Addr:          listenAddr,
				Secret:        secret,
				AdvertiseAddr: *turnAdvertise,
			}))
		}
	}
	if cfTokenID := getenv("NULLWIRE_CF_TURN_TOKEN_ID"); cfTokenID != "" {
		if cfToken := getenv("NULLWIRE_CF_TURN_API_TOKEN"); cfToken != "" {
			monthlyLimit := 0
			if raw := getenv("NULLWIRE_CF_TURN_MONTHLY_LIMIT"); raw != "" {
				if parsed, err := strconv.Atoi(raw); err == nil && parsed > 0 {
					monthlyLimit = parsed
				}
			}
			turnProviders = append(turnProviders, turn.NewCloudflareProvider(turn.CloudflareConfig{
				TokenID:      cfTokenID,
				APIToken:     cfToken,
				MonthlyLimit: monthlyLimit,
			}))
		}
	}
	var turnProvider turn.Provider
	switch len(turnProviders) {
	case 0:
		// leave nil: server defaults to STUN-only
	case 1:
		turnProvider = turnProviders[0]
	default:
		turnProvider = turn.NewCombinedProvider(turnProviders...)
	}

	cfg := server.Config{
		Addr:      *addr,
		StaticDir: *staticDir,
		Mailbox:   mailbox.DefaultConfig(),
		Logger:    logger,
	}
	cfg.TurnProvider = turnProvider
	if origins := getenv("NULLWIRE_ALLOWED_ORIGINS"); origins != "" {
		for _, origin := range strings.Split(origins, ",") {
			if trimmed := strings.TrimSpace(origin); trimmed != "" {
				cfg.AllowedOrigins = append(cfg.AllowedOrigins, trimmed)
			}
		}
	}
	if raw := getenv("NULLWIRE_HANDSHAKE_BURST"); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil && parsed > 0 {
			cfg.HandshakeBurst = parsed
		}
	}
	srv := server.New(cfg,
		auth.NewVerifier(allowlist, auth.NewInviteRedeemer([]byte(inviteSecret))),
		hub.NewRegistry(),
		hub.NewPreKeyStore(),
		mailbox.New(mailbox.DefaultConfig()),
	)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := srv.Run(ctx); err != nil {
		fmt.Fprintln(logger.Writer(), "nullwire-relay: server exited with error")
		return 1
	}
	return 0
}

func runInvite(args []string, getenv func(string) string, stdout, stderr *os.File) int {
	fs := flag.NewFlagSet("invite", flag.ContinueOnError)
	fs.SetOutput(stderr)
	ttl := fs.Duration("ttl", 24*time.Hour, "invite lifetime (e.g. 24h, 30m)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintln(stderr, "nullwire-relay invite: unexpected arguments")
		return 2
	}
	token, err := auth.MintInvite([]byte(getenv("NULLWIRE_INVITE_SECRET")), time.Now(), *ttl)
	switch {
	case err == auth.ErrInviteBadSecret:
		fmt.Fprintln(stderr, "nullwire-relay invite: NULLWIRE_INVITE_SECRET is not set")
		return 1
	case err == auth.ErrInviteBadTTL:
		fmt.Fprintln(stderr, "nullwire-relay invite: --ttl must be positive")
		return 1
	case err != nil:
		fmt.Fprintln(stderr, "nullwire-relay invite: token generation failed")
		return 1
	}
	// Only the token goes to stdout (for the operator to hand to a friend
	// out-of-band); the secret is never printed.
	fmt.Fprintf(stdout, "%x\n", token[:])
	return 0
}
