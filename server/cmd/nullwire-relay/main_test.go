package main

import (
	"encoding/base64"
	"encoding/hex"
	"os"
	"strings"
	"testing"
	"time"

	"nullwire/server/internal/auth"
)

func tempOutputFile(t *testing.T) *os.File {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "out-*.txt")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return f
}

func readFile(t *testing.T, f *os.File) string {
	t.Helper()
	if _, err := f.Seek(0, 0); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(f.Name())
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestRunInviteMintsRedeemableToken(t *testing.T) {
	out := tempOutputFile(t)
	errOut := tempOutputFile(t)
	secret := "cli-test-secret"
	getenv := func(k string) string {
		if k == "NULLWIRE_INVITE_SECRET" {
			return secret
		}
		return ""
	}
	code := run([]string{"invite", "--ttl", "24h"}, getenv, out, errOut)
	if code != 0 {
		t.Fatalf("invite exit = %d, stderr: %s", code, readFile(t, errOut))
	}
	tokenHex := strings.TrimSpace(readFile(t, out))
	raw, err := hex.DecodeString(tokenHex)
	if err != nil || len(raw) != 32 {
		t.Fatalf("token output %q not 32-byte hex (err %v)", tokenHex, err)
	}
	var token [32]byte
	copy(token[:], raw)
	if !auth.NewInviteRedeemer([]byte(secret)).Redeem(token, time.Now()) {
		t.Fatal("CLI-minted token does not redeem with the same secret")
	}
	if strings.Contains(readFile(t, errOut), secret) {
		t.Fatal("secret leaked to stderr")
	}
}

func TestRunInviteMissingSecretAndBadTTL(t *testing.T) {
	out := tempOutputFile(t)
	errOut := tempOutputFile(t)
	noEnv := func(string) string { return "" }
	if code := run([]string{"invite"}, noEnv, out, errOut); code != 1 {
		t.Fatalf("missing secret exit = %d, want 1", code)
	}
	withSecret := func(k string) string {
		if k == "NULLWIRE_INVITE_SECRET" {
			return "s"
		}
		return ""
	}
	if code := run([]string{"invite", "--ttl", "-1h"}, withSecret, out, errOut); code != 1 {
		t.Fatalf("negative ttl exit = %d, want 1", code)
	}
	if code := run([]string{"invite", "--ttl", "bogus"}, withSecret, out, errOut); code != 2 {
		t.Fatalf("unparsable ttl exit = %d, want 2", code)
	}
}

func TestRunVapidGenEmitsUsableKeysToStdoutOnly(t *testing.T) {
	out := tempOutputFile(t)
	errOut := tempOutputFile(t)
	noEnv := func(string) string { return "" }
	if code := run([]string{"vapid-gen"}, noEnv, out, errOut); code != 0 {
		t.Fatalf("vapid-gen exit = %d, stderr: %s", code, readFile(t, errOut))
	}
	text := readFile(t, out)
	var pub, priv string
	for _, line := range strings.Split(strings.TrimSpace(text), "\n") {
		switch {
		case strings.HasPrefix(line, "NULLWIRE_VAPID_PUBLIC_KEY="):
			pub = strings.TrimPrefix(line, "NULLWIRE_VAPID_PUBLIC_KEY=")
		case strings.HasPrefix(line, "NULLWIRE_VAPID_PRIVATE_KEY="):
			priv = strings.TrimPrefix(line, "NULLWIRE_VAPID_PRIVATE_KEY=")
		}
	}
	pubBytes, err := base64.RawURLEncoding.DecodeString(pub)
	if err != nil || len(pubBytes) != 65 || pubBytes[0] != 0x04 {
		t.Fatalf("public key line %q: decoded %d bytes (err %v), want 65-byte point", pub, len(pubBytes), err)
	}
	privBytes, err := base64.RawURLEncoding.DecodeString(priv)
	if err != nil || len(privBytes) != 32 {
		t.Fatalf("private key line %q: decoded %d bytes (err %v), want 32", priv, len(privBytes), err)
	}
	if pub == priv || strings.Contains(readFile(t, errOut), pub) || strings.Contains(readFile(t, errOut), priv) {
		t.Fatal("key material leaked to stderr or pub == priv")
	}
	// A second run mints a different pair; unexpected args are usage errors.
	out2 := tempOutputFile(t)
	if code := run([]string{"vapid-gen"}, noEnv, out2, errOut); code != 0 {
		t.Fatalf("second vapid-gen exit = %d", code)
	}
	if !strings.Contains(readFile(t, out2), pub) && strings.TrimSpace(readFile(t, out2)) == strings.TrimSpace(text) {
		t.Fatal("second vapid-gen repeated the first key pair")
	}
	if code := run([]string{"vapid-gen", "extra"}, noEnv, out2, errOut); code != 2 {
		t.Fatalf("vapid-gen with args exit = %d, want 2", code)
	}
}

func TestRunUnknownSubcommand(t *testing.T) {
	out := tempOutputFile(t)
	errOut := tempOutputFile(t)
	if code := run([]string{"bogus"}, func(string) string { return "" }, out, errOut); code != 2 {
		t.Fatalf("unknown subcommand exit = %d, want 2", code)
	}
}
