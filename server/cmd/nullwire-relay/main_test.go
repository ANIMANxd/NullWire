package main

import (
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

func TestRunUnknownSubcommand(t *testing.T) {
	out := tempOutputFile(t)
	errOut := tempOutputFile(t)
	if code := run([]string{"bogus"}, func(string) string { return "" }, out, errOut); code != 2 {
		t.Fatalf("unknown subcommand exit = %d, want 2", code)
	}
}
