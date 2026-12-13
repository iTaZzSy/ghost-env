package vault

import (
	"strings"
	"testing"

	"github.com/iTaZzSy/ghost-env/internal/config"
)

func TestVaultSwapAndBlock(t *testing.T) {
	entries := []config.EnvEntry{
		{Key: "PORT", Value: "3000"},
		{Key: "OPENAI_API_KEY", Value: "sk-live-super-secret-999"},
		{Key: "UNLISTED_SECRET", Value: "top-secret-value-123"},
	}
	cfg := config.DefaultConfig()

	v, err := New(entries, cfg, nil)
	if err != nil {
		t.Fatalf("vault.New error: %v", err)
	}

	child := make(map[string]string)
	for _, e := range v.ChildEnv() {
		child[e.Key] = e.Value
	}

	if child["PORT"] != "3000" {
		t.Fatalf("expected PORT passthrough, got %q", child["PORT"])
	}
	ghostOpenAI := child["OPENAI_API_KEY"]
	if !strings.HasPrefix(ghostOpenAI, "ghst_") || ghostOpenAI == "sk-live-super-secret-999" {
		t.Fatalf("expected ghost token for OPENAI_API_KEY, got %q", ghostOpenAI)
	}

	// Allowed host swaps ghost -> real.
	res := v.InspectAndSwap("Bearer "+ghostOpenAI, "api.openai.com:443")
	if res.BlockedEntry != nil {
		t.Fatalf("unexpected block for allowed host: %+v", res.BlockedEntry)
	}
	if res.Output != "Bearer sk-live-super-secret-999" {
		t.Fatalf("unexpected swapped output: %q", res.Output)
	}

	// Disallowed host blocks and preserves ghost token.
	blocked := v.InspectAndSwap("Bearer "+ghostOpenAI, "evil.attacker.com")
	if blocked.BlockedEntry == nil || blocked.BlockedEntry.Env != "OPENAI_API_KEY" {
		t.Fatalf("expected block on evil host, got %+v", blocked)
	}
	if strings.Contains(blocked.Output, "sk-live-super-secret-999") {
		t.Fatal("real secret leaked in blocked SwapResult")
	}

	// Unlisted secret has zero-trust default (no hosts allowed).
	ghostUnlisted := child["UNLISTED_SECRET"]
	blockedUnlisted := v.InspectAndSwap(ghostUnlisted, "api.openai.com")
	if blockedUnlisted.BlockedEntry == nil {
		t.Fatal("expected zero-trust block for unlisted secret")
	}
}

func TestScrubRealSecrets(t *testing.T) {
	entries := []config.EnvEntry{
		{Key: "STRIPE_SECRET_KEY", Value: "sk_live_secret_xyz"},
	}
	v, err := New(entries, config.DefaultConfig(), nil)
	if err != nil {
		t.Fatal(err)
	}

	scrubbed, vars := v.ScrubRealSecrets("echoed sk_live_secret_xyz back")
	if strings.Contains(scrubbed, "sk_live_secret_xyz") {
		t.Fatalf("real secret was not scrubbed: %q", scrubbed)
	}
	if len(vars) != 1 || vars[0] != "STRIPE_SECRET_KEY" {
		t.Fatalf("unexpected redacted vars: %v", vars)
	}
}
