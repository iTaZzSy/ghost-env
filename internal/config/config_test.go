package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParseEnvFile(t *testing.T) {
	dir := t.TempDir()
	envPath := filepath.Join(dir, ".env")
	content := `
# Comment line
PORT=3000
export OPENAI_API_KEY="sk-real-secret-123456"
SINGLE_QUOTED='hello # not a comment'
INLINE_COMMENT=myvalue # trailing comment
EMPTY_VAL=
`
	if err := os.WriteFile(envPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	entries, err := ParseEnvFile(envPath)
	if err != nil {
		t.Fatalf("ParseEnvFile error: %v", err)
	}

	got := make(map[string]string)
	for _, e := range entries {
		got[e.Key] = e.Value
	}

	cases := map[string]string{
		"PORT":           "3000",
		"OPENAI_API_KEY": "sk-real-secret-123456",
		"SINGLE_QUOTED":  "hello # not a comment",
		"INLINE_COMMENT": "myvalue",
		"EMPTY_VAL":      "",
	}
	for k, want := range cases {
		if got[k] != want {
			t.Errorf("key %s: got %q, want %q", k, got[k], want)
		}
	}
}

func TestLoadYAMLAndRenderRoundTrip(t *testing.T) {
	dir := t.TempDir()
	yamlPath := filepath.Join(dir, "ghost.yaml")
	src := `
auto_detect_secrets: true
redact_stdout: false
rules:
  - env: OPENAI_API_KEY
    redact_logs: true
    allow_hosts:
      - api.openai.com
  - env: CUSTOM_TOKEN
    allow_hosts: [api.example.com, "*.trusted.dev"]
    redact_logs: false
`
	if err := os.WriteFile(yamlPath, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, _, err := Load(yamlPath)
	if err != nil {
		t.Fatalf("Load YAML error: %v", err)
	}
	if !cfg.AutoDetectSecrets || cfg.RedactStdout {
		t.Fatalf("unexpected top-level flags: %+v", cfg)
	}
	if len(cfg.Rules) != 2 {
		t.Fatalf("expected 2 rules, got %d", len(cfg.Rules))
	}
	if cfg.Rules[1].Env != "CUSTOM_TOKEN" || len(cfg.Rules[1].AllowHosts) != 2 {
		t.Fatalf("unexpected second rule: %+v", cfg.Rules[1])
	}

	rendered := RenderYAML(cfg)
	roundTripPath := filepath.Join(dir, "roundtrip.yaml")
	if err := os.WriteFile(roundTripPath, []byte(rendered), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg2, _, err := Load(roundTripPath)
	if err != nil {
		t.Fatalf("round-trip Load error: %v", err)
	}
	if len(cfg2.Rules) != 2 {
		t.Fatalf("expected 2 rules after round-trip, got %d", len(cfg2.Rules))
	}
}

func TestMatchHost(t *testing.T) {
	tests := []struct {
		pattern string
		target  string
		want    bool
	}{
		{"api.openai.com", "api.openai.com", true},
		{"api.openai.com", "API.OPENAI.COM:443", true},
		{"api.openai.com", "evil-openai.com", false},
		{"*.openai.com", "api.openai.com:443", true},
		{"*.openai.com", "sub.api.openai.com", true},
		{"*.openai.com", "openai.com", false},
		{"*.openai.com", "notopenai.com", false},
		{"*", "anything.invalid", true},
	}

	for _, tc := range tests {
		if got := MatchHost(tc.pattern, tc.target); got != tc.want {
			t.Errorf("MatchHost(%q, %q) = %v, want %v", tc.pattern, tc.target, got, tc.want)
		}
	}
}
