package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseAllowFlags(t *testing.T) {
	got, err := parseAllowFlags([]string{
		"OPENAI_API_KEY=api.openai.com",
		"CUSTOM_KEY=a.dev, *.b.dev",
	})
	if err != nil {
		t.Fatalf("parseAllowFlags error: %v", err)
	}
	if len(got["OPENAI_API_KEY"]) != 1 || got["OPENAI_API_KEY"][0] != "api.openai.com" {
		t.Fatalf("unexpected OPENAI_API_KEY hosts: %v", got["OPENAI_API_KEY"])
	}
	if len(got["CUSTOM_KEY"]) != 2 || got["CUSTOM_KEY"][1] != "*.b.dev" {
		t.Fatalf("unexpected CUSTOM_KEY hosts: %v", got["CUSTOM_KEY"])
	}

	if _, err := parseAllowFlags([]string{"INVALID_NO_EQUALS"}); err == nil {
		t.Fatal("expected error for malformed --allow flag")
	}
}

func TestCLIInitAndCheck(t *testing.T) {
	dir := t.TempDir()
	envPath := filepath.Join(dir, ".env")
	outPath := filepath.Join(dir, "ghost.yaml")

	if err := os.WriteFile(envPath, []byte("PORT=3000\nOPENAI_API_KEY=sk-test-1234567890\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	if code := runCLI([]string{"init", "--env", envPath, "--out", outPath}); code != 0 {
		t.Fatalf("init returned exit code %d", code)
	}

	data, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read generated ghost.yaml: %v", err)
	}
	if !strings.Contains(string(data), "OPENAI_API_KEY") || !strings.Contains(string(data), "api.openai.com") {
		t.Fatalf("unexpected generated ghost.yaml:\n%s", string(data))
	}

	if code := runCLI([]string{"check", "--env", envPath, "--config", outPath}); code != 0 {
		t.Fatalf("check returned exit code %d", code)
	}

	if code := runCLI([]string{"version"}); code != 0 {
		t.Fatalf("version returned exit code %d", code)
	}
}
