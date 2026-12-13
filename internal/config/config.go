package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Rule defines outbound destination permissions for a single secret variable.
type Rule struct {
	Env        string   `json:"env"`
	AllowHosts []string `json:"allow_hosts"`
	RedactLogs bool     `json:"redact_logs"`
}

// Config holds the parsed ghost-env policy configuration.
type Config struct {
	AutoDetectSecrets bool   `json:"auto_detect_secrets"`
	RedactStdout      bool   `json:"redact_stdout"`
	Rules             []Rule `json:"rules"`
}

// DefaultConfig returns a zero-trust configuration with secret auto-detection enabled.
func DefaultConfig() Config {
	return Config{
		AutoDetectSecrets: true,
		RedactStdout:      true,
	}
}

// DefaultHostPresets maps common environment variable names to their official API hosts.
var DefaultHostPresets = map[string][]string{
	"OPENAI_API_KEY":       {"api.openai.com"},
	"ANTHROPIC_API_KEY":    {"api.anthropic.com"},
	"GEMINI_API_KEY":       {"generativelanguage.googleapis.com"},
	"GOOGLE_API_KEY":       {"generativelanguage.googleapis.com", "*.googleapis.com"},
	"STRIPE_SECRET_KEY":    {"api.stripe.com"},
	"STRIPE_API_KEY":       {"api.stripe.com"},
	"GITHUB_TOKEN":         {"api.github.com", "github.com"},
	"GH_TOKEN":             {"api.github.com", "github.com"},
	"SLACK_BOT_TOKEN":      {"slack.com", "*.slack.com"},
	"SLACK_TOKEN":          {"slack.com", "*.slack.com"},
	"RESEND_API_KEY":       {"api.resend.com"},
	"SENDGRID_API_KEY":     {"api.sendgrid.com"},
	"TWILIO_AUTH_TOKEN":    {"api.twilio.com"},
	"CLOUDFLARE_API_TOKEN": {"api.cloudflare.com"},
	"GROQ_API_KEY":         {"api.groq.com"},
	"MISTRAL_API_KEY":      {"api.mistral.ai"},
}

// Load reads configuration from a YAML or JSON file. If path is empty, it checks
// for ghost.yaml, ghost.yml, or ghost.json in the working directory, returning
// DefaultConfig() if none exist.
func Load(path string) (Config, string, error) {
	if path == "" {
		for _, candidate := range []string{"ghost.yaml", "ghost.yml", "ghost.json"} {
			if _, err := os.Stat(candidate); err == nil {
				path = candidate
				break
			}
		}
	}
	if path == "" {
		return DefaultConfig(), "", nil
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, path, err
	}

	ext := strings.ToLower(filepath.Ext(path))
	var cfg Config
	if ext == ".json" {
		cfg = DefaultConfig()
		if err := json.Unmarshal(data, &cfg); err != nil {
			return Config{}, path, fmt.Errorf("parse %s: %w", path, err)
		}
	} else {
		cfg, err = parseYAMLSubset(string(data))
		if err != nil {
			return Config{}, path, fmt.Errorf("parse %s: %w", path, err)
		}
	}

	normalizeConfig(&cfg)
	return cfg, path, nil
}

func normalizeConfig(cfg *Config) {
	for i := range cfg.Rules {
		cfg.Rules[i].Env = strings.TrimSpace(cfg.Rules[i].Env)
		for j := range cfg.Rules[i].AllowHosts {
			cfg.Rules[i].AllowHosts[j] = normalizeHostPattern(cfg.Rules[i].AllowHosts[j])
		}
	}
}

func normalizeHostPattern(h string) string {
	h = strings.TrimSpace(strings.ToLower(h))
	h = strings.TrimPrefix(h, "https://")
	h = strings.TrimPrefix(h, "http://")
	if idx := strings.IndexByte(h, '/'); idx >= 0 {
		h = h[:idx]
	}
	return h
}

// parseYAMLSubset parses the ghost.yaml schema using only the Go standard library.
// Supported keys: auto_detect_secrets, redact_stdout, and rules list items with
// env, allow_hosts (inline [...] or bullet list), and redact_logs.
func parseYAMLSubset(src string) (Config, error) {
	cfg := DefaultConfig()
	lines := strings.Split(strings.ReplaceAll(src, "\r\n", "\n"), "\n")

	inRules := false
	inAllowHosts := false
	allowHostsIndent := 0
	var current *Rule

	flushCurrent := func() {
		if current != nil {
			cfg.Rules = append(cfg.Rules, *current)
			current = nil
		}
	}

	for idx, rawLine := range lines {
		lineNum := idx + 1
		clean := stripYAMLComment(rawLine)
		trimmed := strings.TrimSpace(clean)
		if trimmed == "" {
			continue
		}

		indent := len(clean) - len(strings.TrimLeft(clean, " \t"))

		if indent == 0 {
			inAllowHosts = false
			if strings.HasPrefix(trimmed, "rules:") {
				flushCurrent()
				inRules = true
				rest := strings.TrimSpace(strings.TrimPrefix(trimmed, "rules:"))
				if rest == "[]" {
					inRules = false
				}
				continue
			}
			inRules = false
			flushCurrent()

			k, v, ok := splitKV(trimmed)
			if !ok {
				return Config{}, fmt.Errorf("line %d: expected key: value", lineNum)
			}
			switch k {
			case "auto_detect_secrets":
				b, err := parseBool(v)
				if err != nil {
					return Config{}, fmt.Errorf("line %d: %w", lineNum, err)
				}
				cfg.AutoDetectSecrets = b
			case "redact_stdout":
				b, err := parseBool(v)
				if err != nil {
					return Config{}, fmt.Errorf("line %d: %w", lineNum, err)
				}
				cfg.RedactStdout = b
			default:
				return Config{}, fmt.Errorf("line %d: unknown top-level key %q", lineNum, k)
			}
			continue
		}

		if !inRules {
			return Config{}, fmt.Errorf("line %d: unexpected indentation outside rules", lineNum)
		}

		if inAllowHosts {
			// A bullet list under allow_hosts ends if indentation drops below allow_hosts
			// or if a new rule item ("- env: ...") begins.
			if indent < allowHostsIndent || strings.HasPrefix(trimmed, "- env:") || !strings.HasPrefix(trimmed, "- ") {
				inAllowHosts = false
			}
		}

		if strings.HasPrefix(trimmed, "- ") && !inAllowHosts {
			flushCurrent()
			current = &Rule{RedactLogs: true}
			item := strings.TrimSpace(strings.TrimPrefix(trimmed, "- "))
			if item != "" {
				if err := applyRuleKV(current, item, &inAllowHosts); err != nil {
					return Config{}, fmt.Errorf("line %d: %w", lineNum, err)
				}
				if inAllowHosts {
					allowHostsIndent = indent
				}
			}
			continue
		}

		if current == nil {
			return Config{}, fmt.Errorf("line %d: expected '- env: ...' rule item", lineNum)
		}

		if inAllowHosts && strings.HasPrefix(trimmed, "- ") {
			host := unquoteYAML(strings.TrimSpace(strings.TrimPrefix(trimmed, "- ")))
			if host != "" {
				current.AllowHosts = append(current.AllowHosts, host)
			}
			continue
		}

		if err := applyRuleKV(current, trimmed, &inAllowHosts); err != nil {
			return Config{}, fmt.Errorf("line %d: %w", lineNum, err)
		}
		if inAllowHosts {
			allowHostsIndent = indent
		}
	}

	flushCurrent()
	return cfg, nil
}

func applyRuleKV(rule *Rule, expr string, inAllowHosts *bool) error {
	k, v, ok := splitKV(expr)
	if !ok {
		return fmt.Errorf("expected key: value, got %q", expr)
	}
	switch k {
	case "env":
		rule.Env = unquoteYAML(v)
	case "redact_logs":
		b, err := parseBool(v)
		if err != nil {
			return err
		}
		rule.RedactLogs = b
	case "allow_hosts":
		if v == "" {
			*inAllowHosts = true
			return nil
		}
		if strings.HasPrefix(v, "[") && strings.HasSuffix(v, "]") {
			inner := strings.TrimSpace(v[1 : len(v)-1])
			if inner != "" {
				for _, part := range strings.Split(inner, ",") {
					h := unquoteYAML(strings.TrimSpace(part))
					if h != "" {
						rule.AllowHosts = append(rule.AllowHosts, h)
					}
				}
			}
			return nil
		}
		rule.AllowHosts = append(rule.AllowHosts, unquoteYAML(v))
	default:
		return fmt.Errorf("unknown rule field %q", k)
	}
	return nil
}

func splitKV(s string) (string, string, bool) {
	idx := strings.IndexByte(s, ':')
	if idx <= 0 {
		return "", "", false
	}
	return strings.TrimSpace(s[:idx]), strings.TrimSpace(s[idx+1:]), true
}

func stripYAMLComment(line string) string {
	inSingle := false
	inDouble := false
	for i := 0; i < len(line); i++ {
		switch line[i] {
		case '\'':
			if !inDouble {
				inSingle = !inSingle
			}
		case '"':
			if !inSingle && (i == 0 || line[i-1] != '\\') {
				inDouble = !inDouble
			}
		case '#':
			if !inSingle && !inDouble && (i == 0 || line[i-1] == ' ' || line[i-1] == '\t') {
				return line[:i]
			}
		}
	}
	return line
}

func unquoteYAML(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 {
		if (s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'') {
			return s[1 : len(s)-1]
		}
	}
	return s
}

func parseBool(s string) (bool, error) {
	switch strings.ToLower(unquoteYAML(s)) {
	case "true", "yes", "on":
		return true, nil
	case "false", "no", "off":
		return false, nil
	default:
		return false, errors.New("invalid boolean value")
	}
}

// RenderYAML serializes a Config into clean, human-editable YAML.
func RenderYAML(cfg Config) string {
	var b strings.Builder
	b.WriteString("# ghost-env policy configuration\n")
	b.WriteString("# Secrets listed here receive ephemeral ghost tokens in the child process\n")
	b.WriteString("# and are only swapped for real values when sent to allow_hosts.\n\n")
	fmt.Fprintf(&b, "auto_detect_secrets: %t\n", cfg.AutoDetectSecrets)
	fmt.Fprintf(&b, "redact_stdout: %t\n\n", cfg.RedactStdout)
	b.WriteString("rules:\n")

	if len(cfg.Rules) == 0 {
		b.WriteString("  # - env: OPENAI_API_KEY\n")
		b.WriteString("  #   allow_hosts:\n")
		b.WriteString("  #     - api.openai.com\n")
		return b.String()
	}

	rules := append([]Rule(nil), cfg.Rules...)
	sort.Slice(rules, func(i, j int) bool { return rules[i].Env < rules[j].Env })

	for _, r := range rules {
		fmt.Fprintf(&b, "  - env: %s\n", r.Env)
		fmt.Fprintf(&b, "    redact_logs: %t\n", r.RedactLogs)
		if len(r.AllowHosts) == 0 {
			b.WriteString("    allow_hosts: []\n")
		} else {
			b.WriteString("    allow_hosts:\n")
			for _, h := range r.AllowHosts {
				fmt.Fprintf(&b, "      - %s\n", h)
			}
		}
	}
	return b.String()
}

// IsLikelySecret returns true if an environment variable name or value looks like a secret.
func IsLikelySecret(key, value string) bool {
	if strings.TrimSpace(value) == "" {
		return false
	}
	upper := strings.ToUpper(key)
	if _, ok := DefaultHostPresets[upper]; ok {
		return true
	}

	secretSuffixes := []string{
		"_KEY", "_API_KEY", "_SECRET", "_SECRET_KEY",
		"_TOKEN", "_ACCESS_TOKEN", "_REFRESH_TOKEN", "_AUTH_TOKEN",
		"_PASSWORD", "_PASS", "_PRIVATE_KEY", "_DSN",
	}
	for _, s := range secretSuffixes {
		if strings.HasSuffix(upper, s) {
			return true
		}
	}

	// Common secret value prefixes.
	secretPrefixes := []string{
		"sk-", "sk_live_", "sk_test_", "rk_live_", "rk_test_",
		"ghp_", "gho_", "ghu_", "ghs_", "github_pat_",
		"xoxb-", "xoxp-", "AIza", "AKIA",
	}
	for _, p := range secretPrefixes {
		if strings.HasPrefix(value, p) && len(value) >= 12 {
			return true
		}
	}

	return false
}

// MatchHost checks whether targetHost (with optional :port) matches pattern.
// Supports exact matches, wildcard "*" (any host), and subdomain wildcards ("*.example.com").
func MatchHost(pattern, targetHost string) bool {
	pattern = normalizeHostPattern(pattern)
	host := stripPort(strings.ToLower(strings.TrimSpace(targetHost)))
	if pattern == "" || host == "" {
		return false
	}
	if pattern == "*" {
		return true
	}
	if strings.HasPrefix(pattern, "*.") {
		suffix := pattern[1:] // ".example.com"
		// Require at least one subdomain label before ".example.com"
		return len(host) > len(suffix) && strings.HasSuffix(host, suffix)
	}
	return host == pattern
}

func stripPort(hostport string) string {
	if host, _, err := net.SplitHostPort(hostport); err == nil {
		return host
	}
	return strings.Trim(hostport, "[]")
}
