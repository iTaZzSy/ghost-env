package vault

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strings"
	"sync"

	"github.com/iTaZzSy/ghost-env/internal/config"
)

// SecretEntry stores a protected environment variable's real value, its ephemeral
// ghost token, and the outbound hostnames allowed to receive it.
type SecretEntry struct {
	Env        string
	RealValue  string
	GhostToken string
	AllowHosts []string
	RedactLogs bool
}

// Vault maps real secrets to ephemeral ghost tokens and enforces destination rules.
type Vault struct {
	mu          sync.RWMutex
	byEnv       map[string]*SecretEntry
	byGhost     map[string]*SecretEntry
	byReal      map[string]*SecretEntry
	passthrough []config.EnvEntry
	ghostOrder  []*SecretEntry
}

// New builds a Vault from parsed .env entries, config rules, and optional CLI host overrides.
// cliAllow maps ENV_VAR -> slice of allowed host patterns.
func New(entries []config.EnvEntry, cfg config.Config, cliAllow map[string][]string) (*Vault, error) {
	v := &Vault{
		byEnv:   make(map[string]*SecretEntry),
		byGhost: make(map[string]*SecretEntry),
		byReal:  make(map[string]*SecretEntry),
	}

	ruleMap := make(map[string]config.Rule, len(cfg.Rules))
	for _, r := range cfg.Rules {
		if r.Env != "" {
			ruleMap[r.Env] = r
		}
	}

	for _, entry := range entries {
		rule, hasRule := ruleMap[entry.Key]
		_, hasCLI := cliAllow[entry.Key]
		isSecret := hasRule || hasCLI || (cfg.AutoDetectSecrets && config.IsLikelySecret(entry.Key, entry.Value))

		if !isSecret || entry.Value == "" {
			v.passthrough = append(v.passthrough, entry)
			continue
		}

		allowHosts := append([]string(nil), rule.AllowHosts...)
		if !hasRule {
			if preset, ok := config.DefaultHostPresets[strings.ToUpper(entry.Key)]; ok {
				allowHosts = append(allowHosts, preset...)
			}
		}
		if extra, ok := cliAllow[entry.Key]; ok {
			allowHosts = append(allowHosts, extra...)
		}

		redactLogs := true
		if hasRule {
			redactLogs = rule.RedactLogs
		}

		ghost, err := generateGhostToken(entry.Key)
		if err != nil {
			return nil, fmt.Errorf("generate ghost token for %s: %w", entry.Key, err)
		}

		se := &SecretEntry{
			Env:        entry.Key,
			RealValue:  entry.Value,
			GhostToken: ghost,
			AllowHosts: dedupeHosts(allowHosts),
			RedactLogs: redactLogs,
		}
		v.byEnv[se.Env] = se
		v.byGhost[se.GhostToken] = se
		v.byReal[se.RealValue] = se
		v.ghostOrder = append(v.ghostOrder, se)
	}

	return v, nil
}

func generateGhostToken(envKey string) (string, error) {
	buf := make([]byte, 12)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	hint := strings.ToLower(envKey)
	if len(hint) > 8 {
		hint = hint[:8]
	}
	// Keep hint alphanumeric/underscore for clean ASCII tokens.
	var clean strings.Builder
	for i := 0; i < len(hint); i++ {
		c := hint[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
			clean.WriteByte(c)
		}
	}
	prefix := clean.String()
	if prefix == "" {
		prefix = "key"
	}
	return fmt.Sprintf("ghst_%s_%s", prefix, hex.EncodeToString(buf)), nil
}

func dedupeHosts(hosts []string) []string {
	seen := make(map[string]struct{}, len(hosts))
	var out []string
	for _, h := range hosts {
		h = strings.ToLower(strings.TrimSpace(h))
		if h == "" {
			continue
		}
		if _, ok := seen[h]; ok {
			continue
		}
		seen[h] = struct{}{}
		out = append(out, h)
	}
	return out
}

// ChildEnv returns the key=value environment overrides to inject into the child process:
// protected secrets receive their GhostToken; non-secrets receive their original values.
func (v *Vault) ChildEnv() []config.EnvEntry {
	v.mu.RLock()
	defer v.mu.RUnlock()

	out := make([]config.EnvEntry, 0, len(v.passthrough)+len(v.ghostOrder))
	out = append(out, v.passthrough...)
	for _, se := range v.ghostOrder {
		out = append(out, config.EnvEntry{
			Key:   se.Env,
			Value: se.GhostToken,
		})
	}
	return out
}

// Secrets returns a copy of all protected secret entries (ordered deterministically).
func (v *Vault) Secrets() []SecretEntry {
	v.mu.RLock()
	defer v.mu.RUnlock()

	out := make([]SecretEntry, 0, len(v.ghostOrder))
	for _, se := range v.ghostOrder {
		cp := *se
		cp.AllowHosts = append([]string(nil), se.AllowHosts...)
		out = append(out, cp)
	}
	return out
}

// SwapResult describes what happened when inspecting/rewriting outbound payload text.
type SwapResult struct {
	Output       string
	SwappedVars  []string
	BlockedEntry *SecretEntry
}

// InspectAndSwap scans s for any ghost tokens. If a ghost token is found and targetHost
// is in that secret's AllowHosts, it replaces the ghost token with the real secret.
// If targetHost is NOT allowed, it immediately returns BlockedEntry without revealing any secret.
func (v *Vault) InspectAndSwap(s, targetHost string) SwapResult {
	if s == "" || !strings.Contains(s, "ghst_") {
		return SwapResult{Output: s}
	}

	v.mu.RLock()
	defer v.mu.RUnlock()

	out := s
	var swapped []string

	for _, se := range v.ghostOrder {
		if !strings.Contains(out, se.GhostToken) {
			continue
		}
		if !isHostAllowed(se.AllowHosts, targetHost) {
			cp := *se
			return SwapResult{
				Output:       s,
				BlockedEntry: &cp,
			}
		}
		out = strings.ReplaceAll(out, se.GhostToken, se.RealValue)
		swapped = append(swapped, se.Env)
	}

	return SwapResult{
		Output:      out,
		SwappedVars: swapped,
	}
}

// ScrubRealSecrets replaces any occurrence of a real secret value with [REDACTED:ENV_NAME].
// Used to ensure upstream responses or child logs can never echo real secrets.
func (v *Vault) ScrubRealSecrets(s string) (string, []string) {
	if s == "" {
		return s, nil
	}

	v.mu.RLock()
	defer v.mu.RUnlock()

	out := s
	var redacted []string
	for _, se := range v.ghostOrder {
		if se.RealValue != "" && strings.Contains(out, se.RealValue) {
			out = strings.ReplaceAll(out, se.RealValue, "[REDACTED:"+se.Env+"]")
			redacted = append(redacted, se.Env)
		}
	}
	return out, redacted
}

// DetectGhostInText returns the names of any ghost tokens present in s, and optionally
// redacts entries that have RedactLogs enabled.
func (v *Vault) DetectGhostInText(s string) (string, []string) {
	if s == "" || !strings.Contains(s, "ghst_") {
		return s, nil
	}

	v.mu.RLock()
	defer v.mu.RUnlock()

	out := s
	var found []string
	for _, se := range v.ghostOrder {
		if strings.Contains(out, se.GhostToken) {
			found = append(found, se.Env)
			if se.RedactLogs {
				out = strings.ReplaceAll(out, se.GhostToken, "[GHOST:"+se.Env+"]")
			}
		}
	}
	return out, found
}

func isHostAllowed(allowHosts []string, targetHost string) bool {
	for _, pattern := range allowHosts {
		if config.MatchHost(pattern, targetHost) {
			return true
		}
	}
	return false
}
