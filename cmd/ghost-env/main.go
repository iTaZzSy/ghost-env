package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/iTaZzSy/ghost-env/internal/config"
	"github.com/iTaZzSy/ghost-env/internal/runner"
	"github.com/iTaZzSy/ghost-env/internal/vault"
)

var version = "0.2.0"

func main() {
	os.Exit(runCLI(os.Args[1:]))
}

func runCLI(args []string) int {
	if len(args) == 0 {
		printUsage()
		return 2
	}

	switch args[0] {
	case "run":
		return cmdRun(args[1:])
	case "init":
		return cmdInit(args[1:])
	case "check":
		return cmdCheck(args[1:])
	case "version", "--version", "-v":
		fmt.Printf("ghost-env v%s\n", version)
		return 0
	case "help", "--help", "-h":
		printUsage()
		return 0
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", args[0])
		printUsage()
		return 2
	}
}

func cmdRun(args []string) int {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	envPath := fs.String("env", ".env", "comma-separated paths to .env files")
	cfgPath := fs.String("config", "", "path to ghost.yaml or ghost.json (optional)")
	verbose := fs.Bool("verbose", false, "log allowed token swaps and passthrough requests")
	quiet := fs.Bool("quiet", false, "suppress startup and summary banners")
	failOnLeak := fs.Bool("fail-on-leak", false, "exit with code 3 if any secret exfiltration attempt was blocked")
	auditJSON := fs.String("audit-json", "", "write session proxy audit summary JSON to file")

	var allowFlags multiStringFlag
	fs.Var(&allowFlags, "allow", "allow host override in KEY=host1,host2 format (repeatable)")

	if err := fs.Parse(args); err != nil {
		return 2
	}

	cmdArgs := fs.Args()
	if len(cmdArgs) == 0 {
		fmt.Fprintln(os.Stderr, "error: missing command after 'run' (example: ghost-env run -- npm run dev)")
		return 2
	}

	cliAllow, err := parseAllowFlags(allowFlags)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 2
	}

	v, cfg, _, err := loadVaultAndConfig(*envPath, *cfgPath, cliAllow)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}

	res, err := runner.Run(context.Background(), runner.Options{
		Command:       cmdArgs[0],
		Args:          cmdArgs[1:],
		Vault:         v,
		Config:        cfg,
		Verbose:       *verbose,
		Quiet:         *quiet,
		FailOnLeak:    *failOnLeak,
		AuditJSONPath: *auditJSON,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	return res.ExitCode
}

func cmdInit(args []string) int {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	envPath := fs.String("env", ".env", "path to .env file to scan")
	outPath := fs.String("out", "ghost.yaml", "output policy file path")
	force := fs.Bool("force", false, "overwrite output file if it already exists")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	if !*force {
		if _, err := os.Stat(*outPath); err == nil {
			fmt.Fprintf(os.Stderr, "error: %s already exists (use --force to overwrite)\n", *outPath)
			return 1
		}
	}

	entries, err := loadOptionalEnv(*envPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}

	cfg := config.DefaultConfig()
	for _, entry := range entries {
		if !config.IsLikelySecret(entry.Key, entry.Value) {
			continue
		}
		hosts := config.DefaultHostPresets[strings.ToUpper(entry.Key)]
		cfg.Rules = append(cfg.Rules, config.Rule{
			Env:        entry.Key,
			AllowHosts: append([]string(nil), hosts...),
			RedactLogs: true,
		})
	}

	rendered := config.RenderYAML(cfg)
	if err := os.WriteFile(*outPath, []byte(rendered), 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "error: write %s: %v\n", *outPath, err)
		return 1
	}

	fmt.Printf("Created %s with %d secret rule(s).\n", *outPath, len(cfg.Rules))
	for _, r := range cfg.Rules {
		if len(r.AllowHosts) == 0 {
			fmt.Printf("  - %s: [NO HOSTS ALLOWED — add allow_hosts in %s]\n", r.Env, *outPath)
		} else {
			fmt.Printf("  - %s: %s\n", r.Env, strings.Join(r.AllowHosts, ", "))
		}
	}
	return 0
}

func cmdCheck(args []string) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	envPath := fs.String("env", ".env", "path to .env file")
	cfgPath := fs.String("config", "", "path to ghost.yaml or ghost.json")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	v, _, resolvedCfg, err := loadVaultAndConfig(*envPath, *cfgPath, nil)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}

	if resolvedCfg == "" {
		fmt.Println("Config: built-in defaults (no ghost.yaml found)")
	} else {
		fmt.Printf("Config: %s\n", resolvedCfg)
	}

	secrets := v.Secrets()
	fmt.Printf("Protected secrets (%d):\n", len(secrets))
	for _, s := range secrets {
		hosts := "(none — all outbound transmission blocked)"
		if len(s.AllowHosts) > 0 {
			hosts = strings.Join(s.AllowHosts, ", ")
		}
		fmt.Printf("  - %s -> %s (allow_hosts: %s)\n", s.Env, maskGhost(s.GhostToken), hosts)
	}
	return 0
}

func loadVaultAndConfig(envPath, cfgPath string, cliAllow map[string][]string) (*vault.Vault, config.Config, string, error) {
	cfg, resolvedCfg, err := config.Load(cfgPath)
	if err != nil {
		return nil, config.Config{}, "", err
	}

	entries, err := loadOptionalEnv(envPath)
	if err != nil {
		return nil, config.Config{}, "", err
	}

	v, err := vault.New(entries, cfg, cliAllow)
	if err != nil {
		return nil, config.Config{}, "", err
	}
	return v, cfg, resolvedCfg, nil
}

func loadOptionalEnv(paths string) ([]config.EnvEntry, error) {
	if strings.TrimSpace(paths) == "" {
		return nil, nil
	}
	var merged []config.EnvEntry
	seen := make(map[string]int)

	for _, raw := range strings.Split(paths, ",") {
		p := strings.TrimSpace(raw)
		if p == "" {
			continue
		}
		entries, err := config.ParseEnvFile(p)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) && p == ".env" {
				continue
			}
			return nil, err
		}
		for _, e := range entries {
			if idx, ok := seen[e.Key]; ok {
				merged[idx].Value = e.Value
			} else {
				seen[e.Key] = len(merged)
				merged = append(merged, e)
			}
		}
	}
	return merged, nil
}

func parseAllowFlags(items []string) (map[string][]string, error) {
	if len(items) == 0 {
		return nil, nil
	}
	out := make(map[string][]string)
	for _, item := range items {
		eq := strings.IndexByte(item, '=')
		if eq <= 0 || eq == len(item)-1 {
			return nil, fmt.Errorf("invalid --allow %q (expected KEY=host1,host2)", item)
		}
		key := strings.TrimSpace(item[:eq])
		for _, h := range strings.Split(item[eq+1:], ",") {
			h = strings.TrimSpace(h)
			if h != "" {
				out[key] = append(out[key], h)
			}
		}
	}
	return out, nil
}

func maskGhost(token string) string {
	if len(token) <= 14 {
		return token
	}
	return token[:12] + "..." + token[len(token)-4:]
}

type multiStringFlag []string

func (m *multiStringFlag) String() string {
	return strings.Join(*m, ",")
}

func (m *multiStringFlag) Set(val string) error {
	*m = append(*m, val)
	return nil
}

func printUsage() {
	fmt.Print(`ghost-env — Ephemeral proxy vault that keeps real .env secrets away from AI agents & dependencies.

Usage:
  ghost-env run [flags] -- <command> [args...]
  ghost-env init [--env .env] [--out ghost.yaml]
  ghost-env check [--env .env] [--config ghost.yaml]
  ghost-env version

Flags (run):
  --env string          Comma-separated paths to .env files (default ".env")
  --config string       Path to ghost.yaml or ghost.json
  --allow value         Allow host override: KEY=host1,host2 (repeatable)
  --fail-on-leak        Exit with code 3 if any secret exfiltration was blocked
  --audit-json string   Write JSON session audit report to file
  --verbose             Print allowed token swaps and passthrough requests
  --quiet               Suppress startup and summary banners
`)
}
