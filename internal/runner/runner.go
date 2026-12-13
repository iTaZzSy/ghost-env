package runner

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/iTaZzSy/ghost-env/internal/certs"
	"github.com/iTaZzSy/ghost-env/internal/config"
	"github.com/iTaZzSy/ghost-env/internal/proxy"
	"github.com/iTaZzSy/ghost-env/internal/vault"
)

// Options configures a sandboxed child process execution.
type Options struct {
	Command       string
	Args          []string
	Vault         *vault.Vault
	Config        config.Config
	Verbose       bool
	Quiet         bool
	FailOnLeak    bool
	AuditJSONPath string
	UpstreamTLS   *tls.Config // Optional; used mainly in tests.
	Stdout        io.Writer
	Stderr        io.Writer
}

// Result captures the exit code and proxy audit summary of a run.
type Result struct {
	ExitCode int
	Stats    proxy.Stats
}

// Run starts the ephemeral CA + local proxy, spawns the child command with ghost
// tokens and proxy trust env vars injected, and waits for completion.
func Run(ctx context.Context, opts Options) (Result, error) {
	if opts.Command == "" {
		return Result{ExitCode: 2}, errors.New("command is required")
	}
	if opts.Vault == nil {
		return Result{ExitCode: 2}, errors.New("vault is required")
	}

	stdout := opts.Stdout
	if stdout == nil {
		stdout = os.Stdout
	}
	stderr := opts.Stderr
	if stderr == nil {
		stderr = os.Stderr
	}

	ca, err := certs.NewEphemeralCA()
	if err != nil {
		return Result{ExitCode: 1}, err
	}

	tmpDir, err := os.MkdirTemp("", "ghost-env-*")
	if err != nil {
		return Result{ExitCode: 1}, fmt.Errorf("create temp dir: %w", err)
	}
	defer os.RemoveAll(tmpDir)

	caPath := filepath.Join(tmpDir, "ca.pem")
	if err := ca.WriteCAPEM(caPath); err != nil {
		return Result{ExitCode: 1}, fmt.Errorf("write ephemeral CA: %w", err)
	}

	var logMu sync.Mutex
	onEvent := func(ev proxy.Event) {
		logMu.Lock()
		defer logMu.Unlock()
		switch ev.Kind {
		case proxy.EventBlockedLeak:
			fmt.Fprintf(stderr, "[ghost-env] BLOCKED %s %s%s (attempted exfiltration of %s via %s)\n",
				ev.Method, ev.Host, ev.Path, ev.Variable, ev.Location)
		case proxy.EventAllowedSwap:
			if opts.Verbose {
				fmt.Fprintf(stderr, "[ghost-env] ALLOWED %s %s%s (injected %s)\n",
					ev.Method, ev.Host, ev.Path, ev.Variable)
			}
		case proxy.EventPassthrough:
			if opts.Verbose {
				fmt.Fprintf(stderr, "[ghost-env] PASS    %s %s%s\n", ev.Method, ev.Host, ev.Path)
			}
		}
	}

	prx, err := proxy.New(proxy.Options{
		Vault:       opts.Vault,
		CA:          ca,
		UpstreamTLS: opts.UpstreamTLS,
		OnEvent:     onEvent,
	})
	if err != nil {
		return Result{ExitCode: 1}, err
	}
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = prx.Close(shutCtx)
	}()

	secrets := opts.Vault.Secrets()
	if !opts.Quiet {
		fmt.Fprintf(stderr, "[ghost-env] protecting %d secret(s) via %s\n", len(secrets), prx.URL())
	}

	cmd := exec.CommandContext(ctx, opts.Command, opts.Args...)
	cmd.Stdin = os.Stdin
	cmd.Env = buildChildEnv(os.Environ(), opts.Vault.ChildEnv(), prx.URL(), caPath)

	outWriter := &scrubbingWriter{
		dest:         stdout,
		vault:        opts.Vault,
		redactGhosts: opts.Config.RedactStdout,
		mu:           &logMu,
	}
	errWriter := &scrubbingWriter{
		dest:         stderr,
		vault:        opts.Vault,
		redactGhosts: opts.Config.RedactStdout,
		mu:           &logMu,
	}
	cmd.Stdout = outWriter
	cmd.Stderr = errWriter

	if err := cmd.Start(); err != nil {
		return Result{ExitCode: 1}, fmt.Errorf("start %q: %w", opts.Command, err)
	}

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	doneCh := make(chan struct{})
	go func() {
		for {
			select {
			case sig := <-sigCh:
				if cmd.Process != nil {
					_ = cmd.Process.Signal(sig)
				}
			case <-doneCh:
				return
			}
		}
	}()

	waitErr := cmd.Wait()
	close(doneCh)
	signal.Stop(sigCh)

	_ = outWriter.Flush()
	_ = errWriter.Flush()

	exitCode := 0
	if waitErr != nil {
		var exitErr *exec.ExitError
		if errors.As(waitErr, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			exitCode = 1
		}
	}

	stats := prx.Stats()
	if opts.AuditJSONPath != "" {
		if err := writeAuditJSON(opts.AuditJSONPath, stats); err != nil {
			fmt.Fprintf(stderr, "[ghost-env] warning: failed to write audit log %s: %v\n", opts.AuditJSONPath, err)
		}
	}
	if !opts.Quiet && (opts.Verbose || stats.BlockedLeaks > 0) {
		fmt.Fprintf(stderr, "[ghost-env] summary: requests=%d allowed_swaps=%d blocked_leaks=%d\n",
			stats.TotalRequests, stats.AllowedSwaps, stats.BlockedLeaks)
	}
	if opts.FailOnLeak && stats.BlockedLeaks > 0 && exitCode == 0 {
		exitCode = 3
		if !opts.Quiet {
			fmt.Fprintf(stderr, "[ghost-env] failing run with exit code 3 due to %d blocked secret exfiltration attempt(s)\n",
				stats.BlockedLeaks)
		}
	}

	return Result{
		ExitCode: exitCode,
		Stats:    stats,
	}, nil
}

func writeAuditJSON(path string, stats proxy.Stats) error {
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	data, err := json.MarshalIndent(stats, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o600)
}

func buildChildEnv(baseEnv []string, overrides []config.EnvEntry, proxyURL, caPath string) []string {
	envMap := make(map[string]string, len(baseEnv)+len(overrides)+12)
	keyOrder := make([]string, 0, len(baseEnv)+len(overrides)+12)
	canonical := make(map[string]string)

	setVar := func(k, v string) {
		norm := k
		if runtime.GOOS == "windows" {
			norm = strings.ToUpper(k)
		}
		if _, exists := envMap[norm]; !exists {
			keyOrder = append(keyOrder, norm)
			canonical[norm] = k
		}
		envMap[norm] = v
	}

	for _, kv := range baseEnv {
		if idx := strings.IndexByte(kv, '='); idx > 0 {
			setVar(kv[:idx], kv[idx+1:])
		}
	}

	for _, entry := range overrides {
		setVar(entry.Key, entry.Value)
	}

	// Route HTTP/HTTPS outbound requests through the local inspection proxy.
	setVar("HTTP_PROXY", proxyURL)
	setVar("HTTPS_PROXY", proxyURL)
	setVar("http_proxy", proxyURL)
	setVar("https_proxy", proxyURL)

	// Enable proxy support for Node.js native fetch (v22+) and trust the ephemeral CA
	// exclusively inside this child process without touching OS trust stores.
	setVar("NODE_USE_ENV_PROXY", "1")
	setVar("NODE_EXTRA_CA_CERTS", caPath)
	setVar("SSL_CERT_FILE", caPath)
	setVar("REQUESTS_CA_BUNDLE", caPath)
	setVar("CURL_CA_BUNDLE", caPath)
	setVar("PIP_CERT", caPath)
	setVar("DENO_CERT", caPath)
	setVar("GIT_SSL_CAINFO", caPath)

	out := make([]string, 0, len(keyOrder))
	for _, norm := range keyOrder {
		out = append(out, canonical[norm]+"="+envMap[norm])
	}
	return out
}

// scrubbingWriter scrubs real secrets (and optionally ghost tokens) from child stdout/stderr
// line-by-line so multi-byte writes never split a secret across buffer boundaries.
type scrubbingWriter struct {
	dest         io.Writer
	vault        *vault.Vault
	redactGhosts bool
	mu           *sync.Mutex
	buf          bytes.Buffer
}

func (w *scrubbingWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()

	w.buf.Write(p)
	for {
		data := w.buf.Bytes()
		nl := bytes.IndexByte(data, '\n')
		if nl < 0 {
			break
		}
		line := string(data[:nl+1])
		w.buf.Next(nl + 1)
		if err := w.writeScrubbed(line); err != nil {
			return len(p), err
		}
	}
	return len(p), nil
}

func (w *scrubbingWriter) Flush() error {
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.buf.Len() == 0 {
		return nil
	}
	rem := w.buf.String()
	w.buf.Reset()
	return w.writeScrubbed(rem)
}

func (w *scrubbingWriter) writeScrubbed(text string) error {
	scrubbed, _ := w.vault.ScrubRealSecrets(text)
	if w.redactGhosts {
		scrubbed, _ = w.vault.DetectGhostInText(scrubbed)
	}
	_, err := io.WriteString(w.dest, scrubbed)
	return err
}
