# ghost-env

**Ephemeral secret proxy that keeps real `.env` API keys out of reach of AI coding agents, MCP tools, and untrusted dependencies.**

When you run a command through `ghost-env`, your child process never sees your real secrets. Instead, it receives ephemeral mirage tokens (`ghst_...`). A local in-memory HTTP/HTTPS proxy inspects outbound requests and swaps a mirage token for the real secret **only** when the destination matches your allowlist. Any attempt to exfiltrate a secret to an unauthorized domain — or echo it to logs — is blocked immediately.

**Zero third-party dependencies.** Built 100% with the Go standard library so every line of code handling your credentials is easy to audit.

![ghost-env demo](assets/demo.svg)

---

## Why `ghost-env`?

Modern development workflows routinely execute untrusted code on machines holding `.env` files full of production/API keys:
- `npm` / `pip` / `cargo` install scripts and third-party packages
- Local AI coding agents and third-party MCP servers
- Generated scripts or debug logging (`console.log(process.env)`)

Even if a rogue script reads `process.env.OPENAI_API_KEY`, prints it, or `POST`s it to an attacker's server, **`ghost-env` ensures only a worthless ephemeral token is visible to the process — and blocks the outbound request before it leaves your machine.**

---

## How It Works

```text
┌───────────────────────────┐        ┌─────────────────────────────────────────┐
│ Child Process / AI Agent  │        │ ghost-env (in-memory vault & MITM proxy)│
│                           │        │                                         │
│ OPENAI_API_KEY =          │        │ 1. Checks destination host allowlist    │
│   ghst_openai_9f3a...     ├───────▶│                                         │
│                           │ HTTPS  │  ├─ api.openai.com  ──▶ Swap real key   │
│ (Never sees real key)     │ Proxy  │  └─ evil.example    ──▶ 403 BLOCKED!    │
└───────────────────────────┘        └─────────────────────────────────────────┘
```

1. **In-Memory Vault:** Parses `.env` in memory and generates ephemeral `ghst_*` tokens for secrets (detected automatically or via `ghost.yaml`).
2. **Scoped Ephemeral CA:** Generates a fresh ECDSA P-256 Root CA in memory per run. Only the public `ca.pem` is written to a temporary directory and injected into the child process (`SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `NODE_USE_ENV_PROXY=1`). **Your OS trust store is never modified.**
3. **Outbound Inspection:** Intercepts HTTP and HTTPS (`CONNECT`) traffic — including query parameters, headers, JSON/form bodies, WebSocket upgrades, and SSE streams (`text/event-stream`).
4. **Zero-Trust Enforcement:** If a mirage token appears in a request to a non-allowlisted host, `ghost-env` blocks the request (`403 Forbidden`) before dialing upstream and logs an alert.
5. **Response & Log Scrubbing:** Real secrets echoed by upstream responses or printed to `stdout`/`stderr` are scrubbed before reaching the terminal or child process.

---

## Installation

### From source (Go 1.24+)

```bash
go install github.com/iTaZzSy/ghost-env/cmd/ghost-env@latest
```

### Build locally

```bash
git clone https://github.com/iTaZzSy/ghost-env.git
cd ghost-env
go build -o ghost-env ./cmd/ghost-env
```

---

## Quick Start

### 1. Generate a policy from your `.env` (optional)

```bash
ghost-env init
```

This scans `.env` for likely secrets and generates `ghost.yaml` using built-in provider presets (OpenAI, Anthropic, Gemini, Stripe, GitHub, Slack, Resend, Cloudflare, etc.):

```yaml
auto_detect_secrets: true
redact_stdout: true

rules:
  - env: OPENAI_API_KEY
    redact_logs: true
    allow_hosts:
      - api.openai.com
  - env: STRIPE_SECRET_KEY
    redact_logs: true
    allow_hosts:
      - api.stripe.com
```

### 2. Inspect what will be protected (without printing real secrets)

```bash
ghost-env check
```

### 3. Run your app or agent inside `ghost-env`

```bash
ghost-env run -- npm run dev
```

Or override allowlists inline without a config file:

```bash
ghost-env run --allow MY_API_KEY=api.example.com,*.trusted.dev -- python app.py
```

In CI/CD pipelines or untrusted package installs, fail the run automatically if any exfiltration is attempted and save a JSON audit report (containing zero secret values):

```bash
ghost-env run --env .env,.env.local --fail-on-leak --audit-json audit.json -- npm test
```

---

## Try the Live Leak Demo

The repository includes a safe local demo showing an allowed API request succeeding while an exfiltration attempt to an unauthorized host is blocked:

```bash
go run ./cmd/ghost-env run \
  --env examples/demo-leak-test/.env.example \
  --config examples/demo-leak-test/ghost.yaml \
  --verbose \
  -- go run ./examples/demo-leak-test
```

---

## Threat Model & Limitations

`ghost-env` is designed to protect against **accidental leaks and standard HTTP/HTTPS exfiltration** by dependencies, scripts, and AI tools running via standard language HTTP clients.

**What it protects against:**
- Outbound HTTP/HTTPS exfiltration of `.env` keys via headers, query strings, or request bodies
- Rogue `npm`/`pip`/CLI scripts reading `process.env` and posting keys to third-party servers
- Secrets accidentally printed to `stdout`/`stderr` or echoed in HTTP responses

**What it does not replace:**
- **OS-level sandboxing / containers:** A privileged process that ignores `HTTP_PROXY`/`HTTPS_PROXY` and opens raw sockets directly can bypass a user-space proxy unless paired with network namespace isolation (e.g., Docker/iptables/sandbox).
- **Secrets read directly from disk:** If `.env` stays readable on disk, a local process that explicitly runs `cat .env` reads the file itself (pair `ghost-env` with OS file permissions or inject secrets from a secret manager).

---

## Development & Tests

```bash
go vet ./...
go test -race -v ./...
```

---

## License

[MIT](LICENSE)
