# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in `ghost-env` (such as a proxy bypass, certificate validation issue, or secret leakage path), please **do not** open a public issue with exploit details.

Instead, report it privately via GitHub Security Advisories on this repository so we can investigate and patch it before public disclosure.

## Scope

`ghost-env` is a local user-space proxy and environment wrapper intended to defend against accidental leaks and standard HTTP/HTTPS exfiltration by child processes and third-party dependencies. For full network isolation against raw-socket bypasses, pair `ghost-env` with OS-level sandboxing or containers.
