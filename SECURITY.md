# Security Policy — SHIBARIUM OBSERVATORY MCP Server

**SHIBARIUM OBSERVATORY** is positioned as **Pre-flight Bytecode Triage & Read-Only Simulation (取引・承認前の高速一次診断)**.
It is **not** a formal security audit and its output is **never** a guarantee that a contract or transaction is safe.

## Read-only guarantee

- The server only performs HTTP `GET` requests to the allowlisted SHIBARIUM OBSERVATORY API.
- It never holds private keys, never signs, never sends transactions, never connects to wallets.
- No API key is required. The optional `OBSERVATORY_API_KEY` (for a possible future paid upstream tier) is OFF by default.
- Billing is OFF (`liveBilling: false`).
- Zero npm dependencies: only Node.js built-ins (Node.js >= 18.17).

## Network protections

- **SSRF allowlist**: the upstream origin must be on a fixed allowlist (loopback HTTP only for local tests). Paths are constants, redirects are not followed, and tool inputs cannot carry URLs.
- **Input validation**: strict address regex, chain enum, boolean checks, unknown keys and prototype-pollution keys (`__proto__`, `constructor`, `prototype`) are rejected.
- **No batch amplification**: JSON-RPC array batches are rejected on all protocol versions.
- **HTTP hardening**: 64 KiB body cap, JSON content-type required, Host/Origin checks against DNS rebinding, per-IP rate limit whose bounded table never evicts blocked IPs, upstream responses capped at 2 MiB.
- **Bounded memory**: caches, latency buffers, telemetry maps and the rate-limit table all have fixed caps.
- Errors never include stack traces or file paths.
- The Streamable HTTP transport binds to `127.0.0.1` by default. Do not expose it publicly without an additional review.

## API key protection (three-stage redaction)

When `OBSERVATORY_API_KEY` is set, it is sent only to the allowlisted upstream and removed from outputs in three stages:

1. Upstream adapter: success payloads (before mapping/caching) and upstream error text, including URL-encoded and JSON-escaped forms.
2. Service layer: every tool result and input error.
3. MCP core: every JSON-RPC response (defense in depth).

Never commit an API key. Provide it only as an environment variable.

## Privacy

Telemetry stores no IP addresses, user agents or identifiers. Telemetry persistence is OFF by default.

## Supported versions

| Version | Supported |
|---|---|
| 1.0.6 | yes |
| < 1.0.6 | no (upgrade to 1.0.6) |

## Responsible disclosure

Please report suspected vulnerabilities privately through **GitHub Security Advisories** ("Security" tab -> "Report a vulnerability") of this repository, rather than in public issues.
Include the affected version, a description, reproduction steps that do not involve real funds or third-party systems, and the expected vs. observed behaviour.
We aim to acknowledge reports within 7 days. Please do not test against systems you do not own or without authorization.
