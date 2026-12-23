# Changelog — SHIBARIUM OBSERVATORY MCP Server

All notable changes to `shibarium-observatory.mcp-server` are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

Positioning: **Pre-flight Bytecode Triage & Read-Only Simulation (取引・承認前の高速一次診断)**. Not a formal security audit and never a safety guarantee.

## [1.0.3] - 2026-12-23

Pre-release security-audit fixes. Independent delta re-audit pending.

### Security
- Upstream analysis responses must include `target.address` and `target.chainKey`, and both must match the request; missing, mistyped or mismatched targets are rejected (`UPSTREAM_BAD_SCHEMA` / `UPSTREAM_TARGET_MISMATCH`).
- All upstream-derived text (summaries, reasons, recommended action, next step, risk findings, evidence strings, heartbeat text, access hints, upstream error codes) is stripped of ANSI escapes, control characters, bidi controls, zero-width and tag characters, and length-capped. Arrays are bounded.
- The disclaimer is always the local fixed text; upstream disclaimer strings are ignored.
- `riskScore` is clamped to 0..100 (non-numeric values become null).
- stdio processes at most 8 messages concurrently; further messages wait in a bounded queue (233) and are refused with `-32000` when the queue is full.
- Release validator: symbolic links anywhere in the kit are rejected instead of being skipped; `sourceDir` is restricted to the known sibling module directories under the kit's parent directory.

### Unchanged
- Billing stays OFF, free-tier defaults, zero npm dependencies, read-only behaviour.

## [1.0.2] - 2026-12-23

Independent QA result: **full pass (High 0 / Med 0)**.

### Security
- Recursive `redactDeep()` removes a configured `OBSERVATORY_API_KEY` (including URL-encoded and JSON-escaped forms) from every string and object key coming from the upstream API.
- Redaction is applied in three stages: (1) upstream responses before mapping/caching and upstream 500/401 error text, (2) every tool result and input error in the service layer, (3) every JSON-RPC response in the MCP core.
- Dummy-key QA checks across 500/401 errors, 200 success fields, cache hits, HTTP and stdio output, logs and telemetry: **0 exposures**.

### Changed
- Success responses no longer add a "quota exhausted" guidance when the upstream provided none.
- HTTP 402/429 hints omit `retryAfterSec` when the upstream sent no `retry-after` header.

### Unchanged
- Billing stays OFF, free-tier defaults, zero npm dependencies, read-only behaviour.

## [1.0.1] - 2026-12-23

Independent QA result: conditional pass; one remaining masking item fixed in 1.0.2.

### Security
- JSON-RPC array batches are rejected with `-32600` on every protocol version, including before `initialize` (prevents batch amplification of upstream calls).
- Bounded per-IP rate limiter (377 entries): when full, expired windows are purged first, then new IPs are refused with 429. Active or blocked entries are never evicted, so flooding cannot reset a blocked IP.

### Added
- Optional `OBSERVATORY_API_KEY` (default OFF), forwarded only as an `x-api-key` header to the allowlisted upstream.
- Structured hints for upstream 402/429 responses (informational only; billing stays OFF).

### Fixed
- README measured-results placeholder replaced with verified benchmark numbers.

## [1.0.0] - 2026-12-23

### Added
- Initial implementation: 3 read-only MCP tools (`check_contract_safety`, `get_shibarium_heartbeat`, `get_observatory_usage_stats`) and 2 resources (`observatory://llms.txt`, `observatory://popular-tokens`).
- stdio and Streamable HTTP (`POST /mcp`) transports.
- Bounded LRU/TTL cache and privacy-safe telemetry (no IP addresses, user agents or identifiers).
- SSRF allowlist for the upstream API, strict input validation, bounded memory.
