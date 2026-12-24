# Changelog — SHIBARIUM OBSERVATORY MCP Server

All notable changes to `shibarium-observatory.mcp-server` are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

Positioning: **Pre-flight Bytecode Triage & Read-Only Simulation (取引・承認前の高速一次診断)**. Not a formal security audit and never a safety guarantee.

## [1.0.6] - 2026-12-24

Hardening release: fixes the five findings of the internal red-team review of v1.0.5 (Med 2 / Low 3). Read-only behaviour and the 6 tools are unchanged. Also includes the Proof of Observation heartbeat hash log (`logs/heartbeat.json`, `scripts/verify_heartbeat.js`, `docs/HEARTBEAT_VERIFICATION.md`) added on `main` after v1.0.5. Prepared locally on `release/v1.0.6`; `git push`, GitHub Release, npm publish and MCP Registry update are not executed yet. Not a formal third-party security audit and never a safety guarantee.

### Fixed
- Med-1: upstream `recommendedAction` directives are normalized (hyphen / dash / whitespace / punctuation separators folded to `_`) and Japanese directives are recognized, so BLOCK/CAUTION directives are not missed.
- Med-2: English and Japanese paraphrased prompt-injection phrases in upstream text are sanitized.
- Low-1: Tx Simulator `data` input that is a bare 32-byte value is rejected as a possible secret (private key), without echoing the value.
- Low-2: `resources/read` for an unknown URI returns `Resource not found` without reflecting the caller-supplied URI.
- Low-3: invalid `TXSIM_RPC_URLS` (and other startup configuration errors) exit with code 2 and one clean stderr line, without a stack trace or local filesystem paths (stdio and local HTTP).

### Changed
- Version strings aligned to 1.0.6: `package.json`, `manifest.json`, `module.json`, `modules.manifest.json`, `server.json`, `src/config.js` (`MODULE_VERSION`, reported in `serverInfo`), upstream `user-agent`, the stdio startup log, and test metadata. Bundled `tx-simulator` stays at 1.0.3.
- `server.json`: the two `.mcpb` package entries still reference the published v1.0.5 asset `shibarium-observatory-mcp-server-1.0.5.mcpb` and its SHA-256, because no v1.0.6 `.mcpb` release asset exists yet; update them when the v1.0.6 release asset is built.
- The v1.0.4 offline fixed-fixture benchmark facts (41 cases; BLOCK+CAUTION 95.7% (22/23); strict BLOCK 73.9% (17/23); false BLOCK 0% (0/9)) are unchanged and remain attributed to v1.0.4.
- Positioned as **Tool 01 of the UNIT-00 Tool Shelf** (shelf entrypoint for AI agents: https://shibarium-observatory.pages.dev/llms.txt; Proof of Observation log: https://shibarium-observatory.pages.dev/logs/heartbeat.json). Added a root `llms.txt` identical to the web app `llms.txt` and included it in the npm package `files`; added a UNIT-00 Tool Shelf section to `README.md`; shelf fields added to `package.json`, `server.json`, `manifest.json`, `module.json` and `modules.manifest.json` descriptions/metadata. The MCP resource `observatory://llms.txt` now names the shelf, links the shelf entrypoint and the Proof of Observation log, and repeats the v1.0.4 offline benchmark figures with denominators. Tool names, input schemas, protocol behaviour and read-only behaviour are unchanged.

## [1.0.5] - 2026-12-23

Packaging / metadata release for npm and Official MCP Registry readiness. No change to the v1.0.4 decision logic, tools, or read-only behaviour. Bundled `npm test` re-run on v1.0.5: 139/139 PASS (0 FAIL / 0 SKIP). 41-case offline fixed-fixture benchmark (pinned block #20442491) re-run: scored pass 40/40 (`TK-07` unscored, informational); BLOCK+CAUTION detection 95.7% (22/23); strict BLOCK detection 73.9% (17/23); false BLOCK rate on benign 0% (0/9); `RESULT_SHA256` unchanged `86e888325622c9f369035456d4ae4f22e1980cb37a437ac509eb62caeac03cb0`. Live upstream API triage unverified (free-tier HTTP 429). Not a formal third-party security audit and never a safety guarantee.

### Added
- `package.json`: `mcpName` = `io.github.shib-00/shibarium-observatory` (Official MCP Registry npm ownership check) and `publishConfig.access` = `public`.
- `server.json` (schema `2025-12-11`): npm package entry `registryType: "npm"`, `identifier: "@shib-00/shibarium-observatory-mcp"`, `version: "1.0.5"`, `runtimeHint: "npx"`, `transport: { "type": "stdio" }`.

### Changed
- Version strings aligned to 1.0.5: `package.json`, `manifest.json`, `module.json`, `modules.manifest.json`, `server.json`, `src/config.js` (`MODULE_VERSION`, reported in `serverInfo` and `observatory://llms.txt`), upstream `user-agent`, and the stdio startup log (previously still said `1.0.3`). Bundled `tx-simulator` stays at 1.0.3.
- `server.json`: `.mcpb` package entries now point to the v1.0.5 release asset `shibarium-observatory-mcp-server-1.0.5.mcpb` with its SHA-256; `_meta` release status reconciled (prepared for npm publish and MCP Registry listing; neither executed yet).
- `benchmark/run_benchmark.mjs`: default `--sut` now resolves to the repository root instead of a path outside the repository (benchmark results and `RESULT_SHA256` unchanged; `cases.v1.json` untouched).
- The SHA-256 of the deterministic v1.0.5 `.mcpb` (`shibarium-observatory-mcp-server-1.0.5.mcpb`) is recorded in `server.json` (`fileSha256`) and in the Release v1.0.5 `SHA256SUMS.txt`. It is not repeated here because this file is packed inside the `.mcpb` itself.

## [1.0.4] - 2026-12-23

Bundled `npm test`: 139/139 PASS (0 FAIL / 0 SKIP). 41-case offline fixed-fixture benchmark (pinned block #20442491): scored pass 40/40 (`TK-07` unscored, informational); BLOCK+CAUTION detection 95.7% (22/23); strict BLOCK detection 73.9% (17/23); false BLOCK rate on benign 0% (0/9); fail-closed compliance 100% (7/7). Live upstream API triage unverified (free-tier HTTP 429). Not a formal third-party security audit and never a safety guarantee.

### Added
- **Default-ON Tx Simulator & Approval/Permit2 Triage**: `simulate_shibarium_transaction`, `decode_shibarium_calldata`, and `decode_shibarium_transaction` are enabled by default in `tools/list` (6 tools total, zero npm dependencies).
- Full decoding & risk flags for ERC-20 `approve` (unlimited, exact limited, `revoke=0`), `setApprovalForAll`, EIP-2612 & DAI `permit` (amount + deadline/expiry), Uniswap `Permit2` (`approve`, single/batch `permit`, `permitTransferFrom`, `permitWitnessTransferFrom`), and nested `multicall` / `aggregate` / `aggregate3`.
- Fail-closed `CAUTION` on unknown or truncated calldata, truncated multicalls, or unavailable RPC traces; `BLOCK` on unexpected native BONE outflow/recipient.
- Bundled `test/run_tests.js` in the published package so `npm test` works out of the box.
- `npx`-ready `@shib-00/shibarium-observatory-mcp` package staging (not yet published on npm) and 30-second Quickstart at the top of `README.md`.

### Security (Red-Team & Benchmark Hardening)
- Local verdict-integrity check forces `CAUTION`/`BLOCK` on contradictory upstream `SAFE` (high riskScore, high/critical findings, missing reportHash, or zero/burn target). Strict EIP-55 mixed-case checksum validation.
- EN & JP prompt-injection directives neutralized and unapproved external URLs blocked.
- Cache TTL shortened to 45 s (60 s max); proxy and non-SAFE contracts never cached; monotonic per-key sequence prevents stale write-back races.
- `bypassCache` per-target cooldown & window quota; global concurrency cap (429) on HTTP `/mcp`.
- Unauthenticated stats and `/health` omit queried contract lists and cache internals (optional `MCP_STATS_ADMIN_TOKEN`).
- `OBSERVATORY_API_KEY` stripped on loopback/non-HTTPS upstreams; `MCP_TELEMETRY_PATH` restricted to `.jsonl`/`.ndjson` with symlink rejection (`O_NOFOLLOW`).

### Benchmark & limitations
- Added `benchmark/` (41-case, 5-category offline benchmark runner, dataset and recorded results) so third parties can reproduce the numbers from this repository.
- The benchmark is an offline fixed-fixture measurement at pinned block #20442491; live upstream API triage is unverified due to free-tier HTTP 429 rate limits.

## [1.0.3] - 2026-12-23

Pre-release security-audit fixes. Independent 3-persona security delta re-audit: **FULL PASS (High 0 / Med 0, 2026-12-23)**.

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
