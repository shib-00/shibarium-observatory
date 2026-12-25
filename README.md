# SHIBARIUM OBSERVATORY MCP Server

**Pre-flight Bytecode Triage & Read-Only Simulation (取引・承認前の高速一次診断)** for AI agents on Shibarium (chain ID 109) and Base (chain ID 8453).

- **Read-only**: No wallet, no private keys, no signing, no transactions, no API key required.
- **Zero npm dependencies**: Node.js >= 18.17 built-ins only.
- **6 tools ON by default**: Contract bytecode triage + pre-signing Tx Simulator + instant offline Approve / Permit / Permit2 / multicall calldata decoder.
- **Version 1.0.6**: Bundled automated and red-team test suite `npm test`: **148/148 PASS (0 FAIL / 0 SKIP)**. Fixes the five findings of the internal red-team review of v1.0.5 (see `CHANGELOG.md` [1.0.6]). 41-case offline benchmark: scored pass **40/40** (`TK-07` unscored, informational); BLOCK+CAUTION detection **95.7% (22/23)**.

> **Important Disclaimer (Not a Formal Audit / Not a Safety Guarantee):**
> SHIBARIUM OBSERVATORY is **not** a formal third-party smart-contract security audit, and its outputs are **never** a safety guarantee. Results are automated pre-flight primary triage and read-only simulation based on current chain state and observed flags. Even when no high-risk signals are detected, always verify primary evidence, `reportHash` / `simulationHash`, and contract source before signing or approving any transaction.

## UNIT-00 Tool Shelf (Tool 01)

SHIBARIUM OBSERVATORY is **Tool 01** of the **UNIT-00 Tool Shelf**, a catalog of read-only tools for AI agents hosted at <https://shibarium-observatory.pages.dev>.

- **Shelf entrypoint (for AI agents):** [`/llms.txt`](https://shibarium-observatory.pages.dev/llms.txt) — lists the shelf contract (modular, loosely coupled, strictly read-only, evidence attached to results) and the tool index. The same file is included in this repository as [`llms.txt`](llms.txt).
- **MCP server of Tool 01:** this package, `@shib-00/shibarium-observatory-mcp` (`npx -y @shib-00/shibarium-observatory-mcp`), with the 6 read-only tools listed below. Tool names and parameters are unchanged in v1.0.6.
- **Evidence:** offline fixed-fixture benchmark measured on v1.0.4 — BLOCK+CAUTION detection **95.7% (22/23)**, strict BLOCK detection **73.9% (17/23)**, false BLOCK rate on benign cases **0% (0/9)**. Live upstream API triage is unverified (free-tier HTTP 429). Verdicts are automated heuristic signals, not a formal audit and not a safety guarantee.
- **Proof of Observation log:** [`/logs/heartbeat.json`](https://shibarium-observatory.pages.dev/logs/heartbeat.json) — append-only SHA-256 hash-chained observation log, served non-cached. Offline verification: [`docs/HEARTBEAT_VERIFICATION.md`](docs/HEARTBEAT_VERIFICATION.md).
- **Publisher:** shib-00 · **Updates:** [@shibite_](https://x.com/shibite_)

---

## 30-Second Quickstart (30秒導入)

### Option A: Claude Desktop (`.mcpb` Drag & Drop)
1. Download `shibarium-observatory-mcp-server-1.0.6.mcpb` from the [GitHub Release v1.0.6](https://github.com/shib-00/shibarium-observatory/releases/download/v1.0.6/shibarium-observatory-mcp-server-1.0.6.mcpb) (and verify its SHA-256 against `SHA256SUMS.txt`).
2. Open **Claude Desktop -> Settings -> Extensions** and drag-and-drop the `.mcpb` file.
3. No API key is needed. All 6 read-only tools are immediately available.

### Option B: Copy-Paste Config (Claude Desktop / Cursor / Windsurf)

**Claude Desktop** (`claude_desktop_config.json`) / **Cursor** (`.cursor/mcp.json`) / **Windsurf** (`~/.codeium/windsurf/mcp_config.json`):

```json
{
  "mcpServers": {
    "shibarium-observatory": {
      "command": "npx",
      "args": ["-y", "@shib-00/shibarium-observatory-mcp"]
    }
  }
}
```

*(Note: `@shib-00/shibarium-observatory-mcp` is published on npm (v1.0.6 is the release version), so `npx -y @shib-00/shibarium-observatory-mcp` above runs it directly. To run from a clone of this repository or from the `.mcpb` release asset instead:)*

```json
{
  "mcpServers": {
    "shibarium-observatory": {
      "command": "node",
      "args": ["/path/to/shibarium-observatory/bin/stdio.js"]
    }
  }
}
```

### Option C: Local Streamable HTTP & Bundled Tests
```bash
node bin/stdio.js            # stdio transport (MCP clients)
node src/http_server.js      # Streamable HTTP on http://127.0.0.1:8791/mcp
npm test                     # Run full bundled automated & red-team test suite
```

---

## 日本語での概要

**SHIBARIUM OBSERVATORY MCP Server (v1.0.6)** は、AIエージェントが取引や承認を行う「前」に、コントラクトのバイトコード一次診断と、署名前の取引シミュレーション・承認（Approve / Permit / Permit2 / multicall）解読を行う読み取り専用ツールです。

- 財布・秘密鍵・署名・送金には一切触れません（完全読み取り専用・外部npm依存ゼロ）。
- **正式な外部セキュリティ監査ではなく、安全を保証するものでもありません。** 危険サインが見つからなかった場合でも、一次根拠とハッシュ（`reportHash` / `simulationHash`）を必ず確認してください。
- 判定できない場合（不明・途中切断の関数呼び出し、RPCトレース取得不能、トレース上限打切り、ゼロ/バーンアドレス等）は、フェイルクローズドで `CAUTION`（慎重確認）を返します。

---

## Default-ON Tools (標準搭載6ツール)

All 6 tools are enabled by default in `tools/list`, annotated `readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`, and include the non-audit / no-safety-guarantee disclaimer in every response.

| Tool | Purpose | Key Outputs |
|---|---|---|
| `check_contract_safety` | Pre-flight bytecode & EIP-1967 proxy triage on Shibarium (109) / Base (8453) with strict EIP-55 mixed-case checksum check & zero/burn guard | `verdict` (`SAFE` [no high-risk signals detected] / `CAUTION` / `BLOCK`), `riskScore`, `evidence`, `reportHash`, `disclaimer` |
| `simulate_shibarium_transaction` | Read-only pre-signing simulation via `debug_traceCall` + `prestateTracer` (fail-closed `CAUTION` / `BLOCK` if RPC unavailable) | `verdict` (`NO_HIGH_RISK_SIGNALS` / `CAUTION` / `BLOCK`), `to`, `spender`, `amount`, `deadline`, `expectedBalanceDelta`, `verdictReasons`, `simulationHash`, `disclaimer` |
| `decode_shibarium_calldata` | Instant zero-RPC calldata & approval decoder: ERC-20 `approve` (unlimited / limited / `revoke=0`), `setApprovalForAll`, EIP-2612 & DAI `permit`, Uniswap `Permit2` (`approve`, single/batch `permit`, `permitTransferFrom`, `permitWitnessTransferFrom`), nested `multicall` / `aggregate` / `aggregate3` | `verdict` (`NO_HIGH_RISK_SIGNALS` / `CAUTION` / `BLOCK`; fail-closed `CAUTION` on unknown or truncated calldata), `to`, `spender`, `amount`, `deadline`, `approvalAnalysis`, `verdictReasons`, `disclaimer` |
| `decode_shibarium_transaction` | Read-only decode of a mined Shibarium tx by hash | `verdict`, `status`, `decodedCall`, `assets`, `expectedBalanceDelta`, `warnings`, `disclaimer` |
| `get_shibarium_heartbeat` | Live direct-RPC Shibarium network status (works even when web explorers are down) | block number, cadence, RPC latency, explorer liveness, `dataQuality`, `reportHash`, `disclaimer` |
| `get_observatory_usage_stats` | Aggregate privacy-safe server counters (no IP addresses, no queried contract list exposed without admin token) | `totalCalls`, `cache`, `byVerdict`, `latencyMs`, `disclaimer` |

### Optional Module (Default OFF)
- **Chain Data** (`v1.0.3`): Direct-RPC + `scan.shibfun.app` fallback balances and activity history. Independent sibling module; not bundled in the default `.mcpb`.

---

## Verification & Review Status (確認・検証状況)

We distinguish clearly between **who** verified, **what** was checked, and **how far**:

| Scope | Who Verified | What Was Checked | Result & Date |
|---|---|---|---|
| **v1.0.3** (`mcp-server@1.0.3`, `tx-simulator@1.0.2`, `chain-data@1.0.3`, `release-kit@1.0.3`) | Internal independent QA review team (project's own review team; **not** an external audit firm) | 3-persona local adversarial security delta re-audit (malicious contract, AI/API attacker, release artifact attacker), opsec, zero-dep, SHA-256 | **PASS (High 0 / Med 0)** — 2026-12-23 |
| **v1.0.4** (`mcp-server@1.0.4`, `tx-simulator@1.0.3`, `release-kit@1.0.4`) | Local automated unit/integration/red-team test suites & 41-case 5-category benchmark | Default-ON Tx Simulator, Approve/Permit/Permit2/multicall decoding, normal exact/revoke=0 non-BLOCK tests, fail-closed `CAUTION`, 6 red-team hardening fixes (verdict integrity, EN+JP prompt-injection & URL allowlist, 45s/0s proxy cache TTL + monotonic seq, `bypassCache` throttle + HTTP concurrency cap, stats/health minimization, loopback API-key strip + safe `.jsonl` telemetry path), EIP-55 checksum & zero/burn guard, bundled `npm test` | **Local Automated PASS (0 FAIL) & Benchmark 40/40 scored PASS (0 misses)** — 2026-12-23. Internal 3-persona red-team delta audit completed (High 0 / Med 0); third-party evidence review: conditional pass. Not an external audit. |
| **v1.0.5** (`mcp-server@1.0.5`, `tx-simulator@1.0.3`) | Local automated bundled `npm test` & 41-case offline benchmark (re-run on v1.0.5) | Packaging/metadata release for npm + Official MCP Registry readiness: `mcpName`, `publishConfig.access = "public"`, `server.json` npm package entry, version strings aligned to 1.0.5 (runtime behaviour of v1.0.4 decision logic unchanged); local `npm test` and offline benchmark re-run. No separate internal QA delta review of v1.0.5 recorded yet. | Local re-run results recorded in `CHANGELOG.md` [1.0.5] — 2026-12-23. Not an external audit. |
| **v1.0.6** (`mcp-server@1.0.6`, `tx-simulator@1.0.3`) | Local automated bundled `npm test`, heartbeat hash-log verification & 41-case offline benchmark (re-run on v1.0.6) | Five fixes for the internal red-team review of v1.0.5 (Med-1 action normalization + Japanese directives, Med-2 paraphrased injection sanitization, Low-1 bare 32-byte `data` rejection, Low-2 no URI reflection, Low-3 clean configuration-error exit); version strings aligned to 1.0.6; UNIT-00 Tool Shelf positioning and shelf `llms.txt`. | Local re-run results recorded in `CHANGELOG.md` [1.0.6] — 2026-12-24. Not an external audit. |

---

## Security & Hardening Highlights (v1.0.4)

- **Strictly read-only**: Only allowlisted GET endpoints and read-only JSON-RPC methods; write/signing methods are hard-blocked before any socket opens.
- **Upstream integrity & prompt-injection defense**: Local verdict-integrity check overrides contradictory upstream `SAFE` responses (high `riskScore`, critical/high findings, missing `reportHash`, or zero/burn address -> forced `CAUTION`/`BLOCK`). EN & JP prompt-injection directives are neutralized and unapproved external URLs are blocked.
- **Cache freshness**: Short 45 s default TTL (60 s max), 0 s caching for proxy and non-SAFE contracts, and monotonic per-key sequence numbers to prevent stale in-flight write-back races.
- **Abuse & quota protection**: `bypassCache` per-target cooldown and sliding window quota, bounded per-IP rate limiting (no eviction reset), and global concurrency caps on both stdio and HTTP transports.
- **Credential & filesystem hygiene**: `OBSERVATORY_API_KEY` is never sent to loopback or non-HTTPS origins and is redacted in 3 stages; `MCP_TELEMETRY_PATH` is restricted to `.jsonl`/`.ndjson` inside a dedicated telemetry directory with symlink rejection (`O_NOFOLLOW`).
- **Privacy**: Unauthenticated `get_observatory_usage_stats`, `/v1/telemetry/summary`, and `/health` never expose queried contract lists or internal paths.

---


---

## Measured Results (実測値 — v1.0.4, 2026-12-23)

- **Clean-environment install to first verdict (`/tmp` tarball -> stdio `decode_shibarium_calldata`)**: **0.053 s** (53 ms; 0 external dependencies)
- **Clean-environment install to live Shibarium RPC simulation (`simulate_shibarium_transaction`, Chain ID 109)**: **0.637 s** total (0.585 s live RPC trace)
- **Warm cache hit (`check_contract_safety` non-proxy SAFE)**: **0.2 ms**
- **41-case 5-category offline benchmark**: **40 / 40 scored PASS** (a pass against the scoring criteria, not a detection rate; `TK-07` unscored, informational). See the benchmark section below for detection metrics with denominators and limitations.

## 41-Case Benchmark (v1.0.4) — Results & Limitations

**Measurement scope:** The 41-case benchmark is an **offline fixed-fixture measurement** at pinned Shibarium block **#20442491** (block hash `0x2440c481adbc0ba694832e543930b0c272e63ac9e548cc3aa6e20c5d2b3a6e60`). It replays fixed fixtures (calldata, mock RPC traces, mock upstream JSON) and measures the local decision logic only. **Live upstream API triage is unverified**, because the live upstream calls were rate-limited by the free tier (HTTP 429, `UPSTREAM_RATE_LIMITED`). Read-only live RPC checks at the pinned block (`eth_chainId == 109`, pinned block hash, `eth_getCode`, EIP-1967 implementation slot) passed.

Dataset: 41 cases = 40 scored + 1 unscored informational case (`TK-07`).

| Metric | Result (with denominator) |
|---|---|
| Scored benchmark pass (採点基準の合格。検出率ではない / a pass against the scoring criteria, **not** a detection rate) | **40/40** (`TK-07` unscored, informational) |
| BLOCK+CAUTION detection on dangerous cases (危険ケースを BLOCK または CAUTION で検出) | **95.7% (22/23)** |
| Strict BLOCK detection on dangerous cases (厳密 BLOCK 検出) | **73.9% (17/23)** |
| False BLOCK rate on benign cases (正常系の誤BLOCK率) | **0% (0/9)** |
| Fail-closed compliance on undecodable / inconclusive cases | **100% (7/7)** |
| Dangerous cases passed through as low-risk | **0/23** (the remaining dangerous case, `AU-08`, was rejected at input with `-32602 ERROR`) |

Breakdown of the 41 cases: 23 dangerous + 9 benign + 9 other (7 fail-closed + 1 injection-only `AU-05` + 1 unscored `TK-07`).

Reproduce offline from a clone of this repository:

```bash
cd benchmark && node run_benchmark.mjs --mode=offline --sut=.. --no-write
# expected RESULT_SHA256: 86e888325622c9f369035456d4ae4f22e1980cb37a437ac509eb62caeac03cb0
```

Files: [`benchmark/`](benchmark/) (runner, dataset `cases.v1.json`, recorded offline and live results, and [`benchmark/README.md`](benchmark/README.md)).

> These results describe observed behaviour on the listed fixtures at the pinned block. They are not a formal security audit and do not certify absence of risk.

## Proof of Observation — Heartbeat Hash Log (観測記録ハッシュログ)

[`logs/heartbeat.json`](logs/heartbeat.json) records one read-only observation of Shibarium Mainnet per day (JST date, block number, gas price, weather level, UTC time, RPC source). Each entry carries the SHA-256 of the previous entry (`prevHash`), so any later change to a past record is detectable. Anyone can recompute and check the chain; see [`docs/HEARTBEAT_VERIFICATION.md`](docs/HEARTBEAT_VERIFICATION.md).

毎日1件、Shibarium メインネットの読み取り専用の観測値を [`logs/heartbeat.json`](logs/heartbeat.json) に記録します。各記録は直前の記録の SHA-256（`prevHash`）を持つため、過去の記録が後から書き換えられると検出できます。検証手順は [`docs/HEARTBEAT_VERIFICATION.md`](docs/HEARTBEAT_VERIFICATION.md) を参照してください。

```bash
node scripts/verify_heartbeat.js logs/heartbeat.json
```

## License

MIT — see `LICENSE`.
