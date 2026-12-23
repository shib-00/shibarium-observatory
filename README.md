# SHIBARIUM OBSERVATORY MCP Server

**Pre-flight Bytecode Triage & Read-Only Simulation (取引・承認前の高速一次診断)** for AI agents on Shibarium (chain ID 109) and Base (chain ID 8453).

- Read-only. No API key required. No wallet, no private keys, no signing, no transactions.
- Zero npm dependencies (Node.js >= 18.17 built-ins only).
- stdio and Streamable HTTP transports.
- Version **1.0.3** — includes fixes for the pre-release security audit (Med-2, Med-3, Low-8); independent delta re-audit pending. Previous version 1.0.2: independent QA full pass (High 0 / Med 0).

> SHIBARIUM OBSERVATORY is **not** a formal security audit. Its results are a fast first-pass triage based on automated primary observation and measured flags. They are never a guarantee that a contract or transaction is safe. Every analysis returns primary evidence, a SHA-256 \`reportHash\`, and a disclaimer.

---

## 日本語での概要

**SHIBARIUM OBSERVATORY MCP Server** は、AIエージェントが取引や承認をする「前」に、コントラクトの危険度をすばやく一次診断するための読み取り専用ツールです（取引・承認前の高速一次診断）。

- **check_contract_safety**：コントラクトの危険度を SAFE / CAUTION / BLOCK で返します。根拠（バイトコード、プロキシ情報など）と \`reportHash\` つきです。
- **get_shibarium_heartbeat**：シバリウムが今動いているか（ブロック番号・ブロック間隔・エクスプローラーの状態）を返します。
- **get_observatory_usage_stats**：このツールの利用回数を、個人情報なしで集計して返します。

財布・秘密鍵・送金には一切触れません。正式な監査ではなく、安全を保証するものでもありません。

---

## Tools

| Tool | Inputs | Output (summary) |
|---|---|---|
| \`check_contract_safety\` | \`address\` (\`^0x[a-fA-F0-9]{40}$\`, required), \`chain\` (\`shibarium\` \| \`base\`, default \`shibarium\`), \`bypassCache\` (boolean) | \`verdict\`, \`riskScore\`, \`evidence\` (opcodes, selectors, EIP-1967 proxy slots, implementation/admin, risk findings), \`reportHash\`, \`cached\`, \`latencyMs\`, \`disclaimer\` |
| \`get_shibarium_heartbeat\` | \`bypassCache\` (boolean) | Shibarium status, block number, block age/interval, RPC latency, explorer liveness, \`dataQuality\`, \`reportHash\` |
| \`get_observatory_usage_stats\` | none | calls per tool/chain, cache hit rate, error rate, latency p50/p95 |

All tools are annotated \`readOnlyHint: true\`, \`destructiveHint: false\`, \`idempotentHint: true\`.

Resources: \`observatory://llms.txt\`, \`observatory://popular-tokens\`.

Protocol: MCP JSON-RPC 2.0, versions \`2025-06-18\`, \`2025-03-26\`, \`2024-11-05\`. JSON-RPC array batches are rejected.

## Quickstart

Requirements: Node.js >= 18.17.

### Option A — from a GitHub release / clone (stdio)

\`\`\`bash
git clone https://github.com/shib-00/shibarium-observatory.git
cd shibarium-observatory
node bin/stdio.js
\`\`\`

### Claude Desktop

Edit \`claude_desktop_config.json\` (macOS: \`~/Library/Application Support/Claude/\`, Windows: \`%APPDATA%\Claude\`):

\`\`\`json
{
  "mcpServers": {
    "shibarium-observatory": {
      "command": "node",
      "args": ["/absolute/path/to/shibarium-observatory/bin/stdio.js"]
    }
  }
}
\`\`\`

### Cursor

Add to \`~/.cursor/mcp.json\` (global) or \`.cursor/mcp.json\` (project):

\`\`\`json
{
  "mcpServers": {
    "shibarium-observatory": {
      "command": "node",
      "args": ["/absolute/path/to/shibarium-observatory/bin/stdio.js"]
    }
  }
}
\`\`\`

### Windsurf

Add to \`~/.codeium/windsurf/mcp_config.json\`:

\`\`\`json
{
  "mcpServers": {
    "shibarium-observatory": {
      "command": "node",
      "args": ["/absolute/path/to/shibarium-observatory/bin/stdio.js"]
    }
  }
}
\`\`\`

stdout carries only JSON-RPC messages; diagnostics go to stderr.

### Streamable HTTP (local)

\`\`\`bash
npm run start:http     # POST http://127.0.0.1:8791/mcp
\`\`\`

\`\`\`json
{ "mcpServers": { "shibarium-observatory": { "url": "http://127.0.0.1:8791/mcp" } } }
\`\`\`

The HTTP transport binds to \`127.0.0.1\` by default and is meant for local use.

## Measured benchmarks (v1.0.2 independent QA, 2026-12-23 JST)

Live, read-only calls to the public SHIBARIUM OBSERVATORY API.

| Call | First (cold) | Cached |
|---|---|---|
| \`check_contract_safety\` — known hijacked proxy (verdict BLOCK) | ~8.9 s | **0.2 ms** |
| \`check_contract_safety\` — wrapped native token (verdict SAFE) | ~6.6 s | **0.2 ms** |
| \`get_shibarium_heartbeat\` | ~0.7 s | **0.2 ms** |

- Cold latency is dominated by the upstream analysis (cold upstream analyses up to ~19.8 s were observed; raise \`MCP_UPSTREAM_TIMEOUT_MS\` if needed).
- Automated tests: v1.0.2 QA run 109 / 111 PASS, 0 FAIL, 2 SKIP (both live calls skipped because the upstream free tier, 5 analyses/hour/client, was exhausted; not a product defect).
- The upstream free tier is quota limited; cached results avoid repeat upstream calls.

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| \`OBSERVATORY_UPSTREAM\` | public SHIBARIUM OBSERVATORY API | Must be on the built-in allowlist. |
| \`MCP_UPSTREAM_TIMEOUT_MS\` | \`15000\` | Timeout for analysis calls. |
| \`MCP_HEARTBEAT_TIMEOUT_MS\` | \`8000\` | Timeout for heartbeat calls. |
| \`MCP_CACHE_MAX_ENTRIES\` | \`233\` | LRU cap for analysis cache. |
| \`MCP_CACHE_TTL_MS\` | \`377000\` | Analysis cache TTL. |
| \`MCP_HEARTBEAT_TTL_MS\` | \`13000\` | Heartbeat cache TTL. |
| \`MCP_HTTP_PORT\` | \`8791\` | HTTP port (binds \`127.0.0.1\`). |
| \`MCP_RATE_LIMIT_MAX\` | \`120\` | HTTP requests per IP per 60 s window. |
| \`OBSERVATORY_API_KEY\` | unset (OFF) | Optional key for a possible future paid upstream tier. Redacted from all outputs. |

\`config.example.json\` in the release kit is a single config file for upstream URLs, RPC endpoints, fallback explorers, cache TTLs, rate limits and module flags. \`node src/module_loader.js env\` converts it into these environment variables, so endpoints can be changed without editing code.

## Architecture

\`\`\`mermaid
flowchart LR
  A[AI client<br/>Claude Desktop / Cursor / Windsurf] -- stdio --> M
  A -- Streamable HTTP --> M
  subgraph M[SHIBARIUM OBSERVATORY MCP Server v1.0.3]
    C[MCP core<br/>JSON-RPC, batch rejection] --> S[Service<br/>validation, cache, redaction]
    S --> U[Upstream adapter<br/>GET only, SSRF allowlist]
  end
  U -- HTTPS GET --> O[(SHIBARIUM OBSERVATORY API)]
  L[module_loader.js<br/>manifest + config + QA gate] -. config flags .-> M
  L -. modules.txSimulator.enabled .-> T[Tx Simulator<br/>v1.0.2, QA passed, off by default]
  L -. modules.chainData.enabled .-> D[Chain Data<br/>v1.0.3, QA passed, off by default]
  T -. read-only JSON-RPC .-> R[(Shibarium RPC + backup)]
  D -. RPC + explorer fallback .-> R
\`\`\`

Modules are loosely coupled: each has its own version, update channel and tests, and talks to others only through documented interfaces.

## Upgradeability & versioning policy

- **Semantic Versioning** per module. Patch = fix without interface change; minor = backward-compatible addition; major = breaking interface change (dependents are re-tested and re-reviewed).
- **Independent channels**: \`stable\` (mcp-server v1.0.3, tx-simulator v1.0.2, chain-data v1.0.3; previous versions passed independent QA with High 0 / Med 0; current versions include security-audit fixes and await delta re-audit), see \`modules.manifest.json\`. Optional modules stay off until their config flag is switched on.
- **QA gate**: an optional module can be enabled only after independent QA marks it \`qa-passed\` (High 0 / Med 0). The loader refuses to load a module that is not \`qa-passed\`, even if its flag is on.
- **Config-driven**: upstream URLs, RPC endpoints, fallback explorers, timeouts, cache TTLs and rate limits live in config, so they can be swapped without code changes.
- **Rollback**: pin the previous version tag (e.g. \`v1.0.1\`) or disable a module flag; modules can be rolled back independently.

Validate the kit:

\`\`\`bash
npm test          # automated tests
npm run validate  # schema, manifest, config and privacy checks
npm run plan      # which modules would load
\`\`\`

## Security

See [SECURITY.md](SECURITY.md). Summary: read-only GET requests, SSRF allowlist, input validation, batch rejection, bounded rate limiting, and three-stage API key redaction.

## Disclaimer

SHIBARIUM OBSERVATORY provides **Pre-flight Bytecode Triage & Read-Only Simulation (取引・承認前の高速一次診断)**. It is not a formal security audit, not financial or investment advice, and not a guarantee of safety or of any outcome. Chain state can change after an analysis. Always verify independently before signing or approving any transaction. Provided "as is" under the MIT License.

## License

[MIT](LICENSE)
