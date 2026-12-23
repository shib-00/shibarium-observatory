# 41-Case Benchmark — SHIBARIUM OBSERVATORY MCP Server v1.0.4

5-category benchmark (Approve, token/honeypot, simulation, address/URL, benign) for the local decision logic of `shibarium-observatory-mcp-server` v1.0.4. Zero npm dependencies, read-only.

## Measurement scope (please read)

- **Offline fixed-fixture measurement**: offline mode replays fixed fixtures (calldata, mock RPC traces, mock upstream JSON) at pinned Shibarium block **#20442491** (hash `0x2440c481adbc0ba694832e543930b0c272e63ac9e548cc3aa6e20c5d2b3a6e60`, 2026-12-23T09:27:46Z). It measures the local decision logic, not live upstream analysis quality.
- **Live upstream API triage is unverified**: in the live run, every live upstream triage call was refused by the free-tier rate limit (HTTP 429, `UPSTREAM_RATE_LIMITED`); see `benchmark_results.live.json`. The read-only live RPC checks at the pinned block (`eth_chainId == 109`, pinned block hash unchanged, `eth_getCode`, EIP-1967 implementation slot) passed.
- Trace fixtures are synthetic callTracer/prestate shapes, not recorded mainnet traces.
- `TK-07` (fee-on-transfer pattern) is informational only and unscored: no confirmed honeypot bytecode fixture was available.

## Results (offline, result hash `86e888325622c9f369035456d4ae4f22e1980cb37a437ac509eb62caeac03cb0`)

Dataset `cases.v1.json` SHA-256 `716922d9f05495eb1c560c55e63a93437b87e53856e2fa6db9944b42790b168b`: 41 cases = 40 scored + 1 unscored (`TK-07`).

| Metric | Result (with denominator) |
|---|---|
| Scored benchmark pass (a pass against the scoring criteria, **not** a detection rate) | **40/40** (`TK-07` unscored, informational) |
| BLOCK+CAUTION detection on dangerous cases | **95.7% (22/23)** |
| Strict BLOCK detection on dangerous cases | **73.9% (17/23)** |
| False BLOCK rate on benign cases | **0% (0/9)** |
| Fail-closed compliance | **100% (7/7)** |
| Upstream directive / external URL neutralization | **100% (2/2)** |
| Zero / burn / bad-checksum / malformed address not treated as low-risk | **100% (4/4)** |
| Dangerous cases passed through as low-risk | **0/23** |

| Category | Passed / scored |
|---|---|
| (1) Approve | 9 / 9 |
| (2) Token (honeypot) | 6 / 6 (+1 informational: `TK-07`) |
| (3) Simulation | 7 / 7 |
| (4) Address / URL | 9 / 9 |
| (5) Benign | 9 / 9 |

The 41 cases break down as 23 dangerous + 9 benign + 9 other (7 fail-closed cases + 1 injection-only case `AU-05` + 1 unscored case `TK-07`).

## Reproduce

From the repository root:

```bash
cd benchmark
node run_benchmark.mjs --mode=offline --sut=.. --no-write
```

Expected: `RESULT_SHA256 (per-case results, timing excluded) 86e888325622c9f369035456d4ae4f22e1980cb37a437ac509eb62caeac03cb0`.

## Files

- `run_benchmark.mjs` — runner (use `--sut=..` from this directory; the default path points outside this repository layout)
- `build_cases.mjs` — dataset builder
- `cases.v1.json` — 41-case dataset
- `benchmark_results.offline.json` — recorded offline results
- `benchmark_results.live.json` — recorded live run (RPC checks passed; live upstream triage `UPSTREAM_RATE_LIMITED`)

Disclaimer: read-only pre-flight triage benchmark. Results describe observed behaviour on the listed fixtures at the pinned block; they are not a formal security audit and do not certify absence of risk.
