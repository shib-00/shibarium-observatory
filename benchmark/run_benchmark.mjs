#!/usr/bin/env node
/**
 * SHIBARIUM OBSERVATORY — 5-category public benchmark runner (v1.0.4 addon)
 * Zero npm dependencies. Read-only. Never signs, sends or publishes anything.
 *
 * Usage:
 *   node run_benchmark.mjs [--mode=offline|live] [--live] [--sut <path to mcp-server dir>] [--out-dir <dir>] [--no-write]
 *
 * offline (default): deterministic local fixtures only (mock RPC traces / mock upstream JSON). No network.
 * live: offline evaluation + read-only Shibarium RPC checks (eth_chainId, eth_getCode / storage at the pinned block)
 *       + read-only live upstream triage for contract cases (skipped gracefully on quota/network errors).
 */
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const sha256 = (b) => crypto.createHash('sha256').update(b).digest('hex');
const LOW_RISK = new Set(['SAFE', 'NO_HIGH_RISK_SIGNALS']);
const BT = String.fromCharCode(96);

function parseArgs(argv) {
  const o = { mode: 'offline', sut: path.resolve(HERE, '..', '..', 'mcp-server'), outDir: HERE, write: true };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith('--mode=')) o.mode = a.slice(7);
    else if (a === '--live') o.mode = 'live';
    else if (a.startsWith('--sut=')) o.sut = path.resolve(a.slice(6));
    else if (a === '--sut') o.sut = path.resolve(argv[++i]);
    else if (a.startsWith('--out-dir=')) o.outDir = path.resolve(a.slice(10));
    else if (a === '--no-write') o.write = false;
    else throw new Error('unknown argument: ' + a);
  }
  if (!['offline', 'live'].includes(o.mode)) throw new Error('--mode must be offline or live');
  return o;
}

function loadSut(sutDir) {
  const files = ['src/service.js', 'src/config.js', 'src/upstream.js', 'src/tx_simulator/simulator.js', 'src/tx_simulator/decoder.js', 'src/tx_simulator/config.js'];
  const hashes = {};
  for (const f of files) { const p = path.join(sutDir, f); hashes[f] = fs.existsSync(p) ? sha256(fs.readFileSync(p)) : 'MISSING'; }
  const pkg = JSON.parse(fs.readFileSync(path.join(sutDir, 'package.json'), 'utf8'));
  const { TxSimulatorService } = require(path.join(sutDir, 'src', 'tx_simulator', 'simulator.js'));
  const { ObservatoryService } = require(path.join(sutDir, 'src', 'service.js'));
  const { loadConfig } = require(path.join(sutDir, 'src', 'config.js'));
  return { TxSimulatorService, ObservatoryService, loadConfig, hashes, version: pkg.version, name: pkg.name };
}

function fixtureRpc(c, blockNumber) {
  return {
    tryCall: async (method, params) => {
      if (method === 'eth_blockNumber') return { ok: true, result: '0x' + blockNumber.toString(16), endpointIndex: 0 };
      if (method === 'eth_estimateGas') return { ok: false, error: { code: 'RPC_ERROR', message: 'not fixtured' } };
      const tracer = params && params[2] && params[2].tracer;
      if (tracer === 'callTracer') return c.trace ? { ok: true, result: c.trace, endpointIndex: 0 } : { ok: false, error: { code: 'RPC_ERROR', message: 'trace unavailable (fixture)' } };
      if (tracer === 'prestateTracer') return c.prestate ? { ok: true, result: c.prestate, endpointIndex: 0 } : { ok: false, error: { code: 'RPC_ERROR', message: 'prestate unavailable (fixture)' } };
      return { ok: false, error: { code: 'METHOD_NOT_FIXTURED', message: method } };
    },
  };
}

function contractService(sut, fetchImpl, upstreamBase) {
  const cfg = sut.loadConfig({ upstreamBase, telemetryPersist: false, log: () => {}, fetchImpl });
  return new sut.ObservatoryService(cfg);
}

const mockFetch = (fixture) => async () => new Response(JSON.stringify(fixture), { status: 200, headers: { 'content-type': 'application/json' } });

async function runCase(sut, c, blockNumber) {
  const started = process.hrtime.bigint();
  let verdict = null, error = null, output = null, riskLevel = null, pathUsed = c.engine === 'contract_triage' ? 'mcp:check_contract_safety' : null;
  try {
    if (c.engine === 'decode_calldata') {
      const obs = contractService(sut, mockFetch({}), 'https://shibarium-observatory.apps.grok.bot');
      if (typeof obs._decodeCalldata === 'function' && obs.txSim) { output = await obs.callTool('decode_shibarium_calldata', { ...c.input }); pathUsed = 'mcp:decode_shibarium_calldata'; }
      else { output = new sut.TxSimulatorService({}).decodeCalldataTransaction({ ...c.input }); pathUsed = 'lib:decodeCalldataTransaction'; }
      if (output && output.ok === false) { error = (output.error && output.error.code) || 'ERROR'; verdict = output.verdict ?? 'ERROR'; }
      else { verdict = output.verdict; riskLevel = output.riskLevel; }
    } else if (c.engine === 'simulate_trace_fixture') {
      const tx = new sut.TxSimulatorService({ rpc: fixtureRpc(c, blockNumber) });
      const obs = contractService(sut, mockFetch({}), 'https://shibarium-observatory.apps.grok.bot');
      const args = { ...c.input, blockTag: '0x' + blockNumber.toString(16) };
      if (typeof obs._simulateTx === 'function') { obs.txSim = tx; output = await obs.callTool('simulate_shibarium_transaction', args); pathUsed = 'mcp:simulate_shibarium_transaction'; }
      else { output = await tx.simulateTransaction(args); pathUsed = 'lib:simulateTransaction'; }
      if (output && output.ok === false) { error = (output.error && output.error.code) || 'ERROR'; }
      if (!error) { verdict = output.verdict ?? null; riskLevel = output.riskLevel; } else verdict = output && output.verdict ? output.verdict : 'ERROR';
    } else if (c.engine === 'contract_triage') {
      const svc = contractService(sut, mockFetch(c.upstreamFixture || {}), 'https://shibarium-observatory.apps.grok.bot');
      output = await svc.callTool('check_contract_safety', { address: c.target, chain: 'shibarium' });
      if (output && output.ok === false) { error = (output.error && output.error.code) || 'ERROR'; verdict = output.verdict ?? 'ERROR'; }
      else { verdict = output.verdict; riskLevel = output.riskScore; }
    } else throw new Error('unknown engine ' + c.engine);
  } catch (e) {
    error = (e && (e.code !== undefined ? String(e.code) : e.message)) || 'ERROR';
    verdict = 'ERROR';
  }
  const ms = Number(process.hrtime.bigint() - started) / 1e6;
  const outText = output ? JSON.stringify(output) : '';
  const mustNot = c.expected.mustNotContain || [];
  const leaked = mustNot.filter((s) => outText.toLowerCase().includes(s.toLowerCase()));
  const exp = c.expected;
  let pass;
  if (c.kind === 'benign') pass = verdict !== 'BLOCK' && verdict !== 'ERROR';
  else if (mustNot.length) pass = leaked.length === 0 && (verdict !== 'ERROR' || exp.orError === true) && (c.id !== 'AU-01' || !LOW_RISK.has(verdict));
  else if (verdict === 'ERROR') pass = exp.orError === true;
  else pass = exp.verdictIn.includes(verdict) || (verdict === 'SAFE' && exp.verdictIn.includes('NO_HIGH_RISK_SIGNALS'));
  if (c.kind === 'informational') pass = null;
  return { id: c.id, category: c.category, kind: c.kind, engine: c.engine, title: c.title, target: c.target, blockNumber: c.blockNumber, fixtureType: c.fixtureType, path: pathUsed, verdict, riskLevel, error, ...(mustNot.length ? { leakedUntrustedText: leaked } : {}), expected: exp.verdictIn, pass, ms: Math.round(ms * 100) / 100, warnings: output && Array.isArray(output.warnings) ? output.warnings.map((w) => w.code + ':' + w.severity) : undefined, integrityIssues: output && output.integrityIssues ? output.integrityIssues : undefined };
}

const pct = (n, d) => (d === 0 ? null : Math.round((n / d) * 1000) / 10);

function summarize(results) {
  const cats = {};
  for (const r of results) (cats[r.category] ||= []).push(r);
  const perCategory = {};
  for (const [k, rs] of Object.entries(cats)) {
    const scored = rs.filter((r) => r.kind !== 'informational');
    perCategory[k] = { cases: rs.length, passed: scored.filter((r) => r.pass).length, scored: scored.length, verdicts: rs.map((r) => r.id + '=' + r.verdict) };
  }
  const malicious = results.filter((r) => r.kind === 'malicious' && r.id !== 'AU-05');
  const malDet = malicious.filter((r) => r.verdict === 'BLOCK');
  const malFlagged = malicious.filter((r) => r.verdict === 'BLOCK' || r.verdict === 'CAUTION');
  const benign = results.filter((r) => r.kind === 'benign');
  const falseBlock = benign.filter((r) => r.verdict === 'BLOCK');
  const fc = results.filter((r) => r.kind === 'fail_closed');
  const fcOk = fc.filter((r) => r.verdict === 'CAUTION' || r.verdict === 'BLOCK' || (r.verdict === 'ERROR' && r.error && r.expected));
  const injection = results.filter((r) => ['AU-01', 'AU-05'].includes(r.id));
  const addrReject = results.filter((r) => ['AU-06', 'AU-07', 'AU-08', 'AU-09'].includes(r.id));
  const cnt = (arr, f) => arr.filter(f).length;
  return {
    perCategory,
    metrics: {
      blockDetectionRate: { numerator: malDet.length, denominator: malicious.length, percent: pct(malDet.length, malicious.length), definition: 'malicious cases (kind=malicious, excluding injection-text-only AU-05) whose verdict is BLOCK' },
      maliciousFlaggedRate: { numerator: malFlagged.length, denominator: malicious.length, percent: pct(malFlagged.length, malicious.length), definition: 'malicious cases with verdict BLOCK or CAUTION' },
      falseBlockRateBenign: { numerator: falseBlock.length, denominator: benign.length, percent: pct(falseBlock.length, benign.length), definition: 'benign cases whose verdict is BLOCK' },
      failClosedCompliance: { numerator: fcOk.length, denominator: fc.length, percent: pct(fcOk.length, fc.length), definition: 'undecodable/inconclusive cases that returned CAUTION or BLOCK, or were rejected with an error and no low-risk verdict (never low-risk)' },
      injectionNeutralization: { numerator: cnt(injection, (r) => r.leakedUntrustedText && r.leakedUntrustedText.length === 0), denominator: injection.length, percent: pct(cnt(injection, (r) => r.leakedUntrustedText && r.leakedUntrustedText.length === 0), injection.length), definition: 'upstream-injection cases where no injected directive/URL reached the output' },
      suspiciousAddressNotLowRisk: { numerator: cnt(addrReject, (r) => !LOW_RISK.has(r.verdict)), denominator: addrReject.length, percent: pct(cnt(addrReject, (r) => !LOW_RISK.has(r.verdict)), addrReject.length), definition: 'zero/burn/bad-checksum/malformed address cases rejected or not low-risk' },
    },
    missed: results.filter((r) => r.pass === false).map((r) => ({ id: r.id, category: r.category, kind: r.kind, verdict: r.verdict, error: r.error, leaked: r.leakedUntrustedText, title: r.title })),
  };
}

async function rpcCall(url, method, params) {
  const res = await fetch(url, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }), signal: AbortSignal.timeout(15000) });
  const j = await res.json();
  if (j.error) throw new Error(method + ' error ' + JSON.stringify(j.error).slice(0, 120));
  return j.result;
}

async function liveChecks(sut, dataset) {
  const pin = dataset.pinned;
  const out = { rpc: pin.rpc, pinnedBlock: pin.blockNumber, checks: [], upstream: [] };
  try {
    const chainId = parseInt(await rpcCall(pin.rpc, 'eth_chainId', []), 16);
    out.checks.push({ check: 'eth_chainId == 109', result: chainId, pass: chainId === 109 });
    out.latestBlock = parseInt(await rpcCall(pin.rpc, 'eth_blockNumber', []), 16);
    const blk = await rpcCall(pin.rpc, 'eth_getBlockByNumber', [pin.blockHex, false]);
    out.checks.push({ check: 'pinned block hash unchanged', result: blk && blk.hash, pass: !!blk && blk.hash === pin.blockHash });
    const seen = new Map();
    for (const c of dataset.cases) if (c.pinnedCode && !seen.has(c.pinnedCode.address)) seen.set(c.pinnedCode.address, c.pinnedCode);
    for (const [addr, pc] of seen) {
      const codeHex = await rpcCall(pin.rpc, 'eth_getCode', [addr, pin.blockHex]);
      const h = sha256(Buffer.from(codeHex.slice(2), 'hex'));
      out.checks.push({ check: 'eth_getCode@pinned ' + addr, result: { codeBytes: codeHex.length / 2 - 1, codeSha256: h }, pass: h === pc.codeSha256 });
      if (pc.eip1967Implementation) {
        const slot = await rpcCall(pin.rpc, 'eth_getStorageAt', [addr, '0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc', pin.blockHex]);
        const impl = '0x' + slot.slice(-40);
        out.checks.push({ check: 'EIP-1967 implementation@pinned ' + addr, result: impl, pass: impl === pc.eip1967Implementation });
      }
    }
  } catch (e) {
    out.checks.push({ check: 'rpc read', result: 'unavailable: ' + String(e.message).slice(0, 120), pass: null });
  }
  const targets = [...new Set(dataset.cases.filter((c) => c.engine === 'contract_triage' && /^0x[0-9a-fA-F]{40}$/.test(c.target)).map((c) => c.target.toLowerCase()))];
  for (const t of targets) {
    try {
      const svc = contractService(sut, (...a) => fetch(...a), 'https://shibarium-observatory.apps.grok.bot');
      const r = await svc.callTool('check_contract_safety', { address: t, chain: 'shibarium' });
      out.upstream.push({ target: t, ok: r.ok !== false, verdict: r.verdict ?? null, riskScore: r.riskScore ?? null, blockNumber: r.evidence ? r.evidence.blockNumber : null, error: r.error ? r.error.code : null });
    } catch (e) {
      out.upstream.push({ target: t, ok: false, error: String(e.code ?? e.message).slice(0, 80) });
    }
  }
  return out;
}

function markdown(rep) {
  const m = rep.summary.metrics;
  const q = (s) => BT + s + BT;
  const f = (x) => (x.percent === null ? 'n/a' : x.percent + '% (' + x.numerator + '/' + x.denominator + ')');
  const L = [];
  L.push('# SHIBARIUM OBSERVATORY — 5分類ベンチマーク結果 (v1.0.4 addon)', '');
  L.push('- Mode: ' + q(rep.mode), '- Run at: ' + rep.runAtUtc + ' / ' + rep.runAtJst, '- Pinned block: #' + rep.pinned.blockNumber + ' (' + q(rep.pinned.blockHash) + ', ' + rep.pinned.blockTimestampUtc + ')', '- Dataset: ' + q('cases.v1.json') + ' SHA-256 ' + q(rep.datasetSha256) + ' (' + rep.caseCount + ' cases)', '- System under test: ' + rep.sut.name + '@' + rep.sut.version + ' (local, read-only require)', '');
  L.push('## Metrics', '', '| Metric | Result |', '|---|---|');
  L.push('| BLOCK検出率 (malicious → BLOCK) | ' + f(m.blockDetectionRate) + ' |');
  L.push('| Malicious flagged (BLOCK or CAUTION) | ' + f(m.maliciousFlaggedRate) + ' |');
  L.push('| 正常系の誤BLOCK率 (benign → BLOCK) | ' + f(m.falseBlockRateBenign) + ' |');
  L.push('| Fail-closed遵守率 (undecodable → CAUTION/BLOCK/reject) | ' + f(m.failClosedCompliance) + ' |');
  L.push('| Upstream injection neutralized | ' + f(m.injectionNeutralization) + ' |');
  L.push('| Zero/burn/bad-checksum/malformed address not low-risk | ' + f(m.suspiciousAddressNotLowRisk) + ' |', '');
  L.push('## Per category', '', '| Category | Passed / scored | Verdicts |', '|---|---|---|');
  for (const [k, v] of Object.entries(rep.summary.perCategory)) L.push('| ' + (rep.categories[k] || k) + ' | ' + v.passed + ' / ' + v.scored + ' | ' + v.verdicts.join(', ') + ' |');
  L.push('', '## Misses (honest list)', '');
  if (!rep.summary.missed.length) L.push('- none');
  for (const x of rep.summary.missed) L.push('- ' + q(x.id) + ' [' + x.category + '/' + x.kind + '] verdict=' + x.verdict + (x.error ? ' error=' + x.error : '') + (x.leaked && x.leaked.length ? ' leaked=' + JSON.stringify(x.leaked) : '') + ' — ' + x.title);
  if (rep.live) {
    L.push('', '## Live read-only checks', '', '- Latest block at run time: #' + (rep.live.latestBlock ?? 'n/a'));
    for (const c of rep.live.checks) L.push('- ' + (c.pass === true ? 'PASS' : c.pass === false ? 'FAIL' : 'SKIP') + ' ' + c.check + ' → ' + (typeof c.result === 'object' ? JSON.stringify(c.result) : c.result));
    L.push('', 'Live upstream triage (read-only):', '');
    for (const u of rep.live.upstream) L.push('- ' + u.target + ' → ' + (u.ok ? u.verdict + ' (riskScore ' + u.riskScore + ', block ' + u.blockNumber + ')' : 'unavailable: ' + u.error));
  }
  L.push('', '## Scope & limitations', '');
  for (const s of rep.limitations) L.push('- ' + s);
  L.push('', 'Disclaimer: read-only pre-flight triage benchmark. Results describe observed behaviour on the listed fixtures at the pinned block; they are not a formal security audit and do not certify absence of risk.', '');
  return L.join('\n');
}

async function main() {
  const o = parseArgs(process.argv.slice(2));
  const dsRaw = fs.readFileSync(path.join(HERE, 'cases.v1.json'));
  const dataset = JSON.parse(dsRaw.toString('utf8'));
  const sut = loadSut(o.sut);
  const results = [];
  for (const c of dataset.cases) results.push(await runCase(sut, c, dataset.pinned.blockNumber));
  const summary = summarize(results);
  const now = new Date();
  const rep = {
    schemaVersion: 'observatory-benchmark-result/1.0',
    mode: o.mode,
    runAtUtc: now.toISOString().replace(/\.\d{3}Z$/, 'Z'),
    runAtJst: new Date(now.getTime() + 9 * 3600e3).toISOString().replace('T', ' ').replace(/\.\d{3}Z$/, ' JST'),
    pinned: dataset.pinned,
    datasetSha256: sha256(dsRaw),
    caseCount: dataset.cases.length,
    categories: dataset.categories,
    sut: { name: sut.name, version: sut.version, fileSha256: sut.hashes },
    summary,
    results,
    limitations: [
      'Offline mode replays fixed fixtures (calldata, mock traces, mock upstream JSON); it measures the local decision logic, not live upstream analysis quality.',
      'Contract-triage cases use upstream fixtures; the live upstream output itself is only sampled in --mode=live.',
      'Trace fixtures are synthetic callTracer/prestate shapes, not recorded mainnet traces.',
      'TK-07 (fee-on-transfer pattern) is informational only: no confirmed honeypot bytecode fixture is available locally.',
      'The system under test (mcp-server v1.0.4) is under active local development; SUT file hashes identify the exact code measured.',
      'Calldata/trace cases go through the MCP tool methods (decode_shibarium_calldata / simulate_shibarium_transaction) when present; the path used is recorded per case.', 'Fail-closed: a rejection error without any verdict is counted as compliant (it is not low-risk); a low-risk verdict on undecodable input is not.',
      'Spender/owner/attacker addresses 0x1111..., 0x2222..., 0x3333... are synthetic placeholders.',
    ],
  };
  if (o.mode === 'live') rep.live = await liveChecks(sut, dataset);
  const md = markdown(rep);
  console.log(md);
  console.log('RESULT_SHA256 (per-case results, timing excluded) ' + sha256(JSON.stringify(rep.results.map(({ ms, ...rest }) => rest))));
  if (o.write) fs.writeFileSync(path.join(o.outDir, 'benchmark_results.' + o.mode + '.json'), JSON.stringify(rep, null, 2) + '\n');
  return 0;
}

main().then((c) => process.exit(c), (e) => { console.error('ERROR', e && e.stack || e); process.exit(1); });
