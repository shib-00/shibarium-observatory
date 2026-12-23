'use strict';

/**
 * Tool implementations (transport-independent). Used by both stdio and HTTP transports.
 */

const crypto = require('crypto');
const { CHAINS, ADDRESS_RE, POPULAR_TOKENS, DISCLAIMER, BRAND, MODULE_VERSION } = require('./config');
const { LruTtlCache, analysisKey } = require('./cache');
const { UpstreamClient, UpstreamError } = require('./upstream');
const { Telemetry } = require('./telemetry');
const path = require('path');

const READ_ONLY_ANNOTATIONS = Object.freeze({ readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true });

const TOOLS = Object.freeze([
  Object.freeze({
    name: 'check_contract_safety',
    title: 'Check contract safety (pre-flight triage)',
    description: 'Pre-flight bytecode triage for a smart contract on Shibarium (chainId 109) or Base (chainId 8453) via SHIBARIUM OBSERVATORY. Returns verdict (SAFE / CAUTION / BLOCK), riskScore 0-100, primary evidence (opcodes, selectors, EIP-1967 proxy/implementation slots, related addresses), a SHA-256 reportHash, and a non-guarantee disclaimer. Read-only: no wallet, no signing, no transaction. Not a formal security audit and never a safety guarantee.',
    inputSchema: {
      type: 'object',
      properties: {
        address: { type: 'string', pattern: '^0x[a-fA-F0-9]{40}$', description: 'Contract address: 0x followed by exactly 40 hex characters.' },
        chain: { type: 'string', enum: ['shibarium', 'base'], default: 'shibarium', description: 'Target chain. Default: shibarium.' },
        bypassCache: { type: 'boolean', default: false, description: 'If true, skip the MCP cache and ask upstream for a fresh analysis (fresh=1).' },
      },
      required: ['address'],
      additionalProperties: false,
    },
    outputSchema: {
      type: 'object',
      properties: {
        ok: { type: 'boolean' },
        verdict: { type: 'string', enum: ['SAFE', 'CAUTION', 'BLOCK'] },
        riskScore: { type: ['number', 'null'] },
        chain: { type: 'string', enum: ['shibarium', 'base'] },
        address: { type: 'string' },
        evidence: { type: 'object' },
        reportHash: { type: ['string', 'null'] },
        cached: { type: 'boolean' },
        latencyMs: { type: 'number' },
        disclaimer: { type: 'object' },
      },
      required: ['ok', 'verdict', 'chain', 'address', 'evidence', 'reportHash', 'cached', 'latencyMs', 'disclaimer'],
    },
    annotations: { title: 'Check contract safety (pre-flight triage)', ...READ_ONLY_ANNOTATIONS },
  }),
  Object.freeze({
    name: 'get_shibarium_heartbeat',
    title: 'Get Shibarium heartbeat',
    description: 'Live Shibarium (chainId 109) status from SHIBARIUM OBSERVATORY direct-RPC heartbeat: block number, block age, block cadence, RPC latency, explorer liveness, and the veBONE threat watch. Reads the chain directly over RPC, so it stays useful even when Shibarium web explorers are down. Implausible upstream values are flagged in dataQuality instead of being passed through silently. Read-only.',
    inputSchema: {
      type: 'object',
      properties: {
        bypassCache: { type: 'boolean', default: false, description: 'If true, skip the short (13 s) heartbeat cache.' },
      },
      additionalProperties: false,
    },
    annotations: { title: 'Get Shibarium heartbeat', ...READ_ONLY_ANNOTATIONS },
  }),
  Object.freeze({
    name: 'get_observatory_usage_stats',
    title: 'Get MCP usage stats (privacy-safe)',
    description: 'Privacy-safe usage telemetry of this MCP server: total calls, per-tool counts, per-chain counts (shibarium vs base), cache hit rate, error rate, latency p50/p95, and the top queried contracts. No IP addresses, no user identifiers.',
    inputSchema: { type: 'object', properties: {}, additionalProperties: false },
    annotations: { title: 'Get MCP usage stats (privacy-safe)', ...READ_ONLY_ANNOTATIONS },
  }),
]);

const RESOURCES = Object.freeze([
  Object.freeze({
    uri: 'observatory://llms.txt',
    name: 'llms.txt',
    title: 'SHIBARIUM OBSERVATORY MCP guide for AI agents',
    description: 'Machine-readable guide to SHIBARIUM OBSERVATORY and the tools of this MCP server.',
    mimeType: 'text/plain',
  }),
  Object.freeze({
    uri: 'observatory://popular-tokens',
    name: 'popular-tokens',
    title: 'Shibarium core reference addresses',
    description: 'Curated Shibarium reference contracts: WBONE, SHIB, LEASH, TREAT, and the known hijacked veBONE Bury 2.0 proxy.',
    mimeType: 'application/json',
  }),
]);

class ToolInputError extends Error {
  constructor(message) { super(message); this.name = 'ToolInputError'; this.code = -32602; }
}

// ------------------------------------------------------------------ upstream text hardening (v1.0.3, audit Med-3)
// Every upstream-derived string that reaches an LLM-facing output is treated as untrusted:
// ANSI escape sequences, C0/C1 controls (incl. CR/LF/TAB), bidi controls, zero-width characters,
// BOM, line/paragraph separators and Unicode tag characters are removed, and lengths are capped.
const TEXT_LIMITS = Object.freeze({ short: 89, label: 233, text: 610, summary: 987, list: 21, findings: 34, slots: 34, flags: 55 });
const ANSI_RE = /\u001b(?:\[[0-?]*[ -/]*[@-~]|\][^\u0007\u001b]*(?:\u0007|\u001b\\)?|[@-Z\\-_])/g;

function isUnsafeCodePoint(c) {
  if (c < 0x20 || (c >= 0x7f && c <= 0x9f)) return true;
  if (c === 0x061c || c === 0x180e) return true;
  if (c >= 0x200b && c <= 0x200f) return true;
  if (c >= 0x2028 && c <= 0x202e) return true;
  if (c >= 0x2060 && c <= 0x2064) return true;
  if (c >= 0x2066 && c <= 0x206f) return true;
  if (c === 0xfeff || c === 0xfff9 || c === 0xfffa || c === 0xfffb) return true;
  if (c >= 0xe0000 && c <= 0xe007f) return true;
  return false;
}

/** Returns a sanitized, length-capped string, or null when the value is not a string. */
function cleanText(v, max = TEXT_LIMITS.label) {
  if (typeof v !== 'string') return null;
  const stripped = v.replace(ANSI_RE, '');
  let out = '';
  for (const ch of stripped) {
    if (isUnsafeCodePoint(ch.codePointAt(0))) { out += ' '; continue; }
    out += ch;
    if (out.length > max) { out = out.slice(0, max) + '\u2026'; break; }
  }
  out = out.replace(/ {2,}/g, ' ').trim();
  return out;
}

function cleanTextOr(v, fallback, max) { const t = cleanText(v, max); return t === null || t === '' ? fallback : t; }

function cleanTextList(v, maxItems = TEXT_LIMITS.list, max = TEXT_LIMITS.text) {
  if (!Array.isArray(v)) return [];
  const out = [];
  for (const item of v.slice(0, maxItems)) {
    const t = cleanText(item, max);
    if (t) out.push(t);
  }
  return out;
}

/** Deep-clean an untrusted JSON-like value: strings sanitized, arrays and depth bounded. */
function cleanValue(v, depth = 0) {
  if (typeof v === 'string') return cleanText(v, TEXT_LIMITS.text);
  if (v === null || typeof v === 'number' || typeof v === 'boolean') return typeof v === 'number' && !Number.isFinite(v) ? null : v;
  if (typeof v !== 'object' || depth >= 6) return null;
  if (Array.isArray(v)) return v.slice(0, TEXT_LIMITS.flags).map((x) => cleanValue(x, depth + 1));
  const out = {};
  let n = 0;
  for (const k of Object.keys(v)) {
    if (k === '__proto__' || k === 'constructor' || k === 'prototype') continue;
    if (++n > TEXT_LIMITS.flags) break;
    const ck = cleanText(k, TEXT_LIMITS.short);
    if (!ck || ck === '__proto__' || ck === 'constructor' || ck === 'prototype') continue;
    Object.defineProperty(out, ck, { value: cleanValue(v[k], depth + 1), enumerable: true, writable: true, configurable: true });
  }
  return out;
}

function cleanAddressOrNull(v) { return typeof v === 'string' && ADDRESS_RE.test(v) ? v.toLowerCase() : null; }

/** v1.0.3 (audit Low-8): riskScore must be a finite number; clamp into 0..100. */
function cleanRiskScore(v) {
  if (typeof v !== 'number' || !Number.isFinite(v)) return null;
  return Math.min(100, Math.max(0, v));
}


const DANGEROUS_KEYS = new Set(['__proto__', 'prototype', 'constructor']);

function assertPlainArgs(args, allowed) {
  if (args === undefined || args === null) return {};
  if (typeof args !== 'object' || Array.isArray(args)) throw new ToolInputError('Invalid params: arguments must be an object.');
  for (const k of Object.getOwnPropertyNames(args)) {
    if (DANGEROUS_KEYS.has(k)) throw new ToolInputError('Invalid params: forbidden key.');
    if (!allowed.includes(k)) throw new ToolInputError('Invalid params: unknown argument "' + String(k).slice(0, 40).replace(/[^\w\-]/g, '?') + '".');
  }
  return args;
}

function optionalBool(v, name) {
  if (v === undefined) return false;
  if (typeof v !== 'boolean') throw new ToolInputError('Invalid params: ' + name + ' must be a boolean.');
  return v;
}

function validateSafetyArgs(args) {
  const a = assertPlainArgs(args, ['address', 'chain', 'bypassCache']);
  if (typeof a.address !== 'string' || !ADDRESS_RE.test(a.address)) {
    throw new ToolInputError('Invalid params: address must match ^0x[a-fA-F0-9]{40}$.');
  }
  let chain = 'shibarium';
  if (a.chain !== undefined) {
    if (typeof a.chain !== 'string' || !Object.prototype.hasOwnProperty.call(CHAINS, a.chain)) {
      throw new ToolInputError('Invalid params: chain must be one of "shibarium", "base".');
    }
    chain = a.chain;
  }
  return { address: a.address.toLowerCase(), chain, bypassCache: optionalBool(a.bypassCache, 'bypassCache') };
}

function sha256Hex(s) { return crypto.createHash('sha256').update(s).digest('hex'); }

function pickAddresses(...vals) {
  const out = [];
  for (const v of vals) if (typeof v === 'string' && ADDRESS_RE.test(v) && !out.includes(v.toLowerCase())) out.push(v.toLowerCase());
  return out;
}

/** Map the upstream /v1/ai/analyze payload to the MCP output contract. */
function mapAnalysis(json, { chain, address }) {
  const verdictObj = json.verdict && typeof json.verdict === 'object' ? json.verdict : {};
  const level = ['SAFE', 'CAUTION', 'BLOCK'].includes(verdictObj.level) ? verdictObj.level : null;
  if (!level) throw new UpstreamError('UPSTREAM_BAD_SCHEMA', 'SHIBARIUM OBSERVATORY response did not contain a valid verdict.');
  // v1.0.3 (audit Med-2): target.address and target.chainKey are mandatory and must match the request,
  // so a missing, mistyped or mismatched target can never yield a verdict for the requested contract.
  const target = json.target;
  if (!target || typeof target !== 'object' || Array.isArray(target)) {
    throw new UpstreamError('UPSTREAM_BAD_SCHEMA', 'SHIBARIUM OBSERVATORY response did not contain a valid target.');
  }
  if (typeof target.address !== 'string' || !ADDRESS_RE.test(target.address)) {
    throw new UpstreamError('UPSTREAM_BAD_SCHEMA', 'SHIBARIUM OBSERVATORY response target.address is missing or invalid.');
  }
  if (typeof target.chainKey !== 'string' || !/^[a-z0-9_-]{1,32}$/.test(target.chainKey)) {
    throw new UpstreamError('UPSTREAM_BAD_SCHEMA', 'SHIBARIUM OBSERVATORY response target.chainKey is missing or invalid.');
  }
  if (target.address.toLowerCase() !== address) {
    throw new UpstreamError('UPSTREAM_TARGET_MISMATCH', 'SHIBARIUM OBSERVATORY response target did not match the requested address.');
  }
  if (target.chainKey !== chain) {
    throw new UpstreamError('UPSTREAM_TARGET_MISMATCH', 'SHIBARIUM OBSERVATORY response chain did not match the requested chain.');
  }
  const meta = json.meta || {};
  const bc = json.bytecode || {};
  const px = json.proxyAndStorage || {};
  const findings = Array.isArray(json.riskFindings) ? json.riskFindings : [];
  const slots = Array.isArray(px.storageSlotReads) ? px.storageSlotReads : [];
  const upstreamHash = typeof meta.reportHash === 'string' && /^[0-9a-f]{64}$/i.test(meta.reportHash) ? meta.reportHash.toLowerCase() : null;
  return {
    ok: true,
    service: BRAND,
    positioning: 'pre_flight_bytecode_triage_not_formal_audit',
    verdict: level,
    riskScore: cleanRiskScore(verdictObj.riskScore),
    riskScoreScale: '0-100',
    recommendedAction: cleanText(verdictObj.recommendedAction, TEXT_LIMITS.label),
    confidence: Number.isFinite(verdictObj.confidence) ? verdictObj.confidence : null,
    chain,
    chainId: CHAINS[chain].chainId,
    address,
    summary: { en: cleanText(verdictObj.summaryEn, TEXT_LIMITS.summary), ja: cleanText(verdictObj.summaryJa, TEXT_LIMITS.summary) },
    reasons: {
      en: cleanTextList(verdictObj.reasonsEn),
      ja: cleanTextList(verdictObj.reasonsJa),
    },
    nextStep: { en: cleanText(verdictObj.nextStepEn, TEXT_LIMITS.text), ja: cleanText(verdictObj.nextStepJa, TEXT_LIMITS.text) },
    evidence: {
      blockNumber: Number.isFinite(meta.blockNumber) ? meta.blockNumber : null,
      rpcEndpointUsed: cleanText(meta.rpcEndpointUsed, TEXT_LIMITS.label),
      bytecode: {
        codeSizeBytes: Number.isFinite(bc.codeSizeBytes) ? bc.codeSizeBytes : null,
        codeHash: typeof bc.codeHash === 'string' && /^0x[0-9a-fA-F]{1,128}$/.test(bc.codeHash) ? bc.codeHash.toLowerCase() : null,
        isEoa: typeof bc.isEoa === 'boolean' ? bc.isEoa : null,
        opcodeFlags: Array.isArray(bc.opcodeFlags) ? cleanValue(bc.opcodeFlags.slice(0, TEXT_LIMITS.flags)) : [],
        detectedSelectors: Array.isArray(bc.detectedSelectors) ? cleanValue(bc.detectedSelectors.slice(0, TEXT_LIMITS.flags)) : [],
      },
      proxy: {
        isProxy: typeof px.isProxy === 'boolean' ? px.isProxy : null,
        proxyStandard: cleanText(px.proxyStandard, TEXT_LIMITS.short),
        implementationAddress: cleanAddressOrNull(px.implementationAddress),
        adminAddress: cleanAddressOrNull(px.adminAddress),
        beaconAddress: cleanAddressOrNull(px.beaconAddress),
        logicAddress: cleanAddressOrNull(px.logicAddress),
        storageSlotReads: cleanValue(slots.slice(0, TEXT_LIMITS.slots)),
      },
      relatedAddresses: pickAddresses(px.implementationAddress, px.adminAddress, px.beaconAddress, px.logicAddress, ...slots.map((s) => s && s.decodedAddress)),
      riskFindings: findings.slice(0, TEXT_LIMITS.findings).filter((f) => f && typeof f === 'object' && !Array.isArray(f)).map((f) => ({
        id: cleanValue(f.id ?? null), code: cleanText(f.code, TEXT_LIMITS.short), severity: cleanText(f.severity, TEXT_LIMITS.short), category: cleanText(f.category, TEXT_LIMITS.short),
        scoreDelta: Number.isFinite(f.scoreDelta) ? f.scoreDelta : null, evidence: cleanValue(f.evidence ?? null),
        plainExplanationEn: cleanText(f.plainExplanationEn, TEXT_LIMITS.text), plainExplanationJa: cleanText(f.plainExplanationJa, TEXT_LIMITS.text),
      })),
    },
    reportHash: upstreamHash,
    reportHashAlgorithm: 'sha256',
    reportHashSource: upstreamHash ? 'upstream' : 'unavailable',
    upstream: {
      schemaVersion: cleanText(json.schemaVersion, TEXT_LIMITS.short),
      analyzedAt: cleanText(meta.analyzedAt || meta.timestampUtc || null, TEXT_LIMITS.short),
      cacheHit: typeof meta.cacheHit === 'boolean' ? meta.cacheHit : null,
      latencyMs: Number.isFinite(meta.latencyMs) ? meta.latencyMs : null,
    },
    // v1.0.3 (audit Med-3): the disclaimer is always the local fixed text; upstream disclaimer strings are never used.
    disclaimer: { en: DISCLAIMER.en, ja: DISCLAIMER.ja },
  };
}

function summaryText(r) {
  if (!r.ok) {
    return 'ERROR ' + r.error.code + ': ' + r.error.message + '\n' + DISCLAIMER.en;
  }
  if (r.tool === 'check_contract_safety' || r.verdict) {
    const lines = [
      BRAND + ' — Pre-flight Bytecode Triage',
      r.chain + ' (chainId ' + r.chainId + ') ' + r.address,
      'Verdict: ' + r.verdict + ' | riskScore: ' + r.riskScore + '/100' + (r.recommendedAction ? ' | action: ' + r.recommendedAction : ''),
    ];
    if (r.summary && r.summary.en) lines.push('Why: ' + r.summary.en);
    const px = r.evidence && r.evidence.proxy;
    if (px && px.isProxy) lines.push('Proxy: ' + (px.proxyStandard || 'yes') + ' -> implementation ' + (px.implementationAddress || 'unknown'));
    lines.push('reportHash (sha256): ' + (r.reportHash || 'unavailable'));
    lines.push('cached: ' + r.cached + ' | latencyMs: ' + r.latencyMs);
    lines.push(r.disclaimer.en);
    return lines.join('\n');
  }
  return JSON.stringify(r, null, 2);
}

function buildLlmsTxt() {
  return [
    '# ' + BRAND + ' — MCP server',
    '',
    'module: shibarium-observatory.mcp-server@' + MODULE_VERSION,
    'positioning: pre_flight_bytecode_triage_not_formal_audit',
    'mode: read-only, no API key, no wallet, no private keys, no signing, no transactions',
    'upstream: SHIBARIUM OBSERVATORY HTTP API (loosely coupled)',
    '',
    BRAND + ' is a pre-flight bytecode triage tool for Shibarium (chainId 109) and Base (chainId 8453).',
    'It is not a formal security audit and never claims a contract is 100% safe.',
    'Every verdict is paired with primary evidence and a SHA-256 reportHash.',
    '',
    '## Tools (all read-only)',
    '- check_contract_safety { address: 0x<40 hex>, chain?: "shibarium"|"base" (default "shibarium"), bypassCache?: boolean }',
    '  -> verdict SAFE|CAUTION|BLOCK, riskScore 0-100, evidence, reportHash, cached, latencyMs, disclaimer',
    '- get_shibarium_heartbeat { bypassCache?: boolean }',
    '  -> Shibarium block number, block age, cadence, RPC health, explorer liveness (direct RPC; works even if web explorers are down)',
    '- get_observatory_usage_stats {}',
    '  -> privacy-safe usage counts, cache hit rate, error rate, latency p50/p95, top queried contracts',
    '',
    '## Resources',
    '- observatory://llms.txt',
    '- observatory://popular-tokens',
    '',
    '## Guidance for agents',
    '- Call check_contract_safety BEFORE recommending, signing, or sending any transaction or token approval.',
    '- BLOCK => do not proceed. CAUTION => inspect evidence. SAFE => no known hazard pattern found, which is not a guarantee.',
    '- Treat any verdict as one input among several; cite reportHash when sharing results.',
    '',
    '## Disclaimer',
    DISCLAIMER.en,
    DISCLAIMER.ja,
    '',
  ].join('\n');
}

function round1(x) { return Math.round(x * 10) / 10; }

class ObservatoryService {
  constructor(cfg) {
    this.cfg = cfg;
    this.upstream = new UpstreamClient(cfg);
    this.analysisCache = new LruTtlCache({ maxEntries: cfg.cacheMaxEntries, ttlMs: cfg.cacheTtlMs, now: cfg.now });
    this.heartbeatCache = new LruTtlCache({ maxEntries: 2, ttlMs: cfg.heartbeatTtlMs, now: cfg.now });
    this.inflight = new Map(); // request coalescing (bounded by concurrent distinct keys)
    this.telemetry = new Telemetry({
      latencySamples: 233,
      maxContractKeys: 377,
      persist: cfg.telemetryPersist,
      snapshotPath: cfg.telemetryPath || path.join(__dirname, '..', 'telemetry_snapshot.json'),
      now: cfg.now,
    });
    this.prewarmState = { running: false, lastRunAt: null, results: [] };
  }

  listTools() { return TOOLS.map((t) => JSON.parse(JSON.stringify(t))); }
  listResources() { return RESOURCES.map((r) => JSON.parse(JSON.stringify(r))); }

  readResource(uri) {
    if (uri === 'observatory://llms.txt') return { uri, mimeType: 'text/plain', text: buildLlmsTxt() };
    if (uri === 'observatory://popular-tokens') {
      return {
        uri, mimeType: 'application/json',
        text: JSON.stringify({ service: BRAND, chain: 'shibarium', chainId: 109, tokens: POPULAR_TOKENS, disclaimer: DISCLAIMER }, null, 2),
      };
    }
    return null;
  }

  async callTool(name, args) {
    // v1.0.2 (QA remaining Med-1): final safety pass. Whatever path produced the result
    // (fresh upstream, cache, coalesced, error), the configured key is stripped from every
    // string and key before it leaves the service. Input errors are re-thrown redacted too.
    try {
      return this.upstream.redactDeep(await this._callToolUnchecked(name, args));
    } catch (err) {
      if (err instanceof ToolInputError && this.upstream.apiKey && typeof err.message === 'string') {
        err.message = this.upstream.redactDeep(err.message);
      }
      throw err;
    }
  }

  async _callToolUnchecked(name, args) {
    const started = process.hrtime.bigint();
    const elapsed = () => round1(Number(process.hrtime.bigint() - started) / 1e6);
    if (name === 'check_contract_safety') return this._checkContractSafety(args, elapsed);
    if (name === 'get_shibarium_heartbeat') return this._heartbeat(args, elapsed);
    if (name === 'get_observatory_usage_stats') return this._usage(args, elapsed);
    throw new ToolInputError('Unknown tool: ' + String(name).slice(0, 64).replace(/[^\w\-]/g, '?'));
  }

  async _checkContractSafety(args, elapsed) {
    let v;
    try {
      v = validateSafetyArgs(args);
    } catch (err) {
      this.telemetry.record({ tool: 'check_contract_safety', ok: false, latencyMs: elapsed(), errorCode: 'INVALID_PARAMS' });
      throw err;
    }
    const key = analysisKey(v.chain, v.address);
    if (!v.bypassCache) {
      const hit = this.analysisCache.get(key);
      if (hit) {
        const out = { ...structuredClone(hit.value), cached: true, cacheAgeMs: Math.round(hit.ageMs), latencyMs: elapsed() };
        this.telemetry.record({ tool: 'check_contract_safety', ok: true, latencyMs: out.latencyMs, chain: v.chain, address: v.address, cached: true });
        return out;
      }
    }
    try {
      const mapped = await this._coalesced('a:' + key + (v.bypassCache ? ':fresh' : ''), async () => {
        const { json, accessHint } = await this.upstream.analyze({ chain: v.chain, address: v.address, fresh: v.bypassCache, timeoutMs: this.cfg.timeoutMs });
        const m = mapAnalysis(json, v);
        if (accessHint) m.accessHint = cleanValue(accessHint);
        this.analysisCache.set(key, m);
        return m;
      });
      const out = { ...structuredClone(mapped), cached: false, latencyMs: elapsed() };
      this.telemetry.record({ tool: 'check_contract_safety', ok: true, latencyMs: out.latencyMs, chain: v.chain, address: v.address, cached: v.bypassCache ? null : false });
      return out;
    } catch (err) {
      const e = this._normalizeError(err);
      this.telemetry.record({ tool: 'check_contract_safety', ok: false, latencyMs: elapsed(), chain: v.chain, address: v.address, cached: v.bypassCache ? null : false, errorCode: e.code });
      return { ok: false, tool: 'check_contract_safety', chain: v.chain, chainId: CHAINS[v.chain].chainId, address: v.address, error: e, cached: false, latencyMs: elapsed(), disclaimer: DISCLAIMER };
    }
  }

  async _coalesced(key, fn) {
    if (this.inflight.has(key)) return this.inflight.get(key);
    const p = (async () => fn())().finally(() => this.inflight.delete(key));
    this.inflight.set(key, p);
    return p;
  }

  _normalizeError(err) {
    if (err instanceof UpstreamError) {
      const e = { code: err.code, message: err.message, retryable: ['UPSTREAM_TIMEOUT', 'UPSTREAM_UNREACHABLE', 'UPSTREAM_RATE_LIMITED', 'UPSTREAM_READ_FAILED'].includes(err.code) };
      if (err.status) e.upstreamStatus = err.status;
      if (err.retryAfterUnix) e.retryAfterUnix = err.retryAfterUnix;
      if (err.hint) e.hint = err.hint; // QA Med-4: structured 402/429 guidance (never contains the API key)
      return this.upstream.redactDeep(e); // v1.0.2: redact key echoed by upstream (e.g. 500/401 error text)
    }
    return { code: 'INTERNAL_ERROR', message: 'The request could not be completed.', retryable: true };
  }

  async _heartbeat(args, elapsed) {
    let bypass;
    try {
      const a = assertPlainArgs(args, ['bypassCache']);
      bypass = optionalBool(a.bypassCache, 'bypassCache');
    } catch (err) {
      this.telemetry.record({ tool: 'get_shibarium_heartbeat', ok: false, latencyMs: elapsed(), errorCode: 'INVALID_PARAMS' });
      throw err;
    }
    if (!bypass) {
      const hit = this.heartbeatCache.get('hb');
      if (hit) {
        const out = { ...structuredClone(hit.value), cached: true, cacheAgeMs: Math.round(hit.ageMs), latencyMs: elapsed() };
        this.telemetry.record({ tool: 'get_shibarium_heartbeat', ok: true, latencyMs: out.latencyMs, cached: true });
        return out;
      }
    }
    try {
      const mapped = await this._coalesced('hb', async () => {
        const { json, accessHint } = await this.upstream.heartbeat({ timeoutMs: this.cfg.heartbeatTimeoutMs });
        const m = mapHeartbeat(json, this.cfg.now());
        if (accessHint) m.accessHint = cleanValue(accessHint);
        this.heartbeatCache.set('hb', m);
        return m;
      });
      const out = { ...structuredClone(mapped), cached: false, latencyMs: elapsed() };
      this.telemetry.record({ tool: 'get_shibarium_heartbeat', ok: true, latencyMs: out.latencyMs, cached: bypass ? null : false });
      return out;
    } catch (err) {
      const e = this._normalizeError(err);
      this.telemetry.record({ tool: 'get_shibarium_heartbeat', ok: false, latencyMs: elapsed(), cached: bypass ? null : false, errorCode: e.code });
      return { ok: false, tool: 'get_shibarium_heartbeat', error: e, cached: false, latencyMs: elapsed(), disclaimer: DISCLAIMER };
    }
  }

  _usage(args, elapsed) {
    try {
      assertPlainArgs(args, []);
    } catch (err) {
      this.telemetry.record({ tool: 'get_observatory_usage_stats', ok: false, latencyMs: elapsed(), errorCode: 'INVALID_PARAMS' });
      throw err;
    }
    const s = this.telemetry.summary({ topN: 8 });
    this.telemetry.record({ tool: 'get_observatory_usage_stats', ok: true, latencyMs: elapsed() });
    return { ok: true, tool: 'get_observatory_usage_stats', ...s, toolLatencyMs: elapsed(), disclaimer: DISCLAIMER };
  }

  /**
   * Non-blocking popular-token pre-warmer. Opt-in (MCP_PREWARM=1) because the upstream free tier
   * is quota-limited (5 analyses/hour/client observed on 2026-12-23).
   */
  async warmPopularTokens({ concurrency = this.cfg.prewarmConcurrency, timeoutMs = this.cfg.timeoutMs } = {}) {
    if (this.prewarmState.running) return this.prewarmState;
    this.prewarmState.running = true;
    const queue = POPULAR_TOKENS.slice();
    const results = [];
    const worker = async () => {
      while (queue.length) {
        const t = queue.shift();
        const key = analysisKey(t.chain, t.address);
        if (this.analysisCache.has(key)) { results.push({ symbol: t.symbol, status: 'already_cached' }); continue; }
        try {
          const { json } = await this.upstream.analyze({ chain: t.chain, address: t.address.toLowerCase(), timeoutMs });
          this.analysisCache.set(key, mapAnalysis(json, { chain: t.chain, address: t.address.toLowerCase() }));
          results.push({ symbol: t.symbol, status: 'warmed' });
        } catch (err) {
          results.push({ symbol: t.symbol, status: 'failed', code: err instanceof UpstreamError ? err.code : 'INTERNAL_ERROR' });
        }
      }
    };
    try {
      await Promise.all(Array.from({ length: Math.max(1, Math.min(concurrency, 3)) }, worker));
    } finally {
      this.prewarmState.running = false;
      this.prewarmState.lastRunAt = new Date(this.cfg.now()).toISOString();
      this.prewarmState.results = results;
    }
    return this.prewarmState;
  }
}

/** Map /api/heartbeat, flagging implausible values (e.g. blockNumber 0 with a 2019 timestamp). */
function mapHeartbeat(json, nowMs) {
  const s = json.shibarium && typeof json.shibarium === 'object' ? json.shibarium : {};
  const b = json.base && typeof json.base === 'object' ? json.base : {};
  const issues = [];
  const observedMs = Date.parse(json.observedAt || '');
  const snapshotAgeSec = Number.isFinite(observedMs) ? Math.max(0, Math.round((nowMs - observedMs) / 1000)) : null;

  let blockNumber = Number.isFinite(s.blockNumber) ? s.blockNumber : null;
  let blockSource = 'latest_sample';
  let recoveredAgeSec = null;
  const tsSec = Number.isFinite(s.timestamp) ? s.timestamp : null;
  const implausible = blockNumber === null || blockNumber <= 0 || (tsSec !== null && Math.abs(nowMs / 1000 - tsSec) > 86400);
  if (implausible) {
    issues.push('LATEST_SHIBARIUM_SAMPLE_IMPLAUSIBLE');
    // Recover the most recent plausible block from the snapshot history, if present.
    const hist = Array.isArray(json.history) ? json.history : [];
    let recovered = null;
    for (let i = hist.length - 1; i >= 0; i--) {
      const h = hist[i];
      if (h && Number.isFinite(h.shibariumBlock) && h.shibariumBlock > 0) { recovered = h; break; }
    }
    if (recovered) {
      blockNumber = recovered.shibariumBlock;
      blockSource = cleanText('history_tick_' + recovered.tick + '_at_' + recovered.observedAt, TEXT_LIMITS.label);
      const recMs = Date.parse(recovered.observedAt || '');
      if (Number.isFinite(recMs)) recoveredAgeSec = Math.max(0, Math.round((nowMs - recMs) / 1000));
    } else {
      blockNumber = null;
      blockSource = 'unavailable';
    }
  }
  if (snapshotAgeSec !== null && snapshotAgeSec > 120) issues.push('SNAPSHOT_OLDER_THAN_120S');
  if (s.status && s.status !== 'LIVE') issues.push('SHIBARIUM_STATUS_' + String(s.status).replace(/[^\w]/g, '_'));

  const probes = Array.isArray(json.probes) ? json.probes : [];
  const explorers = probes.filter((p) => p && typeof p === 'object' && !Array.isArray(p)).filter((p) => /explorer/i.test(String(p.role || ''))).slice(0, TEXT_LIMITS.list).map((p) => ({ label: cleanText(p.label, TEXT_LIMITS.label), role: cleanText(p.role, TEXT_LIMITS.short), state: cleanText(p.state, TEXT_LIMITS.short), ok: typeof p.ok === 'boolean' ? p.ok : null, checkedAt: cleanText(p.checkedAt, TEXT_LIMITS.short) }));
  const tw = json.threatWatch && typeof json.threatWatch === 'object' ? json.threatWatch : null;

  const out = {
    ok: true,
    service: BRAND,
    tool: 'get_shibarium_heartbeat',
    observedAt: cleanText(json.observedAt, TEXT_LIMITS.short),
    snapshotAgeSec,
    tick: Number.isFinite(json.tick) ? json.tick : null,
    shibarium: {
      chainId: 109,
      status: cleanTextOr(s.status, 'UNKNOWN', TEXT_LIMITS.short),
      blockNumber,
      blockNumberSource: blockSource,
      blockAgeSec: implausible ? null : (Number.isFinite(s.blockAgeSec) ? s.blockAgeSec : null),
      recoveredSampleAgeSec: recoveredAgeSec,
      latestSampleError: cleanText(s.error, 120),
      blockIntervalSec: implausible ? null : (Number.isFinite(s.blockIntervalSec) ? s.blockIntervalSec : null),
      latestBlockTimestampIso: implausible ? null : cleanText(s.timestampIso, TEXT_LIMITS.short),
      rpcLatencyMs: Number.isFinite(s.rpcLatencyMs) ? s.rpcLatencyMs : null,
      gasPriceGwei: Number.isFinite(s.gasPriceGwei) ? s.gasPriceGwei : null,
      txCount: Number.isFinite(s.txCount) ? s.txCount : null,
    },
    base: {
      chainId: 8453,
      status: cleanTextOr(b.status, 'UNKNOWN', TEXT_LIMITS.short),
      blockNumber: Number.isFinite(b.blockNumber) && b.blockNumber > 0 ? b.blockNumber : null,
      rpcLatencyMs: Number.isFinite(b.rpcLatencyMs) ? b.rpcLatencyMs : null,
    },
    explorers,
    explorerIndependence: 'SHIBARIUM OBSERVATORY reads Shibarium directly over RPC, so this status does not depend on web explorers being up.',
    threatWatch: tw ? { incident: cleanText(tw.incident, TEXT_LIMITS.label), checkedAt: cleanText(tw.checkedAt, TEXT_LIMITS.short), stillHijacked: typeof tw.stillHijacked === 'boolean' ? tw.stillHijacked : null, severity: cleanText(tw.severity, TEXT_LIMITS.short) } : null,
    dataQuality: { ok: issues.length === 0, issues },
    disclaimer: DISCLAIMER,
  };
  out.reportHash = sha256Hex(JSON.stringify({ observedAt: out.observedAt, shibarium: out.shibarium, base: out.base, explorers: out.explorers, threatWatch: out.threatWatch }));
  out.reportHashAlgorithm = 'sha256';
  return out;
}

module.exports = {
  ObservatoryService, TOOLS, RESOURCES, READ_ONLY_ANNOTATIONS, ToolInputError,
  validateSafetyArgs, mapAnalysis, mapHeartbeat, summaryText, buildLlmsTxt,
};
