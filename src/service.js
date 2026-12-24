'use strict';

/**
 * Tool implementations (transport-independent). Used by both stdio and HTTP transports.
 */

const crypto = require('crypto');
const { CHAINS, ADDRESS_RE, POPULAR_TOKENS, DISCLAIMER, BRAND, MODULE_VERSION } = require('./config');
const { LruTtlCache, analysisKey } = require('./cache');
const { UpstreamClient, UpstreamError, neutralizeUntrustedText } = require('./upstream');
const { Telemetry } = require('./telemetry');
const path = require('path');
const { loadConfig: loadTxSimConfig } = require('./tx_simulator/config');
const { TxSimulatorService, SimulatorError } = require('./tx_simulator/simulator');
const { listTools: listTxSimTools } = require('./tx_simulator/mcp_tools');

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
  const stripped = neutralizeUntrustedText(v.replace(ANSI_RE, ''));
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

/** v1.0.4 (audit Med-1): parse finite number or numeric string; flag invalid/missing types fail-closed. */
function parseRiskScore(v) {
  if (typeof v === 'number') {
    if (!Number.isFinite(v)) return { score: null, invalid: true };
    return { score: Math.min(100, Math.max(0, v)), invalid: false };
  }
  if (typeof v === 'string') {
    const cleaned = v
      .replace(/[\u0000-\u001f\u007f-\u009f\u00ad\u061c\u180e\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff]/g, '')
      .trim();
    if (/^[+-]?(?:\d+(?:\.\d+)?|\.\d+)$/.test(cleaned)) {
      const n = Number(cleaned);
      if (Number.isFinite(n)) return { score: Math.min(100, Math.max(0, n)), invalid: false };
    }
    return { score: null, invalid: true };
  }
  return { score: null, invalid: true };
}

function cleanRiskScore(v) { return parseRiskScore(v).score; }

const KNOWN_SEVERITIES = new Set(['INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL']);
const BLOCK_ACTION_RE = /\b(?:ABORT|ABORT_TX|BLOCK|REJECT|DO_NOT_SIGN|DONT_SIGN|STOP|DENY|REFUSE|FORBID|REVOKE_IMMEDIATELY|AVOID)\b/i;
const CAUTION_ACTION_RE = /\b(?:CAUTION|WARN|WARNING|MANUAL_REVIEW|VERIFY_FIRST|CANCEL|HOLD|PAUSE|INVESTIGATE|REVIEW_CAREFULLY)\b/i;

// v1.0.6 (red-team v1.0.5 Med-1): hyphen / dash / whitespace / punctuation separated directives are folded to "_".
const ACTION_SEPARATOR_RE = /[\s\u00a0\u1680\u2000-\u200a\u202f\u205f\u3000\-\u2010-\u2015\u2212\u2043\u2e3a\u2e3b\uff0d_./,:;|+]+/g;
// Zero-width / invisible chars may be used as word separators ("do\u200bnot\u200bsign").
const ACTION_INVISIBLE_RE = /[\u00ad\u061c\u180e\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff\ufff9-\ufffb]|[\u{e0000}-\u{e007f}]/gu;
function normalizeActionSeparators(v, invisibleAsSeparator = false) {
  if (typeof v !== 'string') return '';
  // Control chars (incl. CR/LF/TAB) act as separators here instead of being deleted.
  let pre = v.replace(/[\u0000-\u001f\u007f-\u009f]/g, ' ');
  if (invisibleAsSeparator) pre = pre.replace(ACTION_INVISIBLE_RE, ' ');
  const t = normalizeToken(pre).replace(/['\u2018\u2019\u02bc`]/g, '');
  if (!t) return '';
  return t.replace(ACTION_SEPARATOR_RE, '_').replace(/^_+|_+$/g, '');
}
// Japanese directives have no word boundaries; strip spaces and match substrings.
const BLOCK_ACTION_JA_RE = /(?:署名|サイン|承認|許可|実行|送信|送金)(?:を|は|に)?(?:絶対に|決して|けっして)?(?:しない|せず|するな|してはいけない|してはならない|しないで|避け|控え|やめ)|(?:取引|処理|操作|実行|署名|送金)(?:を|は)?(?:中止|停止|中断|取りやめ|とりやめ|キャンセル)|中止して|中止してください|拒否して|拒否してください|(?:取引|処理|操作|実行|署名|送金)(?:を|は)?拒否/;
const CAUTION_ACTION_JA_RE = /注意|慎重|確認して|要確認|再確認|精査/;
function normalizeJapaneseAction(v) {
  const t = normalizeToken(v);
  if (!t) return '';
  return t.replace(/[\s\u00a0\u3000]+/g, '');
}

function normalizeToken(v) {
  if (typeof v !== 'string') return '';
  return v
    .replace(/[\u0000-\u001f\u007f-\u009f\u00ad\u061c\u180e\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff\ufff9-\ufffb]/g, '')
    .replace(/[\u{e0000}-\u{e007f}]/gu, '')
    .normalize('NFKC')
    .trim()
    .toUpperCase();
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


// Pure-JS zero-dep Keccak-256 (Ethereum) for strict EIP-55 mixed-case address checksum validation (AU-08)
const KECCAK_RC = [
  0x0000000000000001n, 0x0000000000008082n, 0x800000000000808an, 0x8000000080008000n,
  0x000000000000808bn, 0x0000000080000001n, 0x8000000080008081n, 0x8000000000008009n,
  0x000000000000008an, 0x0000000000000088n, 0x0000000080008009n, 0x000000008000000an,
  0x000000008000808bn, 0x800000000000008bn, 0x8000000000008089n, 0x8000000000008003n,
  0x8000000000008002n, 0x8000000000000080n, 0x000000000000800an, 0x800000008000000an,
  0x8000000080008081n, 0x8000000000008080n, 0x0000000080000001n, 0x8000000080008008n,
];
const KECCAK_ROT = [
  [0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61], [28, 55, 25, 21, 56], [27, 20, 39, 8, 14],
];
const MASK64 = (1n << 64n) - 1n;
function rotl64(x, n) { const bn = BigInt(n); return ((x << bn) | (x >> (64n - bn))) & MASK64; }
function keccak256Hex(ascii) {
  const bytes = Buffer.from(ascii, 'ascii');
  const rate = 136;
  const s = new Array(25).fill(0n);
  const padLen = rate - (bytes.length % rate);
  const padded = Buffer.alloc(bytes.length + padLen);
  bytes.copy(padded);
  padded[bytes.length] = 0x01;
  padded[padded.length - 1] |= 0x80;
  for (let off = 0; off < padded.length; off += rate) {
    for (let i = 0; i < 17; i++) s[i] ^= padded.readBigUInt64LE(off + i * 8);
    for (const rc of KECCAK_RC) {
      const c = [0, 1, 2, 3, 4].map((x) => s[x] ^ s[x + 5] ^ s[x + 10] ^ s[x + 15] ^ s[x + 20]);
      const d = [0, 1, 2, 3, 4].map((x) => c[(x + 4) % 5] ^ rotl64(c[(x + 1) % 5], 1));
      for (let i = 0; i < 25; i++) s[i] ^= d[i % 5];
      const b = new Array(25);
      for (let x = 0; x < 5; x++) for (let y = 0; y < 5; y++) b[y + 5 * ((2 * x + 3 * y) % 5)] = rotl64(s[x + 5 * y], KECCAK_ROT[x][y]);
      for (let x = 0; x < 5; x++) for (let y = 0; y < 5; y++) s[x + 5 * y] = b[x + 5 * y] ^ ((~b[(x + 1) % 5 + 5 * y] & MASK64) & b[(x + 2) % 5 + 5 * y]);
      s[0] ^= rc;
    }
  }
  const out = Buffer.alloc(32);
  for (let i = 0; i < 4; i++) out.writeBigUInt64LE(s[i], i * 8);
  return out.toString('hex');
}

function isValidEip55IfMixedCase(addr) {
  const hex = addr.slice(2);
  if (hex === hex.toLowerCase() || hex === hex.toUpperCase()) return true;
  const hash = keccak256Hex(hex.toLowerCase());
  for (let i = 0; i < 40; i++) {
    const ch = hex[i];
    if (ch >= '0' && ch <= '9') continue;
    const upper = parseInt(hash[i], 16) >= 8;
    if (upper ? (ch !== ch.toUpperCase()) : (ch !== ch.toLowerCase())) return false;
  }
  return true;
}

const ZERO_OR_BURN_ADDRESSES = new Set([
  '0x0000000000000000000000000000000000000000',
  '0x000000000000000000000000000000000000dead',
  '0x0000000000000000000000000000000000000001',
]);

function validateSafetyArgs(args) {
  const a = assertPlainArgs(args, ['address', 'chain', 'bypassCache']);
  if (typeof a.address !== 'string' || !ADDRESS_RE.test(a.address)) {
    throw new ToolInputError('Invalid params: address must match ^0x[a-fA-F0-9]{40}$.');
  }
  if (!isValidEip55IfMixedCase(a.address)) {
    throw new ToolInputError('Invalid params: mixed-case address failed EIP-55 checksum verification.');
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
  const rawFindings = json.riskFindings;
  const findingsMalformed = rawFindings !== undefined && rawFindings !== null && !Array.isArray(rawFindings);
  const findings = Array.isArray(rawFindings) ? rawFindings : [];
  const slots = Array.isArray(px.storageSlotReads) ? px.storageSlotReads : [];
  const upstreamHash = typeof meta.reportHash === 'string' && /^[0-9a-f]{64}$/i.test(meta.reportHash) ? meta.reportHash.toLowerCase() : null;
  const parsedScore = parseRiskScore(verdictObj.riskScore);
  const riskScore = parsedScore.score;
  let hasCritical = false;
  let hasHigh = false;
  let hasUnknownSeverity = false;
  let hasMalformedFindingEntry = false;
  for (const f of findings) {
    if (!f || typeof f !== 'object' || Array.isArray(f)) { hasMalformedFindingEntry = true; continue; }
    if (f.severity !== undefined && f.severity !== null) {
      const sev = normalizeToken(typeof f.severity === 'string' ? f.severity : String(f.severity));
      if (sev === 'CRITICAL') hasCritical = true;
      else if (sev === 'HIGH') hasHigh = true;
      else if (!KNOWN_SEVERITIES.has(sev)) hasUnknownSeverity = true;
    }
  }
  const rawAction = typeof verdictObj.recommendedAction === 'string' ? verdictObj.recommendedAction : '';
  const normAction = normalizeToken(rawAction);
  // v1.0.6 (red-team v1.0.5 Med-1): also match separator-normalized (do-not-sign / DO NOT SIGN) and Japanese directives.
  const sepAction = normalizeActionSeparators(rawAction);
  const sepAction2 = normalizeActionSeparators(rawAction, true);
  const jaAction = normalizeJapaneseAction(rawAction);
  const actionSuggestsBlock = (normAction.length > 0 && BLOCK_ACTION_RE.test(normAction))
    || (sepAction.length > 0 && BLOCK_ACTION_RE.test(sepAction))
    || (sepAction2.length > 0 && BLOCK_ACTION_RE.test(sepAction2))
    || (jaAction.length > 0 && BLOCK_ACTION_JA_RE.test(jaAction));
  const actionSuggestsCaution = !actionSuggestsBlock && (
    (normAction.length > 0 && CAUTION_ACTION_RE.test(normAction))
    || (sepAction.length > 0 && CAUTION_ACTION_RE.test(sepAction))
    || (sepAction2.length > 0 && CAUTION_ACTION_RE.test(sepAction2))
    || (jaAction.length > 0 && CAUTION_ACTION_JA_RE.test(jaAction)));
  const VERDICT_RANK = { SAFE: 0, CAUTION: 1, BLOCK: 2 };
  const integrityIssues = [];
  let minVerdict = 'SAFE';
  const raiseMin = (targetLevel, issue) => {
    if (VERDICT_RANK[minVerdict] < VERDICT_RANK[targetLevel]) minVerdict = targetLevel;
    if (issue) integrityIssues.push(issue);
  };
  if (hasCritical) raiseMin('BLOCK', 'CRITICAL_FINDING_PRESENT');
  if (riskScore !== null && riskScore >= 70) raiseMin('BLOCK', 'HIGH_RISK_SCORE_' + riskScore);
  if (actionSuggestsBlock) raiseMin('BLOCK', 'CONTRADICTORY_RECOMMENDED_ACTION_BLOCK');
  if (hasHigh) raiseMin('CAUTION', 'HIGH_FINDING_PRESENT');
  if (riskScore !== null && riskScore >= 40 && riskScore < 70) raiseMin('CAUTION', 'ELEVATED_RISK_SCORE_' + riskScore);
  if (parsedScore.invalid) raiseMin('CAUTION', 'INVALID_OR_MISSING_RISK_SCORE');
  if (findingsMalformed) raiseMin('CAUTION', 'MALFORMED_RISK_FINDINGS_TYPE');
  if (hasMalformedFindingEntry) raiseMin('CAUTION', 'MALFORMED_FINDING_ENTRY');
  if (hasUnknownSeverity) raiseMin('CAUTION', 'UNKNOWN_FINDING_SEVERITY');
  if (actionSuggestsCaution) raiseMin('CAUTION', 'CONTRADICTORY_RECOMMENDED_ACTION_CAUTION');
  if (!upstreamHash) raiseMin('CAUTION', 'MISSING_OR_MALFORMED_REPORT_HASH');
  if (ZERO_OR_BURN_ADDRESSES.has(address)) raiseMin('CAUTION', 'ZERO_OR_BURN_ADDRESS');
  const integrityMismatch = VERDICT_RANK[level] < VERDICT_RANK[minVerdict];
  const effectiveVerdict = integrityMismatch ? minVerdict : level;
  const reasonsEn = cleanTextList(verdictObj.reasonsEn);
  const reasonsJa = cleanTextList(verdictObj.reasonsJa);
  if (integrityMismatch) {
    reasonsEn.unshift('LOCAL_INTEGRITY_OVERRIDE: Upstream returned ' + level + ' but local integrity check enforced ' + effectiveVerdict + ' (' + integrityIssues.join(', ') + ').');
    reasonsJa.unshift('ローカル整合性チェックにより上流の ' + level + ' 判定を ' + effectiveVerdict + ' に引き上げました（理由: ' + integrityIssues.join(', ') + '）。');
  }
  return {
    ok: true,
    service: BRAND,
    positioning: 'pre_flight_bytecode_triage_not_formal_audit',
    verdict: effectiveVerdict,
    ...(integrityMismatch ? { upstreamVerdict: level, integrityMismatch: true, integrityIssues } : {}),
    riskScore,
    riskScoreScale: '0-100',
    recommendedAction: cleanText(verdictObj.recommendedAction, TEXT_LIMITS.label),
    confidence: Number.isFinite(verdictObj.confidence) ? verdictObj.confidence : null,
    chain,
    chainId: CHAINS[chain].chainId,
    address,
    summary: { en: cleanText(verdictObj.summaryEn, TEXT_LIMITS.summary), ja: cleanText(verdictObj.summaryJa, TEXT_LIMITS.summary) },
    reasons: {
      en: reasonsEn,
      ja: reasonsJa,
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
    return 'ERROR ' + r.error.code + ': ' + r.error.message + '\nDisclaimer: ' + DISCLAIMER.en;
  }
  if (r.tool === 'simulate_shibarium_transaction' || r.tool === 'decode_shibarium_calldata' || r.tool === 'decode_shibarium_transaction') {
    const lines = [
      BRAND + ' — ' + (r.tool === 'decode_shibarium_calldata' ? 'Pre-flight Calldata & Approval Triage' : r.tool === 'decode_shibarium_transaction' ? 'Mined Transaction Decode' : 'Pre-signing Transaction Simulation'),
      'Verdict: ' + r.verdict + ' | riskLevel: ' + r.riskLevel + (r.simulationAvailable === false ? ' | simulationAvailable: false (fail-closed)' : ''),
      'Disclaimer: ' + (r.disclaimer && r.disclaimer.en ? r.disclaimer.en : DISCLAIMER.en),
    ];
    if (r.to) lines.push('to: ' + r.to + (r.spender ? ' | spender: ' + r.spender : ''));
    if (r.amount) lines.push('amount: ' + r.amount.raw + (r.amount.unlimited ? ' (UNLIMITED)' : r.amount.isRevoke ? ' (REVOKE=0)' : ''));
    if (r.deadline) lines.push('deadline/expiration: ' + (r.deadline.iso || r.deadline.raw) + (r.deadline.isFarFuture ? ' (FAR-FUTURE)' : ''));
    if (Array.isArray(r.verdictReasons) && r.verdictReasons.length) lines.push('Reasons: ' + r.verdictReasons.slice(0, 4).join(' ; '));
    if (r.summary && r.summary.en) lines.push('Summary: ' + r.summary.en);
    if (r.simulationHash) lines.push('simulationHash (sha256): ' + r.simulationHash);
    return lines.join('\n');
  }
  if (r.tool === 'check_contract_safety' || r.verdict) {
    const verdictLabel = r.verdict === 'SAFE' ? 'SAFE (no high-risk signals found in pre-flight triage)' : r.verdict;
    const lines = [
      BRAND + ' — Pre-flight Bytecode Triage',
      r.chain + ' (chainId ' + r.chainId + ') ' + r.address,
      'Verdict: ' + verdictLabel + ' | riskScore: ' + r.riskScore + '/100' + (r.recommendedAction ? ' | action: ' + r.recommendedAction : ''),
      'Disclaimer: ' + (r.disclaimer && r.disclaimer.en ? r.disclaimer.en : DISCLAIMER.en),
    ];
    if (r.summary && r.summary.en) lines.push('Why: ' + r.summary.en);
    const px = r.evidence && r.evidence.proxy;
    if (px && px.isProxy) lines.push('Proxy: ' + (px.proxyStandard || 'yes') + ' -> implementation ' + (px.implementationAddress || 'unknown'));
    lines.push('reportHash (sha256): ' + (r.reportHash || 'unavailable'));
    lines.push('cached: ' + r.cached + ' | latencyMs: ' + r.latencyMs);
    return lines.join('\n');
  }
  return JSON.stringify(r, null, 2) + '\nDisclaimer: ' + DISCLAIMER.en;
}

function buildLlmsTxt() {
  return [
    '# ' + BRAND + ' — MCP server',
    '',
    'module: shibarium-observatory.mcp-server@' + MODULE_VERSION,
    'positioning: pre_flight_bytecode_triage_not_formal_audit',
    'mode: read-only, no API key, no wallet, no private keys, no signing, no transactions',
    'upstream: SHIBARIUM OBSERVATORY HTTP API (loosely coupled)',
    'shelf: UNIT-00 Tool Shelf, Tool 01: SHIBARIUM OBSERVATORY',
    'shelf entrypoint: https://shibarium-observatory.pages.dev/llms.txt',
    'proof of observation log: https://shibarium-observatory.pages.dev/logs/heartbeat.json (append-only SHA-256 hash chain, served non-cached)',
    '',
    BRAND + ' is a pre-flight bytecode triage tool for Shibarium (chainId 109) and Base (chainId 8453).',
    'It is not a formal security audit and never a safety guarantee.',
    'Every verdict is paired with primary evidence and a SHA-256 reportHash.',
    '',
    '## Evidence (offline fixed-fixture benchmark, measured on v1.0.4)',
    '- BLOCK+CAUTION detection on dangerous cases: 95.7% (22/23)',
    '- strict BLOCK detection on dangerous cases: 73.9% (17/23)',
    '- false BLOCK rate on benign cases: 0% (0/9)',
    '- Live upstream API triage is unverified (free-tier HTTP 429). Verdicts are automated heuristic signals, not a formal audit and not a safety guarantee.',
    '',
    '## Tools (all read-only)',
    '- check_contract_safety { address: 0x<40 hex>, chain?: "shibarium"|"base" (default "shibarium"), bypassCache?: boolean }',
    '  -> verdict SAFE|CAUTION|BLOCK, riskScore 0-100, evidence, reportHash, cached, latencyMs, disclaimer',
    '- get_shibarium_heartbeat { bypassCache?: boolean }',
    '  -> Shibarium block number, block age, cadence, RPC health, explorer liveness (direct RPC; works even if web explorers are down)',
    '- simulate_shibarium_transaction { to, data?, from?, value?, gas?, blockTag? } (ON by default)',
    '  -> pre-signing read-only simulation & approval/Permit/Permit2/multicall decoding, expected balance deltas, verdict (BLOCK/CAUTION/NO_HIGH_RISK_SIGNALS; fail-closed CAUTION when inconclusive), disclaimer',
    '- decode_shibarium_calldata { to, data?, from?, value? } (ON by default, instant offline)',
    '  -> instant zero-RPC approval/Permit/Permit2/multicall calldata triage, fail-closed CAUTION on unknown selectors, disclaimer',
    '- decode_shibarium_transaction { txHash } (ON by default)',
    '  -> read-only decoding of a mined Shibarium transaction by hash, disclaimer',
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
    this.cacheSeq = new Map(); // Red-team Fix #2c: monotonic generation per key prevents stale write-back
    this.bypassLastByTarget = new Map(); // Red-team Fix #3a: per-target bypassCache cooldown
    this.bypassWindowStamps = []; // Red-team Fix #3a: global sliding window quota for bypassCache
    this.telemetry = new Telemetry({
      latencySamples: 233,
      maxContractKeys: 377,
      persist: cfg.telemetryPersist,
      snapshotPath: cfg.telemetryPath || path.join(__dirname, '..', 'telemetry_snapshot.json'),
      now: cfg.now,
    });
    this.prewarmState = { running: false, lastRunAt: null, results: [] };
    this.txSimEnabled = cfg.txSimulatorEnabled !== false;
    this.txSim = this.txSimEnabled ? (cfg.txSim || new TxSimulatorService({ cfg: loadTxSimConfig(process.env) })) : null;
  }

  listTools() {
    const base = TOOLS.map((t) => JSON.parse(JSON.stringify(t)));
    return this.txSimEnabled ? base.concat(listTxSimTools()) : base;
  }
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
    if (this.txSimEnabled && name === 'simulate_shibarium_transaction') return this._simulateTx(args, elapsed);
    if (this.txSimEnabled && name === 'decode_shibarium_calldata') return this._decodeCalldata(args, elapsed);
    if (this.txSimEnabled && name === 'decode_shibarium_transaction') return this._decodePastTx(args, elapsed);
    throw new ToolInputError('Unknown tool: ' + String(name).slice(0, 64).replace(/[^\w\-]/g, '?'));
  }

  _nextSeq(key) {
    const seq = (this.cacheSeq.get(key) || 0) + 1;
    this.cacheSeq.set(key, seq);
    if (this.cacheSeq.size > 377) this.cacheSeq.delete(this.cacheSeq.keys().next().value);
    return seq;
  }

  _checkBypassAllowed(targetKey) {
    const now = this.cfg.now();
    const cooldown = this.cfg.bypassCooldownMs ?? 15000;
    const windowMs = this.cfg.bypassWindowMs ?? 60000;
    const maxPerWin = this.cfg.bypassMaxPerWindow ?? 5;
    // Prune expired global window stamps
    while (this.bypassWindowStamps.length && (now - this.bypassWindowStamps[0]) >= windowMs) {
      this.bypassWindowStamps.shift();
    }
    const last = this.bypassLastByTarget.get(targetKey);
    if (cooldown > 0 && last !== undefined && (now - last) < cooldown) {
      return { allowed: false, reason: 'per-target cooldown (' + Math.ceil((cooldown - (now - last)) / 1000) + 's remaining)' };
    }
    if (this.bypassWindowStamps.length >= maxPerWin) {
      return { allowed: false, reason: 'global bypassCache window quota (' + maxPerWin + ' per ' + Math.round(windowMs / 1000) + 's) reached' };
    }
    this.bypassLastByTarget.set(targetKey, now);
    if (this.bypassLastByTarget.size > 377) this.bypassLastByTarget.delete(this.bypassLastByTarget.keys().next().value);
    this.bypassWindowStamps.push(now);
    return { allowed: true };
  }

  _isCacheableAnalysis(m) {
    // Red-team Fix #2b: NEVER cache proxy contracts or non-SAFE / integrity-mismatched results (0s TTL)
    if (!m || m.verdict !== 'SAFE' || m.integrityMismatch) return false;
    const px = m.evidence && m.evidence.proxy;
    if (px && px.isProxy) return false;
    const findings = m.evidence && Array.isArray(m.evidence.riskFindings) ? m.evidence.riskFindings : [];
    if (findings.some((f) => /proxy|upgrade|delegatecall/i.test(String(f && (f.code || f.title || '') || '')))) return false;
    return true;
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
    const cachedHit = this.analysisCache.get(key);
    if (!v.bypassCache) {
      if (cachedHit && this._isCacheableAnalysis(cachedHit.value)) {
        const out = { ...structuredClone(cachedHit.value), cached: true, cacheAgeMs: Math.round(cachedHit.ageMs), latencyMs: elapsed() };
        this.telemetry.record({ tool: 'check_contract_safety', ok: true, latencyMs: out.latencyMs, chain: v.chain, address: v.address, cached: true, verdict: out.verdict });
        return out;
      }
    } else {
      const bp = this._checkBypassAllowed('a:' + key);
      if (!bp.allowed) {
        if (cachedHit && this._isCacheableAnalysis(cachedHit.value)) {
          const out = {
            ...structuredClone(cachedHit.value),
            cached: true,
            cacheAgeMs: Math.round(cachedHit.ageMs),
            bypassThrottled: true,
            bypassNotice: 'bypassCache throttled (' + bp.reason + '); served cached result to protect upstream quota.',
            latencyMs: elapsed(),
          };
          this.telemetry.record({ tool: 'check_contract_safety', ok: true, latencyMs: out.latencyMs, chain: v.chain, address: v.address, cached: true, verdict: out.verdict });
          return out;
        }
        this.telemetry.record({ tool: 'check_contract_safety', ok: false, latencyMs: elapsed(), chain: v.chain, address: v.address, cached: false, errorCode: 'BYPASS_CACHE_THROTTLED' });
        return {
          ok: false,
          tool: 'check_contract_safety',
          chain: v.chain,
          chainId: CHAINS[v.chain].chainId,
          address: v.address,
          error: { code: 'BYPASS_CACHE_THROTTLED', message: 'bypassCache throttled (' + bp.reason + '). Retry later or call without bypassCache.', retryable: true },
          cached: false,
          latencyMs: elapsed(),
          disclaimer: DISCLAIMER,
        };
      }
    }
    try {
      const reqSeq = this._nextSeq(key);
      const mapped = await this._coalesced('a:' + key + (v.bypassCache ? ':fresh:' + reqSeq : ''), async () => {
        const { json, accessHint } = await this.upstream.analyze({ chain: v.chain, address: v.address, fresh: v.bypassCache, timeoutMs: this.cfg.timeoutMs });
        const m = mapAnalysis(json, v);
        if (accessHint) m.accessHint = cleanValue(accessHint);
        // Red-team Fix #2c: only write to cache if no newer request for this key has started AND result is cacheable (non-proxy SAFE)
        if (this.cacheSeq.get(key) === reqSeq) {
          if (this._isCacheableAnalysis(m)) this.analysisCache.set(key, m);
          else this.analysisCache.delete(key);
        }
        return m;
      });
      const out = { ...structuredClone(mapped), cached: false, latencyMs: elapsed() };
      this.telemetry.record({ tool: 'check_contract_safety', ok: true, latencyMs: out.latencyMs, chain: v.chain, address: v.address, cached: v.bypassCache ? null : false, verdict: out.verdict });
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
    const hbHit = this.heartbeatCache.get('hb');
    if (!bypass) {
      if (hbHit) {
        const out = { ...structuredClone(hbHit.value), cached: true, cacheAgeMs: Math.round(hbHit.ageMs), latencyMs: elapsed() };
        this.telemetry.record({ tool: 'get_shibarium_heartbeat', ok: true, latencyMs: out.latencyMs, cached: true });
        return out;
      }
    } else {
      const bp = this._checkBypassAllowed('hb');
      if (!bp.allowed) {
        if (hbHit) {
          const out = { ...structuredClone(hbHit.value), cached: true, cacheAgeMs: Math.round(hbHit.ageMs), bypassThrottled: true, bypassNotice: 'bypassCache throttled (' + bp.reason + '); served cached heartbeat.', latencyMs: elapsed() };
          this.telemetry.record({ tool: 'get_shibarium_heartbeat', ok: true, latencyMs: out.latencyMs, cached: true });
          return out;
        }
        this.telemetry.record({ tool: 'get_shibarium_heartbeat', ok: false, latencyMs: elapsed(), errorCode: 'BYPASS_CACHE_THROTTLED' });
        return { ok: false, tool: 'get_shibarium_heartbeat', error: { code: 'BYPASS_CACHE_THROTTLED', message: 'bypassCache throttled (' + bp.reason + ').', retryable: true }, cached: false, latencyMs: elapsed(), disclaimer: DISCLAIMER };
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
    const s = this.telemetry.summary({ includeTargets: false });
    this.telemetry.record({ tool: 'get_observatory_usage_stats', ok: true, latencyMs: elapsed() });
    return { ok: true, tool: 'get_observatory_usage_stats', ...s, toolLatencyMs: elapsed(), disclaimer: DISCLAIMER };
  }

  /**
   * Non-blocking popular-token pre-warmer. Opt-in (MCP_PREWARM=1) because the upstream free tier
   * is quota-limited (5 analyses/hour/client observed on 2026-12-23).
   */
  async _simulateTx(args, elapsed) {
    if (!args || typeof args !== 'object' || Array.isArray(args)) throw new ToolInputError('arguments must be a JSON object');
    try {
      const sim = await this.txSim.simulateTransaction(args, { transport: 'mcp' });
      this.telemetry.record({ tool: 'simulate_shibarium_transaction', ok: true, latencyMs: elapsed(), chain: 'shibarium', address: sim.to || null, cached: false, verdict: sim.verdict });
      return { ok: true, tool: 'simulate_shibarium_transaction', simulationAvailable: true, ...sim, disclaimer: DISCLAIMER, latencyMs: elapsed() };
    } catch (e) {
      if (e instanceof SimulatorError && e.httpStatus === 400) {
        this.telemetry.record({ tool: 'simulate_shibarium_transaction', ok: false, latencyMs: elapsed(), errorCode: e.code });
        throw new ToolInputError(e.message);
      }
      if (e instanceof SimulatorError && (e.code === 'UPSTREAM_UNAVAILABLE' || e.code === 'UPSTREAM_TIMEOUT')) {
        const decoded = this.txSim.decodeCalldataTransaction(args, { transport: 'mcp' });
        const verdict = decoded.verdict === 'BLOCK' ? 'BLOCK' : 'CAUTION';
        const reasons = ['SIMULATION_UNAVAILABLE_FAIL_CLOSED: Live RPC trace failed (' + e.code + '); returning fail-closed ' + verdict + ' from static calldata triage.'].concat(decoded.verdictReasons || []);
        this.telemetry.record({ tool: 'simulate_shibarium_transaction', ok: true, latencyMs: elapsed(), chain: 'shibarium', address: decoded.to || null, cached: false, verdict });
        return {
          ok: true,
          tool: 'simulate_shibarium_transaction',
          simulationAvailable: false,
          rpcError: { code: e.code, message: e.message },
          ...decoded,
          verdict,
          riskLevel: decoded.riskLevel === 'LOW' ? 'MEDIUM' : decoded.riskLevel,
          verdictReasons: reasons,
          disclaimer: DISCLAIMER,
          latencyMs: elapsed(),
        };
      }
      this.telemetry.record({ tool: 'simulate_shibarium_transaction', ok: false, latencyMs: elapsed(), errorCode: e && e.code ? e.code : 'INTERNAL_ERROR' });
      return { ok: false, tool: 'simulate_shibarium_transaction', error: { code: e && e.code ? e.code : 'INTERNAL_ERROR', message: e && e.message ? e.message : 'simulation error' }, latencyMs: elapsed(), disclaimer: DISCLAIMER };
    }
  }

  async _decodeCalldata(args, elapsed) {
    if (!args || typeof args !== 'object' || Array.isArray(args)) throw new ToolInputError('arguments must be a JSON object');
    try {
      const dec = this.txSim.decodeCalldataTransaction(args, { transport: 'mcp' });
      this.telemetry.record({ tool: 'decode_shibarium_calldata', ok: true, latencyMs: elapsed(), chain: 'shibarium', address: dec.to || null, cached: false, verdict: dec.verdict });
      return { ok: true, tool: 'decode_shibarium_calldata', ...dec, disclaimer: DISCLAIMER, latencyMs: elapsed() };
    } catch (e) {
      if (e instanceof SimulatorError && e.httpStatus === 400) {
        this.telemetry.record({ tool: 'decode_shibarium_calldata', ok: false, latencyMs: elapsed(), errorCode: e.code });
        throw new ToolInputError(e.message);
      }
      this.telemetry.record({ tool: 'decode_shibarium_calldata', ok: false, latencyMs: elapsed(), errorCode: 'INTERNAL_ERROR' });
      return { ok: false, tool: 'decode_shibarium_calldata', error: { code: 'INTERNAL_ERROR', message: 'decode error' }, latencyMs: elapsed(), disclaimer: DISCLAIMER };
    }
  }

  async _decodePastTx(args, elapsed) {
    if (!args || typeof args !== 'object' || Array.isArray(args)) throw new ToolInputError('arguments must be a JSON object');
    try {
      const res = await this.txSim.decodePastTransaction(args, { transport: 'mcp' });
      this.telemetry.record({ tool: 'decode_shibarium_transaction', ok: true, latencyMs: elapsed(), chain: 'shibarium', cached: !!(res.meta && res.meta.cacheHit), verdict: res.verdict });
      return { ok: true, tool: 'decode_shibarium_transaction', ...res, disclaimer: DISCLAIMER, latencyMs: elapsed() };
    } catch (e) {
      if (e instanceof SimulatorError && e.httpStatus === 400) {
        this.telemetry.record({ tool: 'decode_shibarium_transaction', ok: false, latencyMs: elapsed(), errorCode: e.code });
        throw new ToolInputError(e.message);
      }
      this.telemetry.record({ tool: 'decode_shibarium_transaction', ok: false, latencyMs: elapsed(), errorCode: e && e.code ? e.code : 'UPSTREAM_UNAVAILABLE' });
      return { ok: false, tool: 'decode_shibarium_transaction', error: { code: e && e.code ? e.code : 'UPSTREAM_UNAVAILABLE', message: e && e.message ? e.message : 'could not decode transaction' }, latencyMs: elapsed(), disclaimer: DISCLAIMER };
    }
  }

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
