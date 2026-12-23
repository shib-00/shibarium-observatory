'use strict';

/**
 * SHIBARIUM OBSERVATORY tx-simulator — configuration & fixed security constants.
 * Zero dependencies (Node.js built-ins only).
 */

const MODULE_ID = 'shibarium-observatory.tx-simulator';
const MODULE_VERSION = '1.0.3';
const BRAND = 'SHIBARIUM OBSERVATORY';
const CHAIN_ID = 109;
const CHAIN_ID_HEX = '0x6d';

const PRIMARY_RPC = 'https://rpc.shibarium.shib.io';
const BACKUP_RPC = 'https://www.shibrpc.com';

/** Read-only JSON-RPC methods this module is allowed to send. Everything else is hard-blocked. */
const READ_ONLY_METHODS = Object.freeze([
  'debug_traceCall',
  'debug_traceTransaction',
  'eth_estimateGas',
  'eth_getTransactionByHash',
  'eth_getTransactionReceipt',
  'eth_blockNumber',
  'eth_chainId',
]);

/** Explicitly named write / state-changing / filter methods (blocked; the allowlist above is authoritative). */
const BLOCKED_METHOD_PATTERNS = Object.freeze([
  /^eth_send/i, /^eth_sign/i, /^personal_/i, /^wallet_/i, /^miner_/i, /^admin_/i, /^bor_/i,
  /^eth_submit/i, /^engine_/i, /^txpool_/i, /^debug_set/i, /^debug_write/i,
]);

const DISCLAIMER_EN = 'Pre-signing read-only triage/simulation at current block state — chain state can change before mining; NOT a formal security audit and NOT a safety guarantee.';
const DISCLAIMER_JA = '現在のブロック状態での読み取り専用・一次診断／署名前シミュレーションです。取り込まれるまでにチェーンの状態は変わる可能性があり、正式なセキュリティ監査ではなく、安全を保証するものではありません。';

/** Known threat addresses (Bury 2.0 hijack of the veBONE proxy, Dec 2026). Lower-case keys. */
const KNOWN_THREATS = Object.freeze({
  '0xc474445b9406d24271d2ed3dc719cff731033f5d': { label: 'hijacked veBONE proxy (Bury 2.0)', role: 'hijacked_proxy' },
  '0x37c07490b49219cda4a67c9343fcb25d41ac3fd2': { label: 'attacker implementation behind hijacked veBONE (Bury 2.0)', role: 'attacker_implementation' },
  '0x59f9717240035cddfd116269529a5607961bf2e5': { label: 'attacker sweeper (Bury 2.0)', role: 'sweeper' },
});

const KNOWN_TOKENS = Object.freeze({
  '0xc76f4c819d820369fb2d7c1531ab3bb18e6fe8d8': { symbol: 'WBONE', kind: 'wrapped_native' },
});

const LIMITS = Object.freeze({
  maxCalldataBytes: 32768,
  httpBodyMaxBytes: 65536,
  cacheMaxEntries: 233,
  pastTxTtlMs: 3770 * 1000,
  rateLimiterMaxIps: 377,
  maxTraceDepth: 34,
  maxTraceNodes: 2584,
  maxLogs: 610,
  maxInternalCallsListed: 233,
  maxDeltasListed: 89,
  maxResponseBytes: 8 * 1024 * 1024,
  rpcTimeoutMs: 12000,
  latencyRing: 233,
  telemetryMaxTargets: 377,
});

function intEnv(name, def, min, max) {
  const v = process.env[name];
  if (v === undefined || v === '') return def;
  const n = Number(v);
  if (!Number.isInteger(n) || n < min || n > max) return def;
  return n;
}

function isLoopbackRpc(u) {
  return u.protocol === 'http:' && u.hostname === '127.0.0.1';
}

/**
 * Validate an RPC URL against the SSRF-safe allowlist.
 * Allowed: exactly the two public Shibarium RPCs (https, default port, no credentials/query/hash),
 * or http://127.0.0.1:<port> for local tests only.
 */
function validateRpcUrl(raw) {
  if (typeof raw !== 'string' || !raw) throw new Error('RPC URL must be a non-empty string');
  let u;
  try { u = new URL(raw); } catch { throw new Error('RPC URL is not a valid URL'); }
  if (u.username || u.password) throw new Error('RPC URL must not contain credentials');
  if (u.search || u.hash) throw new Error('RPC URL must not contain query or fragment');
  if (u.pathname !== '/' && u.pathname !== '') throw new Error('RPC URL must not contain a path');
  if (isLoopbackRpc(u)) return u.origin;
  const origin = u.origin.toLowerCase();
  if (u.protocol === 'https:' && (origin === PRIMARY_RPC || origin === BACKUP_RPC)) return origin;
  throw new Error('RPC URL is not on the allowlist (SSRF protection)');
}

function loadConfig(overrides = {}) {
  const envRpcs = process.env.TXSIM_RPC_URLS ? process.env.TXSIM_RPC_URLS.split(',').map((s) => s.trim()).filter(Boolean) : null;
  const rpcUrls = (overrides.rpcUrls || envRpcs || [PRIMARY_RPC, BACKUP_RPC]).map(validateRpcUrl);
  if (rpcUrls.length === 0) throw new Error('at least one RPC URL is required');
  return Object.freeze({
    rpcUrls,
    rpcTimeoutMs: overrides.rpcTimeoutMs ?? intEnv('TXSIM_RPC_TIMEOUT_MS', LIMITS.rpcTimeoutMs, 100, 120000),
    maxResponseBytes: overrides.maxResponseBytes ?? LIMITS.maxResponseBytes,
    verifyChainId: overrides.verifyChainId ?? true,
    cacheMaxEntries: overrides.cacheMaxEntries ?? LIMITS.cacheMaxEntries,
    pastTxTtlMs: overrides.pastTxTtlMs ?? LIMITS.pastTxTtlMs,
    estimateGas: overrides.estimateGas ?? true,
    httpHost: overrides.httpHost ?? process.env.TXSIM_HTTP_HOST ?? '127.0.0.1',
    httpPort: overrides.httpPort ?? intEnv('TXSIM_HTTP_PORT', 8793, 0, 65535),
    maxBodyBytes: overrides.maxBodyBytes ?? LIMITS.httpBodyMaxBytes,
    rateLimitMax: overrides.rateLimitMax ?? intEnv('TXSIM_RATE_LIMIT_MAX', 60, 1, 100000),
    rateLimitWindowMs: overrides.rateLimitWindowMs ?? intEnv('TXSIM_RATE_LIMIT_WINDOW_MS', 60000, 1000, 3600000),
    rateLimitMaxEntries: overrides.rateLimitMaxEntries ?? LIMITS.rateLimiterMaxIps,
    allowedHosts: overrides.allowedHosts ?? null,
    allowedOrigins: overrides.allowedOrigins ?? null,
    fetchImpl: overrides.fetchImpl ?? globalThis.fetch,
    now: overrides.now ?? (() => Date.now()),
    log: overrides.log ?? ((msg) => { try { process.stderr.write('[observatory-txsim] ' + msg + '\n'); } catch {} }),
  });
}

module.exports = {
  MODULE_ID, MODULE_VERSION, BRAND, CHAIN_ID, CHAIN_ID_HEX, PRIMARY_RPC, BACKUP_RPC,
  READ_ONLY_METHODS, BLOCKED_METHOD_PATTERNS, DISCLAIMER_EN, DISCLAIMER_JA,
  KNOWN_THREATS, KNOWN_TOKENS, LIMITS, loadConfig, validateRpcUrl,
};
