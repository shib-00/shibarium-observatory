'use strict';

/**
 * SHIBARIUM OBSERVATORY — MCP server configuration (shibarium-observatory.mcp-server@1.0.3)
 *
 * Zero dependencies. Every network destination is fixed by an allowlist: tool inputs can
 * never choose a URL, host, or path (SSRF-safe by construction).
 */

const MODULE_ID = 'shibarium-observatory.mcp-server';
const MODULE_VERSION = '1.0.3';
const BRAND = 'SHIBARIUM OBSERVATORY';
const POSITIONING = 'pre_flight_bytecode_triage_not_formal_audit';

const SUPPORTED_PROTOCOL_VERSIONS = Object.freeze(['2025-06-18', '2025-03-26', '2024-11-05']);
const LATEST_PROTOCOL_VERSION = '2025-06-18';

const DEFAULT_UPSTREAM = 'https://shibarium-observatory.apps.grok.bot';
/** Fixed upstream allowlist (exact origins). Loopback http is allowed only for local tests/dev. */
const UPSTREAM_ALLOWLIST = Object.freeze([
  'https://shibarium-observatory.apps.grok.bot',
  'https://shibarium-observatory-apps-grok-bxyg57uvn.vercel.app',
]);

const CHAINS = Object.freeze({
  shibarium: Object.freeze({ key: 'shibarium', chainId: 109, caip2: 'eip155:109' }),
  base: Object.freeze({ key: 'base', chainId: 8453, caip2: 'eip155:8453' }),
});

const ADDRESS_RE = /^0x[a-fA-F0-9]{40}$/;

/** Curated Shibarium core reference contracts (public, well-known ecosystem addresses). */
const POPULAR_TOKENS = Object.freeze([
  Object.freeze({ symbol: 'WBONE', name: 'Wrapped BONE', chain: 'shibarium', address: '0xC76F4c819D820369Fb2d7C1531aB3Bb18e6fE8d8', note: 'Canonical wrapped BONE.' }),
  Object.freeze({ symbol: 'SHIB', name: 'SHIB (bridged)', chain: 'shibarium', address: '0x495eea66B0f8b636D441dC6a98d8F5C3D455C4c0', note: 'Bridged SHIB (ChildERC20).' }),
  Object.freeze({ symbol: 'LEASH', name: 'DOGE KILLER (bridged)', chain: 'shibarium', address: '0x65218a41fb92637254b4f8c97448d3df343a3064', note: 'Bridged LEASH.' }),
  Object.freeze({ symbol: 'TREAT', name: 'Shiba Inu TREAT (bridged)', chain: 'shibarium', address: '0x506d8d2d9c715Eb34F514cc3EF48C7aBD19e2bc7', note: 'Bridged TREAT.' }),
  Object.freeze({ symbol: 'veBONE', name: 'Bury 2.0 veBONE proxy (known hijacked)', chain: 'shibarium', address: '0xc474445b9406D24271d2Ed3DC719cfF731033F5D', note: 'Known hijacked EIP-1967 proxy (Bury 2.0 incident). Reference sample for a BLOCK verdict.' }),
]);

const DISCLAIMER = Object.freeze({
  en: 'This is a pre-flight bytecode triage screen from SHIBARIUM OBSERVATORY, not a formal security audit. It never claims a contract is 100% safe. Always review the primary evidence and reportHash before any transaction or approval.',
  ja: 'これは SHIBARIUM OBSERVATORY による取引・承認前の高速一次診断です。正式なセキュリティ監査ではなく、「絶対に安全」とは断言しません。取引や承認の前に、一次根拠と reportHash を必ず確認してください。',
});

function intEnv(name, def, min, max) {
  const raw = process.env[name];
  if (raw == null || raw === '') return def;
  const n = Number(raw);
  if (!Number.isInteger(n) || n < min || n > max) return def;
  return n;
}

function boolEnv(name, def) {
  const raw = process.env[name];
  if (raw == null || raw === '') return def;
  return /^(1|true|yes|on)$/i.test(String(raw).trim());
}

function isLoopbackHost(hostname) {
  return hostname === '127.0.0.1' || hostname === 'localhost' || hostname === '[::1]' || hostname === '::1';
}

/** Validate and normalise an upstream base URL against the fixed allowlist. Throws on violation. */
function resolveUpstream(raw) {
  const value = String(raw || DEFAULT_UPSTREAM).trim().replace(/\/+$/, '');
  let u;
  try { u = new URL(value); } catch { throw new Error('upstream_not_allowed: invalid URL'); }
  if (u.username || u.password || u.search || u.hash || (u.pathname && u.pathname !== '/')) {
    throw new Error('upstream_not_allowed: credentials, path, query or fragment are not permitted');
  }
  const origin = u.origin;
  if (UPSTREAM_ALLOWLIST.includes(origin)) return origin;
  if (u.protocol === 'http:' && isLoopbackHost(u.hostname)) return origin; // local mock / local dev only
  throw new Error('upstream_not_allowed: ' + origin + ' is not in the fixed allowlist');
}

/**
 * Optional upstream API key for a future paid tier (QA Med-4). Default: empty = OFF (free tier).
 * Never logged, never echoed in errors/telemetry. Invalid characters are rejected without echoing the value.
 */
function readApiKey(raw) {
  if (raw == null) return '';
  const s = String(raw).trim();
  if (s === '') return '';
  if (s.length > 512 || !/^[\x21-\x7e]+$/.test(s)) throw new Error('invalid_api_key: OBSERVATORY_API_KEY must be 1-512 visible ASCII characters');
  return s;
}

function loadConfig(overrides = {}) {
  const cfg = {
    upstreamBase: resolveUpstream(overrides.upstreamBase ?? process.env.OBSERVATORY_UPSTREAM),
    timeoutMs: overrides.timeoutMs ?? intEnv('MCP_UPSTREAM_TIMEOUT_MS', 15000, 100, 120000),
    heartbeatTimeoutMs: overrides.heartbeatTimeoutMs ?? intEnv('MCP_HEARTBEAT_TIMEOUT_MS', 8000, 100, 60000),
    cacheMaxEntries: overrides.cacheMaxEntries ?? intEnv('MCP_CACHE_MAX_ENTRIES', 233, 1, 10000),
    cacheTtlMs: overrides.cacheTtlMs ?? intEnv('MCP_CACHE_TTL_MS', 377000, 1, 86400000),
    heartbeatTtlMs: overrides.heartbeatTtlMs ?? intEnv('MCP_HEARTBEAT_TTL_MS', 13000, 1, 600000),
    maxUpstreamBytes: overrides.maxUpstreamBytes ?? 2 * 1024 * 1024,
    prewarm: overrides.prewarm ?? boolEnv('MCP_PREWARM', false),
    prewarmConcurrency: overrides.prewarmConcurrency ?? 2,
    telemetryPersist: overrides.telemetryPersist ?? boolEnv('MCP_TELEMETRY_PERSIST', false),
    telemetryPath: overrides.telemetryPath ?? process.env.MCP_TELEMETRY_PATH ?? null,
    httpHost: overrides.httpHost ?? process.env.MCP_HTTP_HOST ?? '127.0.0.1',
    httpPort: overrides.httpPort ?? intEnv('MCP_HTTP_PORT', 8791, 0, 65535),
    maxBodyBytes: overrides.maxBodyBytes ?? 64 * 1024,
    rateLimitMax: overrides.rateLimitMax ?? intEnv('MCP_RATE_LIMIT_MAX', 120, 1, 100000),
    rateLimitWindowMs: overrides.rateLimitWindowMs ?? intEnv('MCP_RATE_LIMIT_WINDOW_MS', 60000, 1000, 3600000),
    rateLimitMaxEntries: overrides.rateLimitMaxEntries ?? 377,
    allowedHosts: overrides.allowedHosts ?? null,
    allowedOrigins: overrides.allowedOrigins ?? null,
    fetchImpl: overrides.fetchImpl ?? globalThis.fetch,
    now: overrides.now ?? (() => Date.now()),
    log: overrides.log ?? ((msg) => { try { process.stderr.write('[observatory-mcp] ' + msg + '\n'); } catch {} }),
  };
  Object.defineProperty(cfg, 'upstreamApiKey', {
    value: readApiKey(overrides.upstreamApiKey ?? process.env.OBSERVATORY_API_KEY),
    enumerable: false, writable: false, configurable: false,
  });
  return Object.freeze(cfg);
}

module.exports = {
  MODULE_ID, MODULE_VERSION, BRAND, POSITIONING, SUPPORTED_PROTOCOL_VERSIONS, LATEST_PROTOCOL_VERSION,
  DEFAULT_UPSTREAM, UPSTREAM_ALLOWLIST, CHAINS, ADDRESS_RE, POPULAR_TOKENS, DISCLAIMER,
  loadConfig, resolveUpstream, isLoopbackHost,
};
