'use strict';

/**
 * SHIBARIUM OBSERVATORY — MCP server configuration (shibarium-observatory.mcp-server@1.0.6)
 *
 * Zero dependencies. Every network destination is fixed by an allowlist: tool inputs can
 * never choose a URL, host, or path (SSRF-safe by construction).
 */

const MODULE_ID = 'shibarium-observatory.mcp-server';
const MODULE_VERSION = '1.0.6';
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
  en: 'Pre-flight read-only triage from SHIBARIUM OBSERVATORY — NOT a formal security audit and NOT a safety guarantee. Always review the primary evidence and reportHash before any transaction or approval.',
  ja: 'これは SHIBARIUM OBSERVATORY による読み取り専用の取引・承認前一次診断です。正式なセキュリティ監査ではなく、安全を保証するものではありません。取引や承認の前に、一次根拠と reportHash を必ず確認してください。',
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
  const h = String(hostname || '').toLowerCase();
  return h === '127.0.0.1' || h === 'localhost' || h === '[::1]' || h === '::1' || h === '0.0.0.0' || h.startsWith('127.');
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

const os = require('os');
const fs = require('fs');
const path = require('path');

const DEFAULT_TELEMETRY_DIR = path.join(os.tmpdir(), 'shibarium-observatory-telemetry');

/**
 * Red-team Fix #6: restrict MCP_TELEMETRY_PATH strictly inside an allowed telemetry directory,
 * require .jsonl/.ndjson extension, reject symlinks on parent dirs and target, and never allow
 * overwriting non-telemetry or sensitive files.
 */
function resolveSafeTelemetryPath(raw, allowedBaseDir = DEFAULT_TELEMETRY_DIR) {
  if (!raw || typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!trimmed || trimmed.includes('\0')) throw new Error('telemetry_path_invalid: empty or null byte');
  const baseAbs = path.resolve(allowedBaseDir);
  const candidate = path.isAbsolute(trimmed) ? path.resolve(trimmed) : path.resolve(baseAbs, trimmed);
  const rel = path.relative(baseAbs, candidate);
  if (rel.startsWith('..') || path.isAbsolute(rel) || rel === '') {
    throw new Error('telemetry_path_not_allowed: path must stay inside ' + baseAbs);
  }
  const ext = path.extname(candidate).toLowerCase();
  if (ext !== '.jsonl' && ext !== '.ndjson') {
    throw new Error('telemetry_path_not_allowed: extension must be .jsonl or .ndjson');
  }
  // Check existing components for symlinks
  let cur = baseAbs;
  if (fs.existsSync(cur) && fs.lstatSync(cur).isSymbolicLink()) {
    throw new Error('telemetry_path_symlink: allowed base dir is a symbolic link');
  }
  const parts = rel.split(path.sep);
  for (const part of parts) {
    cur = path.join(cur, part);
    if (fs.existsSync(cur)) {
      const st = fs.lstatSync(cur);
      if (st.isSymbolicLink()) throw new Error('telemetry_path_symlink: symbolic links are not allowed');
      if (cur === candidate && !st.isFile()) throw new Error('telemetry_path_invalid: target is not a regular file');
    }
  }
  return candidate;
}

function loadConfig(overrides = {}) {
  const log = overrides.log || ((msg) => process.stderr.write('[observatory-mcp] ' + msg + '\n'));
  const upstreamBase = resolveUpstream(overrides.upstreamBase ?? process.env.OBSERVATORY_UPSTREAM);
  const parsedUp = new URL(upstreamBase);
  const allowLoopbackKey = overrides.allowLoopbackApiKeyForTest === true;
  // Optional paid-tier API key (default OFF). Red-team Fix #6: NEVER send API key to loopback or non-HTTPS hosts.
  const rawKey = overrides.upstreamApiKey !== undefined ? overrides.upstreamApiKey : process.env.OBSERVATORY_API_KEY;
  if (typeof rawKey === 'string' && /[\r\n\u0000-\u001f\u007f]/.test(rawKey)) {
    throw new Error('invalid_api_key: contains forbidden control characters');
  }
  let upstreamApiKey = typeof rawKey === 'string' && rawKey.trim().length > 0 && rawKey.trim().length <= 256 ? rawKey.trim() : '';
  let apiKeyBlockedReason = null;
  if (upstreamApiKey && !allowLoopbackKey && (parsedUp.protocol !== 'https:' || isLoopbackHost(parsedUp.hostname))) {
    apiKeyBlockedReason = 'OBSERVATORY_API_KEY stripped: refusing to send credentials to loopback or non-HTTPS upstream (' + parsedUp.origin + ')';
    log('WARN: ' + apiKeyBlockedReason);
    upstreamApiKey = '';
  }

  const telemetryDir = overrides.telemetryAllowedDir || DEFAULT_TELEMETRY_DIR;
  const rawTelPath = overrides.telemetryPath !== undefined ? overrides.telemetryPath : process.env.MCP_TELEMETRY_PATH;
  const telemetryPath = rawTelPath ? resolveSafeTelemetryPath(rawTelPath, telemetryDir) : path.join(telemetryDir, 'telemetry.jsonl');

  const rawTtl = overrides.cacheTtlMs !== undefined ? overrides.cacheTtlMs : intEnv('MCP_CACHE_TTL_MS', 45000, 1000, 60000);
  const cacheTtlMs = Math.max(1000, Math.min(60000, Number(rawTtl) || 45000));

  const out = {
    upstreamBase,
    apiKeyBlockedReason,
    allowLoopbackApiKeyForTest: allowLoopbackKey,
    timeoutMs: intEnv('MCP_UPSTREAM_TIMEOUT_MS', 15000, 500, 60000),
    heartbeatTimeoutMs: intEnv('MCP_HEARTBEAT_TIMEOUT_MS', 8000, 500, 30000),
    cacheMaxEntries: intEnv('MCP_CACHE_MAX_ENTRIES', 233, 8, 987),
    cacheTtlMs,
    heartbeatTtlMs: intEnv('MCP_HEARTBEAT_TTL_MS', 13000, 1000, 60000),
    bypassCooldownMs: overrides.bypassCooldownMs !== undefined ? overrides.bypassCooldownMs : intEnv('MCP_BYPASS_COOLDOWN_MS', 15000, 0, 300000),
    bypassMaxPerWindow: overrides.bypassMaxPerWindow !== undefined ? overrides.bypassMaxPerWindow : intEnv('MCP_BYPASS_MAX_PER_WINDOW', 5, 1, 60),
    bypassWindowMs: overrides.bypassWindowMs !== undefined ? overrides.bypassWindowMs : intEnv('MCP_BYPASS_WINDOW_MS', 60000, 1000, 3600000),
    maxUpstreamBytes: intEnv('MCP_MAX_UPSTREAM_BYTES', 2 * 1024 * 1024, 16384, 4 * 1024 * 1024),
    httpHost: process.env.MCP_HTTP_HOST || '127.0.0.1',
    httpPort: intEnv('MCP_HTTP_PORT', 8791, 0, 65535),
    maxBodyBytes: intEnv('MCP_MAX_BODY_BYTES', 64 * 1024, 1024, 256 * 1024),
    rateLimitMax: intEnv('MCP_RATE_LIMIT_MAX', 120, 5, 10000),
    rateLimitMaxEntries: intEnv('MCP_RATE_LIMIT_MAX_ENTRIES', 377, 16, 4096),
    rateLimitWindowMs: intEnv('MCP_RATE_LIMIT_WINDOW_MS', 60000, 1000, 3600000),
    httpMaxConcurrent: overrides.httpMaxConcurrent !== undefined ? overrides.httpMaxConcurrent : intEnv('MCP_HTTP_MAX_CONCURRENT', 8, 1, 64),
    httpMaxQueue: overrides.httpMaxQueue !== undefined ? overrides.httpMaxQueue : intEnv('MCP_HTTP_MAX_QUEUE', 21, 0, 233),
    statsAdminToken: typeof (overrides.statsAdminToken ?? process.env.MCP_STATS_ADMIN_TOKEN) === 'string' ? String(overrides.statsAdminToken ?? process.env.MCP_STATS_ADMIN_TOKEN).trim() : '',
    prewarm: boolEnv('MCP_PREWARM', false),
    telemetryPersist: boolEnv('MCP_TELEMETRY_PERSIST', false),
    telemetryPath,
    telemetryAllowedDir: telemetryDir,
    txSimulatorEnabled: boolEnv('OBSERVATORY_TX_SIMULATOR_ENABLED', true),
    fetchImpl: globalThis.fetch,
    now: () => Date.now(),
    ...overrides,
    apiKeyBlockedReason,
    cacheTtlMs,
    telemetryPath,
    log,
  };
  delete out.upstreamApiKey;
  Object.defineProperty(out, 'upstreamApiKey', { value: upstreamApiKey, enumerable: false, writable: false, configurable: false });
  return out;
}

module.exports = {
  resolveSafeTelemetryPath, DEFAULT_TELEMETRY_DIR,
  MODULE_ID, MODULE_VERSION, BRAND, POSITIONING, SUPPORTED_PROTOCOL_VERSIONS, LATEST_PROTOCOL_VERSION,
  DEFAULT_UPSTREAM, UPSTREAM_ALLOWLIST, CHAINS, ADDRESS_RE, POPULAR_TOKENS, DISCLAIMER,
  loadConfig, resolveUpstream, isLoopbackHost,
};
