'use strict';

/**
 * SHIBARIUM OBSERVATORY MCP server — Streamable HTTP transport (stateless JSON responses).
 *
 *   POST /mcp                    JSON-RPC 2.0 (single message only; array batches rejected with -32600)
 *   GET  /mcp                    405 (no server-initiated SSE stream offered)
 *   GET  /health                 liveness of this MCP server
 *   GET  /v1/telemetry/summary   privacy-safe usage telemetry
 *
 * Protections: 64 KiB body cap, bounded per-IP rate limiter (max 377 tracked IPs; expired entries purged first, new IPs get 429 when full, active entries never evicted),
 * Host allowlist + Origin validation (DNS-rebinding protection), CORS limited to allowed origins,
 * fixed upstream allowlist (SSRF-safe), no stack traces in responses.
 */

const http = require('http');
const crypto = require('crypto');
const { loadConfig, MODULE_VERSION, BRAND, SUPPORTED_PROTOCOL_VERSIONS } = require('./config');
const { ObservatoryService } = require('./service');
const { McpCore } = require('./mcp_core');

/**
 * Bounded fixed-window rate limiter keyed by client IP (in memory only; never persisted or exposed).
 * v1.0.1 (QA Med-2): when the map is full and an unknown key arrives, expired windows are purged
 * first; if it is still full, the new key is rejected (429) and NO active/blocked entry is ever
 * evicted, so flooding with distinct IPs cannot reset a blocked IP's counter.
 */
class BoundedRateLimiter {
  constructor({ max = 120, windowMs = 60000, maxEntries = 377, now = () => Date.now() } = {}) {
    this.max = max;
    this.windowMs = windowMs;
    this.maxEntries = maxEntries;
    this.now = now;
    this.map = new Map();
    this.evictions = 0; // kept for compatibility; always 0 in v1.0.1 (no eviction of active entries)
    this.expiredPurges = 0;
    this.capacityRejects = 0;
  }
  _purgeExpired(t) {
    for (const [k, v] of this.map) {
      if (t - v.start >= this.windowMs) { this.map.delete(k); this.expiredPurges++; }
    }
  }
  get size() { return this.map.size; }
  check(key) {
    const t = this.now();
    let e = this.map.get(key);
    if (e && t - e.start >= this.windowMs) { this.map.delete(key); e = null; }
    if (!e) {
      if (this.map.size >= this.maxEntries) {
        this._purgeExpired(t);
        if (this.map.size >= this.maxEntries) {
          this.capacityRejects++;
          let earliest = Infinity;
          for (const v of this.map.values()) earliest = Math.min(earliest, v.start + this.windowMs);
          const retry = Number.isFinite(earliest) ? Math.ceil((earliest - t) / 1000) : Math.ceil(this.windowMs / 1000);
          return { allowed: false, remaining: 0, retryAfterSec: Math.max(1, retry), capacityLimited: true };
        }
      }
      e = { start: t, count: 0 };
      this.map.set(key, e);
    } else {
      this.map.delete(key);
      this.map.set(key, e);
    }
    e.count++;
    const allowed = e.count <= this.max;
    return { allowed, remaining: Math.max(0, this.max - e.count), retryAfterSec: Math.max(1, Math.ceil((e.start + this.windowMs - t) / 1000)) };
  }
}

function hostNameOnly(hostHeader) {
  if (typeof hostHeader !== 'string' || !hostHeader) return null;
  const h = hostHeader.trim().toLowerCase();
  if (h.startsWith('[')) { const end = h.indexOf(']'); return end > 0 ? h.slice(0, end + 1) : null; }
  const i = h.indexOf(':');
  return i >= 0 ? h.slice(0, i) : h;
}

function createMcpHttpServer(options = {}) {
  const cfg = options.cfg || loadConfig(options);
  const service = options.service || new ObservatoryService(cfg);
  const core = new McpCore(service, { log: cfg.log });
  const limiter = new BoundedRateLimiter({ max: cfg.rateLimitMax, windowMs: cfg.rateLimitWindowMs, maxEntries: cfg.rateLimitMaxEntries, now: cfg.now });
  // Red-team Fix #3: global HTTP concurrency cap + bounded wait queue (matches stdio protection)
  let inFlightHttp = 0;
  const httpWaitQueue = [];
  const maxConc = Math.max(1, cfg.httpMaxConcurrent || 8);
  const maxQ = Math.max(0, cfg.httpMaxQueue ?? 21);
  const acquireHttpSlot = () => {
    if (inFlightHttp < maxConc) { inFlightHttp++; return Promise.resolve(true); }
    if (httpWaitQueue.length >= maxQ) return Promise.resolve(false);
    return new Promise((resolve) => { httpWaitQueue.push(resolve); });
  };
  const releaseHttpSlot = () => {
    if (httpWaitQueue.length > 0) {
      const next = httpWaitQueue.shift();
      next(true);
    } else {
      inFlightHttp = Math.max(0, inFlightHttp - 1);
    }
  };
  const hasValidAdminToken = (req) => {
    if (!cfg.statsAdminToken) return false;
    const got = String(req.headers['x-admin-token'] || '');
    const a = Buffer.from(got, 'utf8');
    const b = Buffer.from(cfg.statsAdminToken, 'utf8');
    return a.length === b.length && a.length > 0 && crypto.timingSafeEqual(a, b);
  };

  const loopbackBind = ['127.0.0.1', 'localhost', '::1'].includes(cfg.httpHost);
  const allowedHosts = new Set((cfg.allowedHosts || (loopbackBind ? ['127.0.0.1', 'localhost', '[::1]'] : [cfg.httpHost])).map((h) => h.toLowerCase()));
  const extraOrigins = new Set((cfg.allowedOrigins || []).map((o) => o.toLowerCase()));

  function originAllowed(origin) {
    if (typeof origin !== 'string') return false;
    const o = origin.toLowerCase();
    if (extraOrigins.has(o)) return true;
    let u;
    try { u = new URL(o); } catch { return false; }
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return false;
    return allowedHosts.has(u.hostname);
  }

  function send(res, status, body, headers = {}) {
    const payload = body === undefined ? '' : (typeof body === 'string' ? body : JSON.stringify(body));
    res.writeHead(status, {
      'content-type': 'application/json; charset=utf-8',
      'cache-control': 'no-store',
      'x-content-type-options': 'nosniff',
      'referrer-policy': 'no-referrer',
      ...headers,
    });
    res.end(payload);
  }

  const server = http.createServer(async (req, res) => {
    try {
      // --- DNS-rebinding protection: Host must be an allowed name ---
      const hn = hostNameOnly(req.headers.host);
      if (!hn || !allowedHosts.has(hn)) return send(res, 403, { error: 'forbidden_host' });

      // --- Origin validation (browsers always send Origin on cross-origin requests) ---
      const origin = req.headers.origin;
      const cors = {};
      if (origin !== undefined) {
        if (!originAllowed(origin)) return send(res, 403, { error: 'forbidden_origin' });
        cors['access-control-allow-origin'] = origin;
        cors['vary'] = 'Origin';
        cors['access-control-allow-methods'] = 'POST, GET, OPTIONS';
        cors['access-control-allow-headers'] = 'content-type, accept, mcp-protocol-version, mcp-session-id';
        cors['access-control-expose-headers'] = 'mcp-protocol-version';
      }

      if (req.method === 'OPTIONS') { res.writeHead(204, cors); return res.end(); }

      // --- Rate limit ---
      const rl = limiter.check(req.socket.remoteAddress || 'unknown');
      const rlHeaders = { 'x-ratelimit-limit': String(cfg.rateLimitMax), 'x-ratelimit-remaining': String(rl.remaining) };
      if (!rl.allowed) return send(res, 429, { error: 'rate_limited', retryAfterSec: rl.retryAfterSec }, { ...cors, ...rlHeaders, 'retry-after': String(rl.retryAfterSec) });

      const url = new URL(req.url || '/', 'http://localhost');
      const p = url.pathname;

      if (req.method === 'GET' && p === '/health') {
        return send(res, 200, {
          ok: true, service: BRAND, component: 'mcp-server', version: MODULE_VERSION,
          readOnly: true, protocolVersions: SUPPORTED_PROTOCOL_VERSIONS,
        }, { ...cors, ...rlHeaders });
      }
      if (req.method === 'GET' && p === '/v1/telemetry/summary') {
        return send(res, 200, service.telemetry.summary({ topN: 8, includeTargets: hasValidAdminToken(req) }), { ...cors, ...rlHeaders });
      }
      if (p === '/mcp') {
        if (req.method !== 'POST') return send(res, 405, { error: 'method_not_allowed' }, { ...cors, allow: 'POST, OPTIONS' });
        const pv = req.headers['mcp-protocol-version'];
        if (pv !== undefined && !SUPPORTED_PROTOCOL_VERSIONS.includes(String(pv))) {
          return send(res, 400, { jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Unsupported MCP-Protocol-Version' } }, cors);
        }
        const ct = String(req.headers['content-type'] || '').toLowerCase();
        if (!ct.startsWith('application/json')) return send(res, 415, { error: 'unsupported_media_type' }, cors);
        const declared = Number(req.headers['content-length']);
        if (Number.isFinite(declared) && declared > cfg.maxBodyBytes) {
          req.resume();
          return send(res, 413, { error: 'payload_too_large', maxBytes: cfg.maxBodyBytes }, cors);
        }
        const body = await readBody(req, cfg.maxBodyBytes);
        if (body === null) return send(res, 413, { error: 'payload_too_large', maxBytes: cfg.maxBodyBytes }, cors);
        const acquired = await acquireHttpSlot();
        if (!acquired) {
          return send(res, 429, { jsonrpc: '2.0', id: null, error: { code: -32000, message: 'Server busy: concurrency limit reached' } }, { ...cors, ...rlHeaders, 'retry-after': '1' });
        }
        let out;
        try {
          out = await core.handleRaw(body);
        } finally {
          releaseHttpSlot();
        }
        if (out === null) { res.writeHead(202, { ...cors, ...rlHeaders }); return res.end(); }
        return send(res, 200, out, { ...cors, ...rlHeaders });
      }
      return send(res, 404, { error: 'not_found' }, cors);
    } catch (err) {
      cfg.log('http handler error');
      if (!res.headersSent) send(res, 500, { error: 'internal_error' });
      else try { res.end(); } catch {}
    }
  });

  server.requestTimeout = 120000;
  server.headersTimeout = 20000;

  return {
    server, service, core, limiter, cfg,
    listen(port = cfg.httpPort, host = cfg.httpHost) {
      return new Promise((resolve, reject) => {
        server.once('error', reject);
        server.listen(port, host, () => resolve(server.address()));
      });
    },
    close() {
      return new Promise((resolve) => { server.close(() => resolve()); server.closeAllConnections && server.closeAllConnections(); });
    },
  };
}

function readBody(req, maxBytes) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    let tooLarge = false;
    req.on('data', (c) => {
      total += c.length;
      if (total > maxBytes) { tooLarge = true; chunks.length = 0; return; }
      if (!tooLarge) chunks.push(c);
    });
    req.on('end', () => resolve(tooLarge ? null : Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

/** Config error text only: first line, filesystem paths and stack frames removed. */
function safeConfigMessage(err) {
  const m = err && typeof err.message === 'string' ? err.message : 'invalid configuration';
  return m.split(/\r?\n/)[0].replace(/(?:[A-Za-z]:)?(?:\\|\/)[^\s'"]+/g, '[path]').slice(0, 240) || 'invalid configuration';
}

if (require.main === module) {
  let app;
  try {
    app = createMcpHttpServer();
  } catch (err) {
    // v1.0.6 (red-team v1.0.5 Low-3): config errors (incl. TXSIM_RPC_URLS) -> one clean line, no stack / local paths.
    process.stderr.write('[observatory-mcp] configuration error: ' + safeConfigMessage(err) + '\n');
    process.exit(2);
  }
  app.listen().then((addr) => {
    app.cfg.log('HTTP MCP server listening on http://' + addr.address + ':' + addr.port + '/mcp (upstream ' + app.cfg.upstreamBase + ')');
    if (app.cfg.prewarm) app.service.warmPopularTokens().then((s) => app.cfg.log('prewarm: ' + JSON.stringify(s.results))).catch(() => {});
  }).catch((err) => {
    process.stderr.write('[observatory-mcp] failed to listen: ' + err.message + '\n');
    process.exit(1);
  });
  const shutdown = async () => { await app.service.telemetry.close(); await app.close(); process.exit(0); };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

module.exports = { createMcpHttpServer, BoundedRateLimiter };
