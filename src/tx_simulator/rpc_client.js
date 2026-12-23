'use strict';

/**
 * SSRF-safe, read-only JSON-RPC client for Shibarium (Chain ID 109).
 *  - fixed allowlist of RPC origins (validated in config.validateRpcUrl)
 *  - automatic failover primary -> backup on transport / timeout / invalid-response errors
 *  - strict per-call timeout, response size cap, no redirects
 *  - strict JSON-RPC 2.0 response validation
 *  - method allowlist: write/send methods are hard-blocked before any network I/O
 */

const { READ_ONLY_METHODS, CHAIN_ID_HEX } = require('./config');

const ALLOWED = new Set(READ_ONLY_METHODS);

class RpcError extends Error {
  constructor(code, message, details = {}) {
    super(message);
    this.name = 'RpcError';
    this.code = code;
    Object.assign(this, details);
  }
}

class ReadOnlyRpcClient {
  constructor(cfg) {
    this.cfg = cfg;
    this.urls = cfg.rpcUrls.slice();
    this.fetchImpl = cfg.fetchImpl;
    this.timeoutMs = cfg.rpcTimeoutMs;
    this.maxResponseBytes = cfg.maxResponseBytes;
    this.nextId = 1;
    this.stats = { calls: 0, ok: 0, rpcErrors: 0, transportErrors: 0, timeouts: 0, failovers: 0, blockedMethods: 0, invalidResponses: 0 };
    this.chainIdChecked = new Map();
    this.chainIdInflight = new Map(); // v1.0.1 (Low-2): share one in-flight eth_chainId verification per endpoint
  }

  static isAllowedMethod(method) {
    return typeof method === 'string' && ALLOWED.has(method);
  }

  endpointLabels() {
    return this.urls.map((u, i) => ({ index: i, host: new URL(u).host, local: new URL(u).hostname === '127.0.0.1' }));
  }

  /** Single attempt against one endpoint. */
  async _attempt(url, method, params, timeoutMs) {
    const id = this.nextId++;
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), timeoutMs);
    const started = Date.now();
    try {
      let res;
      try {
        res = await this.fetchImpl(url, {
          method: 'POST',
          headers: { 'content-type': 'application/json', accept: 'application/json' },
          body: JSON.stringify({ jsonrpc: '2.0', id, method, params }),
          signal: ctrl.signal,
          redirect: 'error',
        });
      } catch (e) {
        if (ctrl.signal.aborted || (e && e.name === 'AbortError')) {
          this.stats.timeouts++;
          throw new RpcError('RPC_TIMEOUT', 'RPC request timed out', { transport: true });
        }
        this.stats.transportErrors++;
        throw new RpcError('RPC_UNREACHABLE', 'RPC endpoint unreachable', { transport: true });
      }
      if (!res || typeof res.status !== 'number') throw new RpcError('RPC_BAD_RESPONSE', 'invalid fetch response', { transport: true });
      if (res.status < 200 || res.status >= 300) {
        this.stats.transportErrors++;
        throw new RpcError('RPC_HTTP_ERROR', 'RPC endpoint returned HTTP ' + res.status, { transport: true, httpStatus: res.status });
      }
      const text = await this._readBounded(res, ctrl);
      let json;
      try { json = JSON.parse(text); } catch {
        this.stats.invalidResponses++;
        throw new RpcError('RPC_BAD_RESPONSE', 'RPC response is not valid JSON', { transport: true });
      }
      if (!json || typeof json !== 'object' || Array.isArray(json)) {
        this.stats.invalidResponses++;
        throw new RpcError('RPC_BAD_RESPONSE', 'RPC response is not a JSON-RPC object', { transport: true });
      }
      if (json.jsonrpc !== '2.0') {
        this.stats.invalidResponses++;
        throw new RpcError('RPC_BAD_RESPONSE', 'RPC response is not JSON-RPC 2.0', { transport: true });
      }
      if (json.id !== id && String(json.id) !== String(id)) {
        this.stats.invalidResponses++;
        throw new RpcError('RPC_BAD_RESPONSE', 'RPC response id mismatch', { transport: true });
      }
      const hasResult = Object.prototype.hasOwnProperty.call(json, 'result');
      const hasError = Object.prototype.hasOwnProperty.call(json, 'error') && json.error !== null;
      if (hasResult === hasError) {
        this.stats.invalidResponses++;
        throw new RpcError('RPC_BAD_RESPONSE', 'RPC response must contain exactly one of result or error', { transport: true });
      }
      if (hasError) {
        const err = json.error;
        if (typeof err !== 'object' || typeof err.code !== 'number') {
          this.stats.invalidResponses++;
          throw new RpcError('RPC_BAD_RESPONSE', 'RPC error object is malformed', { transport: true });
        }
        this.stats.rpcErrors++;
        const msg = typeof err.message === 'string' ? err.message.slice(0, 200) : 'RPC error';
        throw new RpcError('RPC_ERROR', msg, { rpcCode: err.code, rpcData: typeof err.data === 'string' ? err.data.slice(0, 200000) : undefined });
      }
      this.stats.ok++;
      return { result: json.result, latencyMs: Date.now() - started };
    } finally {
      clearTimeout(timer);
    }
  }

  async _readBounded(res, ctrl) {
    if (!res.body || typeof res.body.getReader !== 'function') {
      const t = await res.text();
      if (Buffer.byteLength(t) > this.maxResponseBytes) throw new RpcError('RPC_BAD_RESPONSE', 'RPC response too large', { transport: true });
      return t;
    }
    const reader = res.body.getReader();
    const chunks = [];
    let total = 0;
    for (;;) {
      let r;
      try { r = await reader.read(); } catch (e) {
        if (ctrl.signal.aborted) { this.stats.timeouts++; throw new RpcError('RPC_TIMEOUT', 'RPC request timed out', { transport: true }); }
        throw new RpcError('RPC_UNREACHABLE', 'RPC response stream failed', { transport: true });
      }
      if (r.done) break;
      total += r.value.byteLength;
      if (total > this.maxResponseBytes) {
        try { await reader.cancel(); } catch {}
        this.stats.invalidResponses++;
        throw new RpcError('RPC_BAD_RESPONSE', 'RPC response too large', { transport: true });
      }
      chunks.push(Buffer.from(r.value));
    }
    return Buffer.concat(chunks).toString('utf8');
  }

  async _ensureChainId(url) {
    if (!this.cfg.verifyChainId) return;
    if (this.chainIdChecked.get(url)) return;
    let p = this.chainIdInflight.get(url);
    if (!p) {
      p = (async () => {
        const { result } = await this._attempt(url, 'eth_chainId', [], this.timeoutMs);
        if (typeof result !== 'string' || result.toLowerCase() !== CHAIN_ID_HEX) {
          throw new RpcError('RPC_WRONG_CHAIN', 'RPC endpoint is not Shibarium Chain ID 109', { transport: true });
        }
        this.chainIdChecked.set(url, true);
      })();
      this.chainIdInflight.set(url, p);
      const clear = () => { if (this.chainIdInflight.get(url) === p) this.chainIdInflight.delete(url); };
      p.then(clear, clear);
    }
    return p;
  }

  /**
   * Call a read-only method with failover. Returns { result, endpointIndex, latencyMs }.
   * Application-level RPC errors (e.g. "execution reverted", "method not available") are NOT retried
   * on the backup unless opts.failoverOnRpcError is set.
   */
  async call(method, params = [], opts = {}) {
    if (!ReadOnlyRpcClient.isAllowedMethod(method)) {
      this.stats.blockedMethods++;
      throw new RpcError('RPC_METHOD_BLOCKED', 'method is not on the read-only allowlist');
    }
    if (!Array.isArray(params)) throw new RpcError('RPC_BAD_PARAMS', 'params must be an array');
    this.stats.calls++;
    const timeoutMs = opts.timeoutMs ?? this.timeoutMs;
    let lastErr = null;
    for (let i = 0; i < this.urls.length; i++) {
      const url = this.urls[i];
      try {
        if (method !== 'eth_chainId') await this._ensureChainId(url);
        const r = await this._attempt(url, method, params, timeoutMs);
        if (i > 0) this.stats.failovers++;
        return { result: r.result, endpointIndex: i, latencyMs: r.latencyMs };
      } catch (e) {
        lastErr = e;
        const retryable = e.transport || (opts.failoverOnRpcError && e.code === 'RPC_ERROR');
        if (!retryable) throw e;
      }
    }
    throw lastErr || new RpcError('RPC_UNREACHABLE', 'no RPC endpoint available', { transport: true });
  }

  /** Like call, but never throws: returns { ok, result | error }. */
  async tryCall(method, params = [], opts = {}) {
    try {
      const r = await this.call(method, params, opts);
      return { ok: true, ...r };
    } catch (e) {
      return { ok: false, error: { code: e.code || 'RPC_ERROR', message: String(e.message || e).slice(0, 200), rpcCode: e.rpcCode, rpcData: e.rpcData } };
    }
  }
}

module.exports = { ReadOnlyRpcClient, RpcError };
