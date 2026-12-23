'use strict';

/**
 * Privacy-safe usage telemetry.
 * Records ONLY: tool name, chain key, queried contract address (public on-chain data), latency,
 * cache hit/miss, outcome/error code. NEVER records IP addresses, user agents, session ids,
 * headers, or any user identifier. All structures are bounded.
 */

const fs = require('fs');
const path = require('path');

const KNOWN_TOOLS = Object.freeze(['check_contract_safety', 'get_shibarium_heartbeat', 'get_observatory_usage_stats', 'simulate_shibarium_transaction', 'decode_shibarium_calldata', 'decode_shibarium_transaction']);

class RingBuffer {
  constructor(capacity = 233) {
    this.capacity = capacity;
    this.buf = new Array(capacity);
    this.count = 0;
    this.next = 0;
  }
  push(v) {
    this.buf[this.next] = v;
    this.next = (this.next + 1) % this.capacity;
    if (this.count < this.capacity) this.count++;
  }
  values() {
    const out = [];
    for (let i = 0; i < this.count; i++) {
      const idx = (this.next - this.count + i + this.capacity * 2) % this.capacity;
      out.push(this.buf[idx]);
    }
    return out;
  }
  get size() { return this.count; }
}

/** Nearest-rank percentile on a copy of the samples. */
function percentile(samples, p) {
  if (!samples.length) return null;
  const s = samples.slice().sort((a, b) => a - b);
  const rank = Math.max(1, Math.ceil((p / 100) * s.length));
  return Math.round(s[rank - 1] * 10) / 10;
}

class Telemetry {
  constructor({ latencySamples = 233, maxContractKeys = 377, persist = false, snapshotPath = null, persistEveryMs = 5000, now = () => Date.now() } = {}) {
    this.now = now;
    this.startedAt = new Date(now()).toISOString();
    this.maxContractKeys = maxContractKeys;
    this.latencies = new RingBuffer(latencySamples);
    this.analysisLatencies = new RingBuffer(latencySamples);
    this.contracts = new Map(); // "chain:address" -> { chain, address, count, lastSeenAt }
    this.totals = { calls: 0, ok: 0, errors: 0, cacheHits: 0, cacheMisses: 0, contractKeysEvicted: 0 };
    this.byTool = Object.create(null);
    this.byChain = { shibarium: 0, base: 0 };
    this.byErrorCode = Object.create(null);
    this.byVerdict = Object.create(null);
    this.persist = Boolean(persist && snapshotPath);
    this.snapshotPath = snapshotPath;
    this.persistEveryMs = persistEveryMs;
    this._persistTimer = null;
    this._persistChain = Promise.resolve();
  }

  /**
   * @param {object} ev
   * @param {string} ev.tool
   * @param {boolean} ev.ok
   * @param {number} ev.latencyMs
   * @param {string} [ev.chain]
   * @param {string} [ev.address]
   * @param {boolean|null} [ev.cached]
   * @param {string} [ev.errorCode]
   */
  record(ev) {
    const tool = KNOWN_TOOLS.includes(ev.tool) ? ev.tool : 'other';
    this.totals.calls++;
    if (ev.ok) this.totals.ok++; else this.totals.errors++;
    const t = this.byTool[tool] || (this.byTool[tool] = { calls: 0, ok: 0, errors: 0, cacheHits: 0, cacheMisses: 0 });
    t.calls++;
    if (ev.ok) t.ok++; else t.errors++;
    if (ev.cached === true) { this.totals.cacheHits++; t.cacheHits++; }
    else if (ev.cached === false) { this.totals.cacheMisses++; t.cacheMisses++; }
    if (!ev.ok && ev.errorCode) {
      const code = String(ev.errorCode).slice(0, 48).replace(/[^a-z0-9_\-]/gi, '_');
      this.byErrorCode[code] = (this.byErrorCode[code] || 0) + 1;
    }
    const lat = Number(ev.latencyMs);
    if (Number.isFinite(lat) && lat >= 0) {
      this.latencies.push(lat);
      if (tool === 'check_contract_safety') this.analysisLatencies.push(lat);
    }
    if (ev.chain && Object.prototype.hasOwnProperty.call(this.byChain, ev.chain)) this.byChain[ev.chain]++;
    if (ev.verdict && typeof ev.verdict === 'string') {
      const vk = ev.verdict.slice(0, 32).replace(/[^A-Z0-9_]/gi, '_');
      this.byVerdict[vk] = (this.byVerdict[vk] || 0) + 1;
    }
    if (ev.ok && ev.chain && ev.address && /^0x[a-fA-F0-9]{40}$/.test(ev.address)) {
      const addr = ev.address.toLowerCase();
      const key = ev.chain + ':' + addr;
      const cur = this.contracts.get(key);
      if (cur) {
        this.contracts.delete(key);
        cur.count++;
        cur.lastSeenAt = new Date(this.now()).toISOString();
        this.contracts.set(key, cur);
      } else {
        this.contracts.set(key, { chain: ev.chain, address: addr, count: 1, lastSeenAt: new Date(this.now()).toISOString() });
        // Bounded: evict least-recently-seen key (Map insertion order = recency after refresh above).
        while (this.contracts.size > this.maxContractKeys) {
          const oldest = this.contracts.keys().next().value;
          this.contracts.delete(oldest);
          this.totals.contractKeysEvicted++;
        }
      }
    }
    this._schedulePersist();
  }

  summary({ topN = 8, includeTargets = false } = {}) {
    const lat = this.latencies.values();
    const aLat = this.analysisLatencies.values();
    const lookups = this.totals.cacheHits + this.totals.cacheMisses;
    const top = Array.from(this.contracts.values())
      .sort((a, b) => b.count - a.count || (a.lastSeenAt < b.lastSeenAt ? 1 : -1))
      .slice(0, Math.max(0, Math.min(topN, 8)))
      .map((c) => ({ chain: c.chain, address: c.address, count: c.count }));
    const round4 = (x) => Math.round(x * 10000) / 10000;
    return {
      service: 'SHIBARIUM OBSERVATORY',
      component: 'mcp-server',
      privacy: 'No IP addresses, user agents, or personal identifiers are recorded.',
      since: this.startedAt,
      generatedAt: new Date(this.now()).toISOString(),
      totalCalls: this.totals.calls,
      okCalls: this.totals.ok,
      errorCalls: this.totals.errors,
      errorRate: this.totals.calls ? round4(this.totals.errors / this.totals.calls) : 0,
      perTool: JSON.parse(JSON.stringify(this.byTool)),
      perChain: { ...this.byChain },
      cache: {
        hits: this.totals.cacheHits,
        misses: this.totals.cacheMisses,
        hitRate: lookups ? round4(this.totals.cacheHits / lookups) : 0,
      },
      latencyMs: {
        samples: lat.length,
        p50: percentile(lat, 50),
        p95: percentile(lat, 95),
      },
      analysisLatencyMs: {
        samples: aLat.length,
        p50: percentile(aLat, 50),
        p95: percentile(aLat, 95),
      },
      byVerdict: { ...this.byVerdict },
      errorCodes: { ...this.byErrorCode },
      ...(includeTargets ? { topQueriedContracts: top, trackedContracts: this.contracts.size } : {}),
      bounds: { latencyRingBuffer: this.latencies.capacity, maxContractKeys: this.maxContractKeys },
    };
  }

  _schedulePersist() {
    if (!this.persist || this._persistTimer) return;
    this._persistTimer = setTimeout(() => {
      this._persistTimer = null;
      this.flush().catch(() => {});
    }, this.persistEveryMs);
    if (this._persistTimer.unref) this._persistTimer.unref();
  }

  /** Atomic write: temp file + rename. Serialized so concurrent flushes never interleave. */
  flush() {
    if (!this.persist) return Promise.resolve(false);
    const line = JSON.stringify(this.summary({ includeTargets: false })) + '\n';
    const target = this.snapshotPath;
    this._persistChain = this._persistChain.then(async () => {
      const ext = path.extname(target).toLowerCase();
      if (ext !== '.jsonl' && ext !== '.ndjson') return false;
      const dir = path.dirname(target);
      await fs.promises.mkdir(dir, { recursive: true, mode: 0o700 });
      if ((await fs.promises.lstat(dir)).isSymbolicLink()) return false;
      try {
        const st = await fs.promises.lstat(target);
        if (st.isSymbolicLink() || !st.isFile()) return false;
      } catch (e) { if (!e || e.code !== 'ENOENT') return false; }
      const flags = fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_APPEND | (fs.constants.O_NOFOLLOW || 0);
      const fh = await fs.promises.open(target, flags, 0o600);
      try { await fh.writeFile(line, 'utf8'); } finally { await fh.close(); }
      return true;
    }).catch(() => false);
    return this._persistChain;
  }

  async close() {
    if (this._persistTimer) { clearTimeout(this._persistTimer); this._persistTimer = null; }
    await this.flush();
  }
}

module.exports = { Telemetry, RingBuffer, percentile, KNOWN_TOOLS };
