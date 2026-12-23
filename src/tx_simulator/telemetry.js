'use strict';

/**
 * Privacy-safe usage telemetry: counts, latencies, error codes, risk levels, queried target contracts.
 * Never records IP addresses, User-Agent, headers, sender (from) addresses or any personal data.
 * All structures are bounded.
 */

const { MODULE_ID, MODULE_VERSION, LIMITS } = require('./config');

class RingBuffer {
  constructor(capacity) { this.capacity = capacity; this.buf = []; this.i = 0; }
  push(v) {
    if (this.buf.length < this.capacity) this.buf.push(v);
    else { this.buf[this.i] = v; this.i = (this.i + 1) % this.capacity; }
  }
  values() { return this.buf.slice(); }
  get length() { return this.buf.length; }
}

function percentile(arr, p) {
  if (!arr.length) return null;
  const s = arr.slice().sort((a, b) => a - b);
  const idx = Math.min(s.length - 1, Math.max(0, Math.ceil((p / 100) * s.length) - 1));
  return Math.round(s[idx] * 1000) / 1000;
}

class Telemetry {
  constructor({ now = () => Date.now(), maxTargets = LIMITS.telemetryMaxTargets, ring = LIMITS.latencyRing } = {}) {
    this.now = now;
    this.startedAt = now();
    this.maxTargets = maxTargets;
    this.total = 0;
    this.byOperation = {};
    this.byTransport = {};
    this.errors = 0;
    this.byErrorCode = {};
    this.byRiskLevel = {};
    this.warningCounts = {};
    this.cacheHits = 0;
    this.latencies = new RingBuffer(ring);
    this.targets = new Map(); // contract address -> count (bounded LRU)
    this.targetEvictions = 0;
  }

  record({ operation, transport = 'direct', latencyMs, ok, errorCode, riskLevel, warnings, target, cacheHit }) {
    this.total++;
    this.byOperation[operation] = (this.byOperation[operation] || 0) + 1;
    this.byTransport[transport] = (this.byTransport[transport] || 0) + 1;
    if (Number.isFinite(latencyMs)) this.latencies.push(latencyMs);
    if (!ok) {
      this.errors++;
      const c = String(errorCode || 'UNKNOWN').slice(0, 40);
      this.byErrorCode[c] = (this.byErrorCode[c] || 0) + 1;
    }
    if (riskLevel) this.byRiskLevel[riskLevel] = (this.byRiskLevel[riskLevel] || 0) + 1;
    if (Array.isArray(warnings)) for (const w of warnings) {
      const c = String(w && w.code ? w.code : w).slice(0, 48);
      this.warningCounts[c] = (this.warningCounts[c] || 0) + 1;
    }
    if (cacheHit) this.cacheHits++;
    if (typeof target === 'string' && /^0x[0-9a-fA-F]{40}$/.test(target)) {
      const k = target.toLowerCase();
      const prev = this.targets.get(k) || 0;
      if (prev) this.targets.delete(k);
      this.targets.set(k, prev + 1);
      while (this.targets.size > this.maxTargets) {
        this.targets.delete(this.targets.keys().next().value);
        this.targetEvictions++;
      }
    }
  }

  summary() {
    const lat = this.latencies.values();
    const top = [...this.targets.entries()].sort((a, b) => b[1] - a[1]).slice(0, 10).map(([address, count]) => ({ address, count }));
    return {
      module: MODULE_ID,
      version: MODULE_VERSION,
      privacy: 'counts only; no IP addresses, no headers, no sender addresses, no personal data',
      sinceMs: this.startedAt,
      uptimeSec: Math.round((this.now() - this.startedAt) / 1000),
      totalRequests: this.total,
      byOperation: { ...this.byOperation },
      byTransport: { ...this.byTransport },
      errors: this.errors,
      errorRate: this.total ? Math.round((this.errors / this.total) * 10000) / 10000 : 0,
      errorCodes: { ...this.byErrorCode },
      cacheHits: this.cacheHits,
      byRiskLevel: { ...this.byRiskLevel },
      warningCounts: { ...this.warningCounts },
      latencyMs: { samples: lat.length, p50: percentile(lat, 50), p95: percentile(lat, 95), max: lat.length ? Math.max(...lat) : null },
      topQueriedContracts: top,
      trackedContracts: this.targets.size,
      bounds: { latencyRingBuffer: this.latencies.capacity, maxContractKeys: this.maxTargets },
    };
  }
}

module.exports = { Telemetry, RingBuffer, percentile };
