'use strict';

/**
 * Bounded LRU + TTL cache (strict maxEntries cap => no unbounded memory growth).
 * Keys are internally derived ("chain:lowercase-address"); callers cannot inject arbitrary keys
 * because inputs are validated before a key is built.
 */

class LruTtlCache {
  constructor({ maxEntries = 233, ttlMs = 377000, now = () => Date.now() } = {}) {
    if (!Number.isInteger(maxEntries) || maxEntries < 1) throw new Error('maxEntries must be a positive integer');
    if (!Number.isFinite(ttlMs) || ttlMs <= 0) throw new Error('ttlMs must be > 0');
    this.maxEntries = maxEntries;
    this.ttlMs = ttlMs;
    this.now = now;
    this.map = new Map();
    this.stats = { hits: 0, misses: 0, sets: 0, evictions: 0, expirations: 0 };
  }

  get size() { return this.map.size; }

  /** Returns { value, ageMs } on hit, or undefined on miss/expiry. */
  get(key) {
    const e = this.map.get(key);
    if (!e) { this.stats.misses++; return undefined; }
    const age = this.now() - e.storedAt;
    if (age >= this.ttlMs || age < 0) {
      this.map.delete(key);
      this.stats.expirations++;
      this.stats.misses++;
      return undefined;
    }
    // LRU refresh
    this.map.delete(key);
    this.map.set(key, e);
    this.stats.hits++;
    return { value: e.value, ageMs: age };
  }

  /** Peek without touching stats or LRU order (used by tests). */
  has(key) {
    const e = this.map.get(key);
    if (!e) return false;
    const age = this.now() - e.storedAt;
    return age < this.ttlMs && age >= 0;
  }

  set(key, value) {
    if (this.map.has(key)) this.map.delete(key);
    this.map.set(key, { value, storedAt: this.now() });
    this.stats.sets++;
    while (this.map.size > this.maxEntries) {
      const oldest = this.map.keys().next().value;
      this.map.delete(oldest);
      this.stats.evictions++;
    }
    return this;
  }

  delete(key) { return this.map.delete(key); }
  clear() { this.map.clear(); }
}

function analysisKey(chain, address) {
  return String(chain) + ':' + String(address).toLowerCase();
}

module.exports = { LruTtlCache, analysisKey };
