'use strict';

/** Bounded LRU + TTL cache. Strict maxEntries cap => no unbounded memory growth. */
class LruTtlCache {
  constructor({ maxEntries = 233, ttlMs = 3770000, now = () => Date.now() } = {}) {
    if (!Number.isInteger(maxEntries) || maxEntries < 1) throw new Error('maxEntries must be a positive integer');
    if (!Number.isFinite(ttlMs) || ttlMs <= 0) throw new Error('ttlMs must be > 0');
    this.maxEntries = maxEntries;
    this.ttlMs = ttlMs;
    this.now = now;
    this.map = new Map();
    this.stats = { hits: 0, misses: 0, sets: 0, evictions: 0, expirations: 0 };
  }
  get size() { return this.map.size; }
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
    this.map.delete(key);
    this.map.set(key, e);
    this.stats.hits++;
    return { value: e.value, ageMs: age };
  }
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
      this.map.delete(this.map.keys().next().value);
      this.stats.evictions++;
    }
    return this;
  }
  delete(key) { return this.map.delete(key); }
  clear() { this.map.clear(); }
}

module.exports = { LruTtlCache };
