/* SHIBARIUM OBSERVATORY — local data (schemaVersion + migration + export/import). No secrets are ever stored. */
(function (root) {
  'use strict';
  var KEY = 'so:data';
  var SCHEMA = 1;
  var FORMAT = 'shibarium-observatory-backup';

  function defaults() {
    return { schemaVersion: SCHEMA, prefs: { lang: 'ja', theme: 'dark', canaryId: null }, history: [], lastStatus: null, updatedAt: null };
  }
  // migrations[n] upgrades schema n -> n+1. Add new steps here; never drop user data.
  var migrations = {};

  function mem() { var m = {}; return { getItem: function (k) { return m[k] === undefined ? null : m[k]; }, setItem: function (k, v) { m[k] = String(v); }, removeItem: function (k) { delete m[k]; } }; }
  function backend() {
    try { var ls = root.localStorage; ls.setItem('so:probe', '1'); ls.removeItem('so:probe'); return ls; } catch (e) { return mem(); }
  }
  var store = null;
  function S() { if (!store) store = backend(); return store; }

  function hash(str) {
    // FNV-1a 32-bit (sync, old WebView safe). Integrity check only, not security.
    var h = 0x811c9dc5;
    for (var i = 0; i < str.length; i++) { h ^= str.charCodeAt(i); h = (h + ((h << 1) + (h << 4) + (h << 7) + (h << 8) + (h << 24))) >>> 0; }
    return ('0000000' + h.toString(16)).slice(-8);
  }
  function canonical(o) {
    if (o === null || typeof o !== 'object') return JSON.stringify(o);
    if (Array.isArray(o)) return '[' + o.map(canonical).join(',') + ']';
    return '{' + Object.keys(o).sort().map(function (k) { return JSON.stringify(k) + ':' + canonical(o[k]); }).join(',') + '}';
  }

  // history element: non-null plain object with string `at` (parseable date) and string `kind`; optional fields must be strings.
  function isHistoryItem(it) {
    if (!it || typeof it !== 'object' || Array.isArray(it)) return false;
    if (typeof it.at !== 'string' || !it.at || isNaN(new Date(it.at).getTime())) return false;
    if (typeof it.kind !== 'string' || !it.kind) return false;
    var opt = ['sample', 'level', 'event'];
    for (var i = 0; i < opt.length; i++) if (it[opt[i]] !== undefined && it[opt[i]] !== null && typeof it[opt[i]] !== 'string') return false;
    return true;
  }
  // Reject backups carrying prototype-pollution keys anywhere (JSON.parse makes them own properties).
  function hasDangerousKey(x, depth) {
    if (!x || typeof x !== 'object' || depth > 20) return false;
    var keys = Object.getOwnPropertyNames(x);
    for (var i = 0; i < keys.length; i++) {
      if (keys[i] === '__proto__' || keys[i] === 'constructor' || keys[i] === 'prototype') return true;
      if (hasDangerousKey(x[keys[i]], depth + 1)) return true;
    }
    return false;
  }
  function isPlainObject(x) { return !!x && typeof x === 'object' && !Array.isArray(x); }

  function migrate(d) {
    if (!isPlainObject(d)) return defaults();
    var v = typeof d.schemaVersion === 'number' ? d.schemaVersion : 0;
    if (v > SCHEMA) { // newer data from a future version: keep as is, but never keep malformed containers
      if (!Array.isArray(d.history)) d.history = []; else d.history = d.history.filter(isHistoryItem);
      if (!isPlainObject(d.prefs)) d.prefs = defaults().prefs;
      return d;
    }
    if (v < SCHEMA) {
      try { S().setItem('so:backup:pre-migration', JSON.stringify(d)); } catch (e) {}
      while (v < SCHEMA) { d = migrations[v] ? migrations[v](d) : Object.assign(defaults(), d, { schemaVersion: v + 1 }); v++; }
    }
    var base = defaults();
    d.prefs = Object.assign(base.prefs, isPlainObject(d.prefs) ? d.prefs : {});
    // startup recovery: drop corrupted history elements instead of letting them break the settings sheet
    if (!Array.isArray(d.history)) d.history = [];
    else d.history = d.history.filter(isHistoryItem);
    return d;
  }
  migrations[0] = function (d) { d.schemaVersion = 1; return d; };

  function load() {
    var raw = null;
    try { raw = S().getItem(KEY); } catch (e) {}
    if (!raw) return defaults();
    try { return migrate(JSON.parse(raw)); } catch (e) { return defaults(); }
  }
  function save(d) {
    d.schemaVersion = d.schemaVersion || SCHEMA;
    d.updatedAt = new Date().toISOString();
    try { S().setItem(KEY, JSON.stringify(d)); return true; } catch (e) { return false; }
  }
  function addHistory(item) {
    var d = load();
    d.history.unshift(item);
    if (d.history.length > 50) d.history = d.history.slice(0, 50);
    save(d);
    return d;
  }
  function exportData() {
    var d = load();
    var payload = { prefs: d.prefs, history: d.history };
    return JSON.stringify({
      format: FORMAT, formatVersion: 1, schemaVersion: d.schemaVersion,
      exportedAt: new Date().toISOString(), encrypted: false,
      payload: payload, contentHash: hash(canonical(payload))
    }, null, 2);
  }
  function importData(text) {
    var j;
    try { j = JSON.parse(text); } catch (e) { return { ok: false, reason: 'parse' }; }
    if (typeof text === 'string' && text.length > 262144) return { ok: false, reason: 'too-large' };
    if (hasDangerousKey(j, 0)) return { ok: false, reason: 'dangerous-key' };
    if (!j || j.format !== FORMAT || typeof j.schemaVersion !== 'number' || !j.payload || typeof j.payload !== 'object') return { ok: false, reason: 'format' };
    if (j.contentHash !== hash(canonical(j.payload))) return { ok: false, reason: 'hash' };
    var p = j.payload;
    if (p.prefs && p.prefs.lang && p.prefs.lang !== 'ja' && p.prefs.lang !== 'en') return { ok: false, reason: 'prefs' };
    if (!isPlainObject(p)) return { ok: false, reason: 'payload' };
    if (p.prefs !== undefined && !isPlainObject(p.prefs)) return { ok: false, reason: 'prefs' };
    if (p.history !== undefined && p.history !== null) {
      if (!Array.isArray(p.history)) return { ok: false, reason: 'history' };
      // reject (do not silently drop) backups containing corrupted history elements
      for (var hi = 0; hi < p.history.length; hi++) if (!isHistoryItem(p.history[hi])) return { ok: false, reason: 'history-item' };
    }
    var d = load();
    var before = JSON.stringify(d);
    try { S().setItem('so:backup:pre-import', before); } catch (e) {}
    d.prefs = Object.assign(d.prefs, p.prefs || {});
    d.history = p.history ? p.history.slice(0, 50) : [];
    d = migrate(Object.assign(d, { schemaVersion: j.schemaVersion }));
    if (!save(d)) { try { S().setItem(KEY, before); } catch (e) {} return { ok: false, reason: 'save' }; }
    return { ok: true, data: d };
  }
  function clear() { try { S().removeItem(KEY); } catch (e) {} }

  var api = { KEY: KEY, SCHEMA: SCHEMA, load: load, save: save, addHistory: addHistory, exportData: exportData, importData: importData, clear: clear, hash: hash, canonical: canonical, defaults: defaults, isHistoryItem: isHistoryItem };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.SOStorage = api;
})(typeof self !== 'undefined' ? self : this);
