#!/usr/bin/env node
'use strict';
/*
 * SHIBARIUM OBSERVATORY — Proof of Observation heartbeat log verifier (standalone, zero dependencies).
 *
 *   node scripts/verify_heartbeat.js [logs/heartbeat.json]
 *
 * Exit code 0 = PASS (chain intact), non-zero = FAIL (tampered, malformed, or unreadable).
 *
 * Canonical form ("sorted-keys-compact-json-utf8-sha256"):
 *   entryHash = SHA-256( UTF-8( compact JSON of the entry WITHOUT "entryHash",
 *                              keys sorted lexicographically by ASCII code point, no whitespace ) )
 *   entries[0].prevHash = null ; entries[i].prevHash = entries[i-1].entryHash
 * See docs/HEARTBEAT_VERIFICATION.md.
 */
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const DEFAULT_FILE = path.resolve(__dirname, '..', 'logs', 'heartbeat.json');
const ALLOWED_SOURCES = ['rpc.shibarium.shib.io', 'www.shibrpc.com'];
const MAX_FILE_BYTES = 8 * 1024 * 1024;
const TOP_KEYS = ['canonicalSpec', 'chain', 'chainName', 'entries', 'hashAlgorithm', 'schemaVersion'];
const TOP_META = {
  schemaVersion: 1,
  chain: 'eip155:109',
  chainName: 'Shibarium Mainnet',
  canonicalSpec: 'sorted-keys-compact-json-utf8-sha256',
  hashAlgorithm: 'SHA-256',
};
const ENTRY_KEYS = ['blockNumber', 'date', 'entryHash', 'gasGwei', 'level', 'logNumber', 'observedAt', 'prevHash', 'source'];
const LEVELS = ['green', 'amber', 'gray'];
const HEX64 = /^[0-9a-f]{64}$/;
const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;
const ISO_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
const GWEI_RE = /^(0|[1-9]\d{0,12})(\.\d{1,9})?$/;
const SOURCE_RE = /^[a-z0-9.-]{1,253}$/;

function canonical(v) {
  if (v === null) return 'null';
  if (Array.isArray(v)) return '[' + v.map(canonical).join(',') + ']';
  if (typeof v === 'object') return '{' + Object.keys(v).sort().map((k) => JSON.stringify(k) + ':' + canonical(v[k])).join(',') + '}';
  if (typeof v === 'number' && !Number.isFinite(v)) throw new Error('non-finite number');
  return JSON.stringify(v);
}
function hashInput(entry) {
  const body = {};
  for (const k of Object.keys(entry)) if (k !== 'entryHash') body[k] = entry[k];
  return canonical(body);
}
function entryHashOf(entry) {
  return crypto.createHash('sha256').update(Buffer.from(hashInput(entry), 'utf8')).digest('hex');
}
function isPlainObject(x) { return !!x && typeof x === 'object' && !Array.isArray(x); }
function sameKeys(obj, expected) {
  const ks = Object.keys(obj).sort();
  return ks.length === expected.length && ks.every((k, i) => k === expected[i]);
}
function jstDateOf(iso) {
  const t = Date.parse(iso);
  return Number.isFinite(t) ? new Date(t + 9 * 3600 * 1000).toISOString().slice(0, 10) : null;
}
function validDate(s) {
  if (typeof s !== 'string' || !DATE_RE.test(s)) return false;
  const d = new Date(s + 'T00:00:00Z');
  return Number.isFinite(d.getTime()) && d.toISOString().slice(0, 10) === s;
}

function verifyDocument(doc) {
  const errors = [];
  const err = (index, code, message) => errors.push({ index, code, message });
  if (!isPlainObject(doc)) { err(null, 'TOP_NOT_OBJECT', 'top level must be a JSON object'); return { ok: false, errors, count: 0, headHash: null }; }
  if (!sameKeys(doc, TOP_KEYS)) err(null, 'TOP_KEYS', 'unexpected or missing top-level keys');
  for (const k of Object.keys(TOP_META)) if (doc[k] !== TOP_META[k]) err(null, 'TOP_META', 'invalid metadata field: ' + k);
  if (!Array.isArray(doc.entries) || doc.entries.length === 0) {
    err(null, 'ENTRIES', 'entries must be a non-empty array');
    return { ok: false, errors, count: 0, headHash: null };
  }
  const dates = new Set();
  let prev = null;
  let prevTime = -Infinity;
  let prevBlock = -1;
  doc.entries.forEach((e, i) => {
    const n = i + 1;
    if (!isPlainObject(e)) { err(i, 'ENTRY_NOT_OBJECT', 'entry must be an object'); return; }
    if (!sameKeys(e, ENTRY_KEYS)) err(i, 'ENTRY_KEYS', 'unexpected or missing entry keys');
    if (e.logNumber !== n) err(i, 'LOG_NUMBER', 'logNumber must be ' + n);
    if (!(typeof e.blockNumber === 'number' && Number.isSafeInteger(e.blockNumber) && e.blockNumber > 0)) err(i, 'BLOCK_NUMBER', 'blockNumber must be a positive safe integer');
    else if (e.blockNumber < prevBlock) err(i, 'BLOCK_REGRESSION', 'blockNumber went backwards');
    if (typeof e.gasGwei !== 'string' || !GWEI_RE.test(e.gasGwei)) err(i, 'GAS_GWEI', 'gasGwei must be a non-negative decimal string');
    if (!LEVELS.includes(e.level)) err(i, 'LEVEL', 'level must be one of ' + LEVELS.join('/'));
    if (typeof e.source !== 'string' || !SOURCE_RE.test(e.source) || !ALLOWED_SOURCES.includes(e.source)) err(i, 'SOURCE', 'source must be an allowlisted RPC host');
    let t = NaN;
    if (typeof e.observedAt !== 'string' || !ISO_RE.test(e.observedAt) || !Number.isFinite(Date.parse(e.observedAt))) err(i, 'OBSERVED_AT', 'observedAt must be UTC ISO-8601 with milliseconds');
    else {
      t = Date.parse(e.observedAt);
      if (new Date(t).toISOString() !== e.observedAt) err(i, 'OBSERVED_AT', 'observedAt is not a real timestamp');
      if (t < prevTime) err(i, 'TIME_REGRESSION', 'observedAt went backwards');
    }
    if (!validDate(e.date)) err(i, 'DATE', 'date must be a real YYYY-MM-DD');
    else {
      if (dates.has(e.date)) err(i, 'DUPLICATE_DATE', 'duplicate date ' + e.date);
      dates.add(e.date);
      if (Number.isFinite(t) && jstDateOf(e.observedAt) !== e.date) err(i, 'DATE_MISMATCH', 'date is not the JST date of observedAt');
    }
    if (i === 0) { if (e.prevHash !== null) err(i, 'PREV_HASH', 'first prevHash must be null'); }
    else if (typeof e.prevHash !== 'string' || !HEX64.test(e.prevHash) || e.prevHash !== prev) err(i, 'PREV_HASH', 'prevHash does not link to the previous entryHash');
    if (typeof e.entryHash !== 'string' || !HEX64.test(e.entryHash)) err(i, 'ENTRY_HASH_FORMAT', 'entryHash must be 64 lowercase hex chars');
    else {
      let h = null;
      try { h = entryHashOf(e); } catch (x) { h = null; }
      if (h !== e.entryHash) err(i, 'ENTRY_HASH_MISMATCH', 'entryHash does not match the recomputed SHA-256');
    }
    prev = typeof e.entryHash === 'string' ? e.entryHash : null;
    if (Number.isFinite(t)) prevTime = t;
    if (typeof e.blockNumber === 'number') prevBlock = e.blockNumber;
  });
  const last = doc.entries[doc.entries.length - 1];
  return { ok: errors.length === 0, errors, count: doc.entries.length, headHash: isPlainObject(last) && typeof last.entryHash === 'string' ? last.entryHash : null };
}

function main(argv) {
  const file = argv[0] || DEFAULT_FILE;
  let doc;
  try {
    const st = fs.lstatSync(file);
    if (!st.isFile()) { console.log('FAIL NOT_A_FILE: heartbeat path is not a regular file'); return 1; }
    if (st.size > MAX_FILE_BYTES) { console.log('FAIL FILE_TOO_LARGE: heartbeat file too large'); return 1; }
    doc = JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch (e) {
    console.log('FAIL ' + (e && e.code === 'ENOENT' ? 'FILE_NOT_FOUND' : 'UNREADABLE_OR_BAD_JSON') + ': cannot read heartbeat file as JSON');
    return 1;
  }
  const v = verifyDocument(doc);
  if (v.ok) { console.log('PASS entries=' + v.count + ' headHash=' + v.headHash); return 0; }
  for (const e of v.errors) console.log('FAIL ' + (e.index === null ? 'top' : 'entry[' + e.index + ']') + ' ' + e.code + ': ' + e.message);
  return 1;
}

module.exports = { canonical, hashInput, entryHashOf, verifyDocument };
if (require.main === module) process.exitCode = main(process.argv.slice(2));
