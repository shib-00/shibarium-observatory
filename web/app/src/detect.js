/* SHIBARIUM OBSERVATORY — single input auto-detection (address / URL / tx hash / calldata / JSON). */
(function (root) {
  'use strict';
// ---- secret-shape detection with normalization (red-team sprint Med-1 / Med-2 / Med-3) ----
// Detects private-key shapes (64 hex) and seed-phrase shapes (>= 12 latin words) even when disguised:
// NFKC variants, zero-width / format characters, NBSP / full-width spaces, 0X prefix, "key:" prefixes,
// hyphen/colon/space separated hex, numbered ("1. word", "1) word"), comma / Japanese comma separated seeds,
// and secrets embedded in URL paths / query values / fragments or nested inside JSON strings and keys.
var SECRET_WORDS_MIN = 12;
function normSecret(s) {
  s = String(s == null ? '' : s);
  try { s = s.normalize('NFKC'); } catch (e) { /* old engines: continue without NFKC */ }
  return s.replace(/[\u00AD\u180E\u200B-\u200F\u2028-\u202E\u2060-\u2064\uFEFF]/g, '')
    .replace(/[\u00A0\u1680\u2000-\u200A\u202F\u205F\u3000]/g, ' ');
}
function decodeLoose(s) {
  var cur = String(s);
  for (var i = 0; i < 2; i++) {
    var d = cur.replace(/(?:%[0-9a-fA-F]{2})+/g, function (m) { try { return decodeURIComponent(m); } catch (e) { return m.replace(/%([0-7][0-9a-fA-F])/g, function (mm, h) { return String.fromCharCode(parseInt(h, 16)); }); } });
    d = d.replace(/\+/g, ' ');
    if (d === cur) break;
    cur = d;
  }
  return cur;
}
function keyShapeIn(s) {
  // isolated 64 hex digits, optional 0x/0X prefix
  if (/(^|[^0-9a-zA-Z])(0[xX])?[0-9a-fA-F]{64}(?![0-9a-zA-Z])/.test(s)) return true;
  // hex groups separated by punctuation / whitespace (- _ . : | / \ , ; spaces, unicode hyphens),
  // even by a single separator (e.g. one NBSP or newline in the middle): total exactly 64 hex digits
  var re = /(^|[^0-9a-zA-Z])((?:0[xX])?[0-9a-fA-F]{1,64}(?:[-_.:|/\\,;\s\u2010-\u2015\u2212\u30FB]+(?:0[xX])?[0-9a-fA-F]{1,64})+)(?![0-9a-zA-Z])/g, m;
  while ((m = re.exec(s))) {
    var body = m[2].replace(/0[xX]/g, '');
    if (body.replace(/[^0-9a-fA-F]/g, '').length === 64) return true;
  }
  return false;
}
function seedShapeIn(s) {
  var t = s.replace(/[,;\u3001\uFF0C\u3002|\/]+/g, ' ')
    .replace(/([a-zA-Z])[_.\u30FB]+(?=[a-zA-Z])/g, '$1 ')
    .replace(/(^|\s)[\(\[]?\d{1,2}[.):\]\uFF09]+(?=\s|[a-zA-Z])/g, ' ')
    .replace(/(^|\s)\d{1,2}(?=\s)/g, ' ');
  var toks = t.split(/\s+/).filter(function (w) { return w.length > 0; });
  var run = 0;
  for (var i = 0; i < toks.length; i++) {
    var w = toks[i].replace(/^[^a-zA-Z]+|[^a-zA-Z]+$/g, '');
    if (w && /^[a-zA-Z]+$/.test(w)) { run++; if (run >= SECRET_WORDS_MIN) return true; }
    else run = 0;
  }
  return false;
}
function textHasSecret(s) {
  var n = normSecret(s);
  if (keyShapeIn(n) || seedShapeIn(n)) return true;
  var d = normSecret(decodeLoose(n));
  if (d !== n && (keyShapeIn(d) || seedShapeIn(d))) return true;
  return false;
}
function urlPartsHaveSecret(s, depth) {
  var n = normSecret(decodeLoose(s));
  if (!/(^|[\s"'(<])(https?:\/\/)?[a-z0-9-]+(\.[a-z0-9-]+)+([\/?#:]|$)/i.test(n) && !/^[a-z][a-z0-9+.-]*:\/\//i.test(n)) return false;
  var parts = n.split(/[\/?&#=;]/);
  for (var i = 0; i < parts.length; i++) {
    var p = parts[i];
    if (!p) continue;
    if (textHasSecret(p)) return true;
    // query values may use + or %20 as word separators
    if (textHasSecret(p.replace(/\+/g, ' '))) return true;
  }
  return false;
}
function jsonHasSecret(v, depth) {
  if (depth > 12) return true; // too deep to inspect: fail closed
  if (typeof v === 'string') return textHasSecret(v) || urlPartsHaveSecret(v, depth) || nestedJsonHasSecret(v, depth + 1);
  if (Array.isArray(v)) { for (var i = 0; i < v.length; i++) if (jsonHasSecret(v[i], depth + 1)) return true; return false; }
  if (v && typeof v === 'object') {
    for (var k in v) { if (!Object.prototype.hasOwnProperty.call(v, k)) continue; if (textHasSecret(k) || jsonHasSecret(v[k], depth + 1)) return true; }
  }
  return false;
}
function nestedJsonHasSecret(s, depth) {
  var t = normSecret(s).trim();
  if (!/^[\{\[]/.test(t)) return false;
  try { return jsonHasSecret(JSON.parse(t), depth); } catch (e) { return false; }
}
function hasSecret(raw) {
  var s = String(raw == null ? '' : raw);
  if (!s.trim()) return false;
  if (s.length > 20000) s = s.slice(0, 20000);
  if (textHasSecret(s)) return true;
  if (urlPartsHaveSecret(s, 0)) return true;
  if (nestedJsonHasSecret(s, 0)) return true;
  return false;
}

  function detect(raw) {
    var s = String(raw == null ? '' : raw).trim();
    if (!s) return { kind: 'empty', route: null };
    if (hasSecret(raw)) return { kind: 'secret', route: null, reason: 'secret-shape' };
    // Never accept secrets: 12/15/18/21/24 words, or a 64-hex private key without 0x.
    var words = s.split(/\s+/);
    if (words.length >= 12 && words.every(function (w) { return /^[a-z]+$/i.test(w); })) return { kind: 'secret', route: null };
    // 64-hex with or without 0x has the shape of a private key: never process it (also not as a tx hash).
    if (/^(0x)?[0-9a-fA-F]{64}$/.test(s)) return { kind: 'secret', route: null, reason: 'private-key-shape' };
    if (/^0x[0-9a-fA-F]{40}$/.test(s)) return { kind: 'address', route: 'safety' };
    if (/^0x[0-9a-fA-F]{8,}$/.test(s) && s.length % 2 === 0) return { kind: 'calldata', route: 'simulate' };
    if (/^[\{\[]/.test(s)) {
      try { var j = JSON.parse(s); if (j && typeof j === 'object' && (j.to || j.data)) return { kind: 'json', route: 'simulate', json: j }; } catch (e) { /* fallthrough */ }
      return { kind: 'invalid', route: null };
    }
    if (/^https?:\/\/[^\s]+\.[^\s]+/i.test(s) || /^[a-z0-9-]+(\.[a-z0-9-]+)+(\/\S*)?$/i.test(s)) return { kind: 'url', route: 'safety' };
    return { kind: 'invalid', route: null };
  }
  var api = { detect: detect, hasSecret: hasSecret };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.SODetect = api;
})(typeof self !== 'undefined' ? self : this);
