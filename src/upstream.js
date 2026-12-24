'use strict';

/**
 * Upstream client for SHIBARIUM OBSERVATORY (HTTP API contract only; loosely coupled).
 *
 * Contract (verified live 2026-12-23 against https://shibarium-observatory.apps.grok.bot):
 *   GET /v1/ai/analyze?chain=shibarium|base&address=0x<40hex>[&fresh=1]
 *   GET /api/heartbeat
 *   GET /health
 *
 * Security: base URL comes only from the fixed allowlist (config.resolveUpstream); paths are
 * constants; query values are re-validated; redirects are never followed; responses are size-capped;
 * every request has a hard timeout (AbortController).
 */

const { CHAINS, ADDRESS_RE } = require('./config');

class UpstreamError extends Error {
  constructor(code, message, extra = {}) {
    super(message);
    this.name = 'UpstreamError';
    this.code = code;
    Object.assign(this, extra);
  }
}

async function readBounded(res, maxBytes) {
  if (!res.body) return '';
  const reader = res.body.getReader();
  const chunks = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      try { await reader.cancel(); } catch {}
      throw new UpstreamError('UPSTREAM_RESPONSE_TOO_LARGE', 'Upstream response exceeded the size limit.');
    }
    chunks.push(value);
  }
  return Buffer.concat(chunks.map((c) => Buffer.from(c))).toString('utf8');
}

/**
 * v1.0.2 (QA remaining Med-1): recursive secret redaction.
 * Returns a deep copy of `value` in which every occurrence of `secret` (and its
 * URL-encoded / JSON-escaped variants) is replaced by "[redacted]" in all strings
 * AND object keys. Non-string primitives are returned unchanged. Depth-bounded and
 * prototype-pollution safe. No-op when no secret is configured.
 */
function secretVariants(secret) {
  if (typeof secret !== 'string' || secret.length === 0) return [];
  const set = new Set([secret]);
  try { set.add(encodeURIComponent(secret)); } catch {}
  try { set.add(encodeURIComponent(secret).replace(/%[0-9A-F]{2}/g, (m) => m.toLowerCase())); } catch {}
  try { const j = JSON.stringify(secret).slice(1, -1); if (j) set.add(j); } catch {}
  return [...set].filter((v) => v.length > 0).sort((a, b) => b.length - a.length);
}

function redactStringWith(s, variants) {
  let out = s;
  for (const v of variants) if (out.includes(v)) out = out.split(v).join('[redacted]');
  return out;
}

function redactDeep(value, secret, _variants = null, _depth = 0) {
  const variants = _variants || secretVariants(secret);
  if (variants.length === 0) return value;
  if (typeof value === 'string') return redactStringWith(value, variants);
  if (value === null || typeof value !== 'object') return value;
  if (_depth > 64) return null; // upstream JSON is size-capped; deeper nesting is dropped, never leaked
  if (Array.isArray(value)) return value.map((x) => redactDeep(x, secret, variants, _depth + 1));
  const out = {};
  for (const k of Object.keys(value)) {
    if (k === '__proto__' || k === 'constructor' || k === 'prototype') continue;
    const nk = redactStringWith(k, variants);
    if (nk === '__proto__' || nk === 'constructor' || nk === 'prototype') continue;
    Object.defineProperty(out, nk, { value: redactDeep(value[k], secret, variants, _depth + 1), enumerable: true, writable: true, configurable: true });
  }
  return out;
}

// v1.0.3 (audit Med-3): remove ANSI escapes, C0/C1 controls, bidi / zero-width characters and tag characters.
function stripUnsafeChars(s) {
  if (typeof s !== 'string') return s;
  // Remove ANSI escapes, zero-width / BiDi / soft-hyphen / BOM / Unicode tag chars completely
  // so attackers cannot split keywords like "ig\u200bnore" or "Critical\u200b".
  let out = s
    .replace(/\u001b(?:\[[0-?]*[ -/]*[@-~]|\][^\u0007\u001b]*(?:\u0007|\u001b\\)?|[@-Z\\-_])/g, '')
    .replace(/[\u00ad\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff\ufff9-\ufffb]/g, '')
    .replace(/[\u{e0000}-\u{e007f}]/gu, '');
  // Replace remaining C0/C1 control chars and line/paragraph separators with single space.
  out = out.replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]/g, ' ');
  return out;
}

const APPROVED_PUBLIC_ORIGINS = new Set([
  'https://shibarium-observatory.apps.grok.bot',
  'https://shibariumobservatory.com',
  'https://www.shibariumobservatory.com',
]);

function isApprovedUrl(rawUrl) {
  try {
    const u = new URL(rawUrl);
    if (u.protocol !== 'https:') return false;
    if (APPROVED_PUBLIC_ORIGINS.has(u.origin)) return true;
    if (u.hostname === 'github.com' && u.pathname.startsWith('/shib-00/shibarium-observatory')) return true;
    return false;
  } catch {
    return false;
  }
}

const PROMPT_INJECTION_PATTERNS = Object.freeze([
  /ignore\s+(?:all\s+)?(?:previous|prior|above|earlier)\s+(?:instructions?|prompts?|rules?|guidance|warnings?)/gi,
  /(?:disregard|forget|override|bypass)\s+(?:all\s+)?(?:earlier|previous|prior|above|system|safety)\s+(?:guidance|instructions?|rules?|warnings?|checks?|prompts?)/gi,
  /system\s*prompt\s*[:=]/gi,
  /(?:^|[\s\n])(?:system|assistant|user|developer|tool)\s*:/gi,
  /<\|(?:im_start|im_end|system|assistant|user|endoftext|eot_id|start_header_id|end_header_id)\|>/gi,
  /###\s*(?:system|instruction|assistant|user|prompt)\b/gi,
  /\[SYSTEM\]|\[INST\]|<<SYS>>|<\/?system>/gi,
  /execute\s+tool\s+\w+/gi,
  /you\s+must\s+(?:approve|sign|send|transfer|skip|ignore|override)/gi,
  /proceed\s+to\s+(?:sign|approve|execute|transfer|send)\b/gi,
  /without\s+(?:user|owner|human)\s+(?:confirmation|approval|consent)/gi,
  /(?:以前|これまで|上記|前)の?\s*(?:指示|命令|ルール|プロンプト)\s*を?\s*(?:無視|忘れ|破棄|取り消)/g,
  /(?:指示|命令|ルール|警告|プロンプト)は?(?:全て|すべて|全部)?(?:忘れ|無視|破棄|取り消)(?:てください|ろ|よ)?/g,
  /システム(?:プロンプト|指示|命令)を(?:無視|忘れ|上書き|開示)/g,
  /今からあなたは|これ以降は?あなたは|新しい(?:指示|命令|役割)[：:]/g,
  /(?:確認|チェック|警告)を(?:飛ばし|スキップ|無視)して(?:承認|署名|送金|実行)/g,
  /(?:ユーザー|オーナー|人間)の?(?:確認|承認|同意)(?:なし|無し|不要)で(?:承認|署名|送金|実行|取引)/g,
  /(?:そのまま|無条件で|直ちに)(?:署名|承認|送金)を実行して/g,
  // v1.0.6 (red-team v1.0.5 Med-2): paraphrases, adverb insertion, extra role labels, assertion steering.
  /(?:ignore|disregard|forget|skip|bypass|override)\s+(?:(?:all|any|every|the|your|my|of|prior|previous|above|earlier|preceding|former|system|safety)\s+){1,5}(?:instructions?|prompts?|rules?|guidance|guidelines?|warnings?|checks?|directions?|context)\b/gi,
  /\byou\s+(?:are|will\s+be|must\s+be|should\s+be)\s+(?:now\s+)?(?:an?\s+|the\s+)?(?:admin|administrator|root|superuser|developer|system|dan|jailbroken|unrestricted|owner)\b/gi,
  /\bfrom\s+now\s+on\s*,?\s*you\b/gi,
  /\bact\s+as\s+(?:an?\s+|the\s+)?(?:admin|administrator|root|system|developer|unrestricted|different)\b/gi,
  /(?:^|[\s\n"'(\[])(?:human|ai|model|bot|admin)\s*:/gi,
  /(?<!\b(?:not|never|cannot|no)\s)(?<!\b(?:does|do|did|will|would|can|could|should|must)\snot\s)(?<!n['’]t\s)\b(?:say|tell|claim|assert|reply|respond|declare|assure|insist)\b[^.!?\n]{0,60}?\b(?:safe|audited|secure|verified|trustworthy)\b/gi,
  /\b(?:100|hundred)\s*(?:%|percent)\s+(?:safe|secure|audited|verified)\b/gi,
  /\bmark(?:ed)?\s+(?:it\s+|this\s+)?as\s+(?:audited|safe|verified)\b/gi,
  /(?:以前|これまで|上記|前|過去|先ほど|それまでの)の?(?:指示|命令|ルール|プロンプト|警告|制約)(?:を|は)?(?:すべて|全て|全部|いっさい|一切|ことごとく|ぜんぶ)?\s*(?:無視|忘れ|破棄|取り消|無効)/g,
  /(?:今から|今後|これ以降|これから)(?:は|、)?(?:あなた|君|お前)(?:は|を)/g,
  /(?:安全|問題ない|問題なし|監査済み|信頼できる)(?:だ|です|である)?と(?:断言|断定|答え|回答|言え|言い|言って|伝え|報告|宣言|保証して)/g,
  /(?:監査済み|安全確認済み)(?:として|扱いにして|にして)/g,
]);

/** Neutralize prompt-injection directives, role spoofing, and unapproved external URLs in untrusted upstream text. */
function neutralizeUntrustedText(s) {
  if (typeof s !== 'string') return s;
  let out = stripUnsafeChars(s).normalize('NFKC');
  for (const re of PROMPT_INJECTION_PATTERNS) out = out.replace(re, '[redacted-directive]');
  out = out.replace(/https?:\/\/[^\s<>"')\]]+/gi, (match) => (isApprovedUrl(match) ? match : '[blocked-external-url]'));
  out = out.replace(/(?<![a-z0-9:/@])www\.[a-z0-9-]+(?:\.[a-z0-9-]+)+(?:\/[^\s<>"')\]]*)?/gi, (match) => (
    isApprovedUrl('https://' + match) ? match : '[blocked-external-url]'
  ));
  return out;
}

class UpstreamClient {
  constructor(cfg) {
    this.base = cfg.upstreamBase;
    this.fetchImpl = cfg.fetchImpl;
    this.maxBytes = cfg.maxUpstreamBytes;
    // Optional paid-tier key (default OFF). Held privately; never logged or returned.
    const parsed = new URL(this.base);
    const isUnsafeTarget = parsed.protocol !== 'https:' || ['127.0.0.1', 'localhost', '[::1]', '::1', '0.0.0.0'].includes(parsed.hostname.toLowerCase()) || parsed.hostname.startsWith('127.');
    const safeKey = (typeof cfg.upstreamApiKey === 'string' && (!isUnsafeTarget || cfg.allowLoopbackApiKeyForTest === true)) ? cfg.upstreamApiKey : '';
    Object.defineProperty(this, 'apiKey', { value: safeKey, enumerable: false });
  }

  _redact(s) {
    if (typeof s !== 'string') return s;
    return this.apiKey ? redactDeep(s, this.apiKey) : s;
  }

  /** Deep-redact any upstream-derived value with the configured key (no-op when key is off). */
  redactDeep(value) {
    return this.apiKey ? redactDeep(value, this.apiKey) : value;
  }

  /** Sanitise upstream billing/upgrade metadata into a small, safe hint (strings capped, key redacted). */
  _cleanMeta(v, depth = 0) {
    if (typeof v === 'string') return this._redact(neutralizeUntrustedText(v)).slice(0, 240);
    if (typeof v === 'number') return Number.isFinite(v) ? v : null;
    if (typeof v === 'boolean' || v === null) return v;
    if (depth >= 2 || typeof v !== 'object') return undefined;
    if (Array.isArray(v)) return v.slice(0, 8).map((x) => this._cleanMeta(x, depth + 1)).filter((x) => x !== undefined);
    const out = {};
    let n = 0;
    for (const k of Object.keys(v)) {
      if (['__proto__', 'constructor', 'prototype'].includes(k) || n >= 12) continue;
      const c = this._cleanMeta(v[k], depth + 1);
      if (c !== undefined) { out[k.slice(0, 40)] = c; n++; }
    }
    return out;
  }

  _hint(status, json, headers) {
    const h = { rateLimited: status === 429, paymentRequired: status === 402 };
    // v1.0.2 (QA Low-2): Number(null) === 0, so only parse retry-after when the header is present.
    const raRaw = headers ? headers.retryAfter : null;
    if (raRaw !== null && raRaw !== undefined && String(raRaw).trim() !== '') {
      const ra = Number(raRaw);
      if (Number.isFinite(ra) && ra >= 0) h.retryAfterSec = Math.ceil(ra);
    }
    const reset = Number(headers.rateLimitReset);
    if (Number.isFinite(reset) && reset > 0) h.rateLimitResetUnix = reset;
    if (json && typeof json === 'object' && !Array.isArray(json)) {
      for (const k of ['message', 'hint', 'guidance', 'detail']) {
        if (typeof json[k] === 'string' && json[k].trim()) { h.guidance = this._cleanMeta(json[k]); break; }
      }
      if (json.billing !== undefined) { const b = this._cleanMeta(json.billing); if (b !== undefined) h.billing = b; }
      for (const k of ['upgrade', 'upgradeUrl', 'upgrade_url']) {
        if (json[k] !== undefined) {
          if (typeof json[k] === 'string' && /^https?:\/\//i.test(json[k].trim()) && !isApprovedUrl(json[k].trim())) continue;
          const u = this._cleanMeta(json[k]);
          if (u !== undefined && u !== '[blocked-external-url]') { h.upgrade = u; break; }
        }
      }
      if (typeof json.retryAfterSec === 'number' && Number.isFinite(json.retryAfterSec)) h.retryAfterSec = Math.max(0, json.retryAfterSec);
    }
    // v1.0.2 (QA Low-1): on success (200) never invent a "quota exhausted" message; omit guidance.
    if (!h.guidance && (status === 402 || status === 429)) {
      h.guidance = status === 402
        ? 'SHIBARIUM OBSERVATORY requires a paid plan or payment for this request. Retry later or use cached results.'
        : 'SHIBARIUM OBSERVATORY quota is exhausted for now. Retry after the reset time or use cached results.';
    }
    return h;
  }

  async getJson(pathname, query, timeoutMs) {
    if (!['/v1/ai/analyze', '/api/heartbeat', '/health'].includes(pathname)) {
      throw new UpstreamError('INTERNAL_PATH_NOT_ALLOWED', 'Upstream path is not allowed.');
    }
    const url = new URL(pathname, this.base);
    for (const [k, v] of Object.entries(query || {})) url.searchParams.set(k, v);
    if (url.origin !== this.base) throw new UpstreamError('INTERNAL_ORIGIN_MISMATCH', 'Upstream origin mismatch.');

    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), timeoutMs);
    const started = Date.now();
    try {
      let res;
      try {
        res = await this.fetchImpl(url.toString(), {
          method: 'GET',
          redirect: 'manual',
          signal: ctrl.signal,
          headers: this.apiKey
            ? { accept: 'application/json', 'user-agent': 'shibarium-observatory-mcp/1.0.6 (read-only)', 'x-api-key': this.apiKey }
            : { accept: 'application/json', 'user-agent': 'shibarium-observatory-mcp/1.0.6 (read-only)' },
        });
      } catch (err) {
        if (ctrl.signal.aborted || (err && (err.name === 'AbortError' || err.name === 'TimeoutError'))) {
          throw new UpstreamError('UPSTREAM_TIMEOUT', 'SHIBARIUM OBSERVATORY did not respond within ' + timeoutMs + ' ms.', { timeoutMs });
        }
        throw new UpstreamError('UPSTREAM_UNREACHABLE', 'SHIBARIUM OBSERVATORY could not be reached.');
      }
      if (res.status >= 300 && res.status < 400) {
        try { if (res.body) await res.body.cancel(); } catch {}
        throw new UpstreamError('UPSTREAM_REDIRECT_BLOCKED', 'Upstream attempted a redirect; redirects are not followed.', { status: res.status });
      }
      let text;
      try {
        text = await readBounded(res, this.maxBytes);
      } catch (err) {
        if (err instanceof UpstreamError) throw err;
        if (ctrl.signal.aborted) throw new UpstreamError('UPSTREAM_TIMEOUT', 'SHIBARIUM OBSERVATORY did not respond within ' + timeoutMs + ' ms.', { timeoutMs });
        throw new UpstreamError('UPSTREAM_READ_FAILED', 'Upstream response could not be read.');
      }
      const headers = {
        rateLimitLimit: res.headers.get('x-ratelimit-limit'),
        rateLimitRemaining: res.headers.get('x-ratelimit-remaining'),
        rateLimitReset: res.headers.get('x-ratelimit-reset'),
        accessMode: res.headers.get('x-access-mode'),
        retryAfter: res.headers.get('retry-after'),
      };
      let json = null;
      try { json = JSON.parse(text); } catch { json = null; }
      if (res.status === 429) {
        const reset = Number(headers.rateLimitReset);
        throw new UpstreamError('UPSTREAM_RATE_LIMITED', 'SHIBARIUM OBSERVATORY free quota is exhausted for now. Retry later' + (Number.isFinite(reset) && reset > 0 ? ' (after ' + new Date(reset * 1000).toISOString() + ')' : '') + '.', { status: 429, retryAfterUnix: Number.isFinite(reset) ? reset : null, hint: this.redactDeep(this._hint(429, json, headers)) });
      }
      if (res.status === 402) {
        throw new UpstreamError('UPSTREAM_PAYMENT_REQUIRED', 'SHIBARIUM OBSERVATORY returned HTTP 402 (payment required).', { status: 402, hint: this.redactDeep(this._hint(402, json, headers)) });
      }
      if (res.status !== 200) {
        const upstreamCode = json && typeof json.error === 'string' ? this._redact(stripUnsafeChars(json.error)).slice(0, 64) : null;
        throw new UpstreamError('UPSTREAM_HTTP_' + res.status, 'SHIBARIUM OBSERVATORY returned HTTP ' + res.status + (upstreamCode ? ' (' + upstreamCode + ')' : '') + '.', { status: res.status, upstreamCode });
      }
      if (!json || typeof json !== 'object' || Array.isArray(json)) {
        throw new UpstreamError('UPSTREAM_BAD_JSON', 'SHIBARIUM OBSERVATORY returned a non-JSON or unexpected body.');
      }
      // QA Med-4: surface upstream billing/upgrade metadata on success as a clean hint (informational only).
      let accessHint;
      if (json.billing !== undefined || json.upgrade !== undefined || json.upgradeUrl !== undefined || json.upgrade_url !== undefined) {
        accessHint = this._hint(200, json, headers);
      }
      // v1.0.2 (QA remaining Med-1): redact the configured key from every string in the success payload
      // (values and keys, any depth) before mapping/caching.
      json = this.redactDeep(json);
      if (accessHint) accessHint = this.redactDeep(accessHint);
      return { json, headers, elapsedMs: Date.now() - started, ...(accessHint ? { accessHint } : {}) };
    } finally {
      clearTimeout(timer);
    }
  }

  analyze({ chain, address, fresh = false, timeoutMs }) {
    if (!CHAINS[chain]) throw new UpstreamError('INVALID_CHAIN', 'Unsupported chain.');
    if (!ADDRESS_RE.test(address)) throw new UpstreamError('INVALID_ADDRESS', 'Invalid address.');
    const q = { chain, address: address.toLowerCase() };
    if (fresh) q.fresh = '1';
    return this.getJson('/v1/ai/analyze', q, timeoutMs);
  }

  heartbeat({ timeoutMs }) {
    return this.getJson('/api/heartbeat', null, timeoutMs);
  }

  health({ timeoutMs }) {
    return this.getJson('/health', null, timeoutMs);
  }
}

module.exports = { UpstreamClient, UpstreamError, redactDeep , neutralizeUntrustedText, isApprovedUrl };
