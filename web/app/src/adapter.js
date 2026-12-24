/* SHIBARIUM OBSERVATORY — data adapter. mode "mock" (bundled fixtures) or "local" (local backend APIs with mock fallback).
   Existing backends (local prototypes, not deployed) are reached only over HTTP, never imported. */
(function (root) {
  'use strict';
  var cfg = null, fixtures = null;

  function fetchJson(url, opts, timeoutMs) {
    opts = opts || {};
    return new Promise(function (resolve, reject) {
      var done = false;
      var ctrl = typeof AbortController !== 'undefined' ? new AbortController() : null;
      var timer = setTimeout(function () { if (!done) { done = true; if (ctrl) ctrl.abort(); reject(new Error('timeout')); } }, timeoutMs || 4000);
      var o = { method: opts.method || 'GET', cache: 'no-store', headers: opts.headers || {} };
      if (opts.body) { o.body = opts.body; o.headers['content-type'] = 'application/json'; }
      if (ctrl) o.signal = ctrl.signal;
      fetch(url, o).then(function (r) {
        if (done) return;
        if (!r.ok) { done = true; clearTimeout(timer); reject(new Error('http ' + r.status)); return; }
        return r.json().then(function (j) { if (!done) { done = true; clearTimeout(timer); resolve(j); } });
      }).catch(function (e) { if (!done) { done = true; clearTimeout(timer); reject(e); } });
    });
  }

  function init(config, fx) { cfg = config || { dataSource: 'mock', timeoutMs: 2500, endpoints: {} }; fixtures = fx; }
  function levelOf(sample) { return sample; }

  function heartbeat() {
    var mock = function () { return Promise.resolve({ source: 'mock', data: fixtures.heartbeat, observedAt: fixtures.observedAt }); };
    if (cfg.dataSource !== 'local') return mock();
    return fetchJson(cfg.endpoints.heartbeat, {}, cfg.timeoutMs).then(function (j) {
      var lvl = j && (j.level || (j.verdict && j.verdict.level) || j.status);
      var map = { SAFE: 'SAFE', OK: 'SAFE', HEALTHY: 'SAFE', CAUTION: 'CAUTION', WARN: 'CAUTION', DEGRADED: 'CAUTION', BLOCK: 'BLOCK', DOWN: 'BLOCK' };
      var hb = Object.assign({}, fixtures.heartbeat);
      hb.level = map[String(lvl || '').toUpperCase()] || 'UNKNOWN';
      return { source: 'local', data: hb, observedAt: new Date().toISOString() };
    }).catch(function () { return mock().then(function (m) { m.fallback = true; return m; }); });
  }

  function pickSample(det, value) {
    var rules = fixtures.inputRules || {};
    if (det.kind === 'address') {
      var last = value.trim().slice(-1).toLowerCase();
      return (rules.addressSuffix && rules.addressSuffix[last]) || 'unknown'; // unknown input -> gray (fail safe)
    }
    if (det.kind === 'url') {
      var kw = rules.urlKeywords || {};
      var v = value.toLowerCase();
      for (var k in kw) { if (Object.prototype.hasOwnProperty.call(kw, k) && v.indexOf(k) >= 0) return kw[k]; }
      return 'unknown';
    }
    if (det.kind === 'calldata' || det.kind === 'json') {
      var d = det.kind === 'json' ? String((det.json && det.json.data) || '') : value;
      return classifyCalldata(d) || 'unknown';
    }
    return 'unknown'; // txhash-like / anything else: gray
  }

  function mapVerdict(l) {
    l = String(l || '').toUpperCase();
    if (l === 'SAFE') return 'green';
    if (l === 'CAUTION') return 'amber';
    if (l === 'BLOCK') return 'red';
    return 'gray';
  }
  function mapRisk(l) {
    l = String(l || '').toUpperCase();
    if (l === 'LOW') return 'green';
    if (l === 'MEDIUM') return 'amber';
    if (l === 'HIGH' || l === 'CRITICAL') return 'red';
    return 'gray';
  }

  // Demo classifier for approval-type calldata. Never returns green for approvals that can grant spending rights.
  // approve(address,uint256)=0x095ea7b3, increaseAllowance(address,uint256)=0x39509351,
  // permit(owner,spender,value,deadline,v,r,s)=0xd505accf, DAI-style permit=0x8fcbaf0c, setApprovalForAll=0xa22cb465
  // Permit2 approve=0x87517c45, Permit2 permit=0x2b67b570, Permit2 signature transfers=0x30f28b7a / 0xedd9444b,
  // multicall=0xac9650d8 / 0x5ae401dc / 0x1f0464d1 (inner calls expanded; amber if they cannot be expanded), aggregate=0x252dba42 etc.
  var MC = { '0xac9650d8': 0, '0x5ae401dc': 1, '0x1f0464d1': 1 };
  function classifyCalldata(data, depth) {
    depth = depth || 0;
    var d = String(data || '').toLowerCase();
    if (!/^0x([0-9a-f]{2})*$/.test(d) || d.length < 10) return null;
    var sel = d.slice(0, 10);
    var args = d.slice(10);
    function word(i) { return args.slice(i * 64, (i + 1) * 64); }
    function unlimited(w) { return w.length === 64 && /^f{40,}/.test(w); } // top bits set => effectively unlimited
    function unlimited160(w) { return w.length === 64 && /^0{24}[89a-f]/.test(w); } // Permit2 uint160 >= 2^159
    if (sel === '0xa22cb465') return 'red';
    if (sel === '0x095ea7b3' || sel === '0x39509351') {
      if (args.length < 128) return 'amber'; // malformed approval: caution
      return unlimited(word(1)) ? 'red' : 'amber';
    }
    if (sel === '0xd505accf') { // value is word 2
      if (args.length < 224) return 'amber';
      return unlimited(word(2)) ? 'red' : 'amber';
    }
    if (sel === '0x87517c45') { // Permit2 approve: amount (uint160) is word 2
      if (args.length < 256) return 'amber';
      return unlimited160(word(2)) ? 'red' : 'amber';
    }
    if (sel === '0x2b67b570' || sel === '0x30f28b7a' || sel === '0xedd9444b') return 'amber';
    if (sel === '0x8fcbaf0c') return 'amber'; // DAI permit: allowed flag / expiry, treat as caution
    if (Object.prototype.hasOwnProperty.call(MC, sel)) return classifyMulticall(args, MC[sel], depth);
    if (sel === '0x252dba42' || sel === '0x174dea71' || sel === '0x82ad56cb') return 'amber';
    return null;
  }
  var RNKC = { amber: 2, red: 3 };
  function classifyMulticall(args, skipWords, depth) {
    if (depth >= 3) return 'amber';
    try {
      var body = args; // dynamic offsets are relative to the start of the argument block
      var offHex = body.slice(skipWords * 64, (skipWords + 1) * 64);
      if (offHex.length !== 64) return 'amber';
      var off = Number(parseInt(offHex, 16)) * 2;
      var lenHex = body.slice(off, off + 64);
      if (lenHex.length !== 64 || !isFinite(off)) return 'amber';
      var n = parseInt(lenHex, 16);
      if (!(n >= 0) || n > 64) return 'amber';
      var heads = off + 64, worst = 'amber';
      for (var i = 0; i < n; i++) {
        var relHex = body.slice(heads + i * 64, heads + (i + 1) * 64);
        if (relHex.length !== 64) return 'amber';
        var start = heads + parseInt(relHex, 16) * 2;
        var lHex = body.slice(start, start + 64);
        if (lHex.length !== 64) return 'amber';
        var len = parseInt(lHex, 16) * 2;
        if (!(len >= 0) || start + 64 + len > body.length) return 'amber';
        var f = classifyCalldata('0x' + body.slice(start + 64, start + 64 + len), depth + 1);
        if (f && RNKC[f] > RNKC[worst]) worst = f;
      }
      return worst;
    } catch (e) { return 'amber'; }
  }

  function mockResult(det, value, sampleKey) {
    var key = sampleKey || pickSample(det, value || '');
    var s = fixtures.samples[key] || fixtures.samples.unknown;
    var res = { source: 'mock', sample: key, observedAt: fixtures.observedAt, kind: det.kind, route: det.route };
    if (s.safety) res.safety = { level: mapVerdict(s.safety.level), raw: s.safety.level, summary: s.safety.summary, reasons: s.safety.reasons };
    if (s.simulate) res.simulate = { level: mapRisk(s.simulate.riskLevel), status: s.simulate.status, riskLevel: s.simulate.riskLevel, decoded: s.simulate.decoded, warnings: s.simulate.warnings || [] };
    return res;
  }

  function check(det, value, sampleKey) {
    if (cfg.dataSource !== 'local' || sampleKey) return Promise.resolve(mockResult(det, value, sampleKey));
    var base = mockResult(det, value, null);
    var p;
    if (det.route === 'safety' && det.kind === 'address') {
      p = fetchJson(cfg.endpoints.safety + '?chain=shibarium&address=' + encodeURIComponent(value.trim()), {}, cfg.timeoutMs).then(function (j) {
        var lvl = j && j.verdict && j.verdict.level;
        base.safety.level = mapVerdict(lvl); base.safety.raw = lvl || 'UNKNOWN'; base.source = 'local';
      });
    } else if (det.route === 'simulate' && det.kind !== 'txhash') {
      var body = det.kind === 'json' ? det.json : { data: value.trim() };
      p = fetchJson(cfg.endpoints.simulate, { method: 'POST', body: JSON.stringify(body) }, cfg.timeoutMs).then(function (j) {
        base.simulate.level = mapRisk(j && j.riskLevel); base.simulate.riskLevel = (j && j.riskLevel) || 'UNKNOWN';
        if (j && j.status) base.simulate.status = j.status;
        if (j && j.summary) base.simulate.decoded = { ja: [j.summary.ja || ''], en: [j.summary.en || ''] };
        base.source = 'local';
      });
    } else if (det.kind === 'txhash') {
      p = fetchJson(cfg.endpoints.txDecode + encodeURIComponent(value.trim()), {}, cfg.timeoutMs).then(function (j) {
        base.simulate.level = mapRisk(j && j.riskLevel); base.simulate.riskLevel = (j && j.riskLevel) || 'UNKNOWN'; base.source = 'local';
      });
    } else {
      p = Promise.resolve();
    }
    return p.then(function () { return base; }).catch(function () { base.fallback = true; return base; });
  }


  /* ================= Step 1: live read-only API (same-origin /api/v1/*) =================
     Every response is untrusted: strict schema validation, whitelisted enums, length caps.
     Upstream text can never replace the local disclaimer or upgrade a verdict to green. */
  var LIVE_ENDPOINTS = { weather: '/api/v1/weather', inspect: '/api/v1/inspect', portfolio: '/api/v1/portfolio', scan: '/api/v1/scan' };
  var LV = { green: 1, amber: 1, red: 1, gray: 1 };
  var RNK = { green: 0, gray: 1, amber: 2, red: 3 };
  var WCACHE = 'so:weather:last';
  function isO(x) { return !!x && typeof x === 'object' && !Array.isArray(x); }
  function worseL(a, b) { return RNK[b] > RNK[a] ? b : a; }
  function lvl(x) { return typeof x === 'string' && LV[x] ? x : 'gray'; }
  function safeStr(x, max) { return typeof x === 'string' ? x.replace(/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff]/g, '').slice(0, max || 200) : ''; }
  function isoOk(x) { return typeof x === 'string' && x.length <= 40 && !isNaN(new Date(x).getTime()); }
  function intOk(x) { return typeof x === 'number' && isFinite(x) && Math.floor(x) === x && x >= 0; }
  function ep(k) { var e = cfg && cfg.endpoints && cfg.endpoints[k]; return (typeof e === 'string' && /^\/api\/v1\/[a-z]+$/.test(e)) ? e : LIVE_ENDPOINTS[k]; }
  function inputData(det, value) { return det && det.kind === 'json' ? String((det.json && (det.json.data || det.json.input)) || '') : String(value || ''); }

  function validateWeather(j) {
    if (!isO(j) || j.schemaVersion !== 1) return null;
    if (j.ok !== true) return { ok: false };
    if (j.source !== 'live' && j.source !== 'cache') return null;
    if (!intOk(j.blockNumber) || j.blockNumber <= 0) return null;
    if (!isoOk(j.observedAt)) return null;
    var g = isO(j.gas) ? j.gas : {};
    var gl = ['low', 'mid', 'high'].indexOf(g.level) >= 0 ? g.level : 'unknown';
    var bone = typeof g.transferBone === 'string' && /^[0-9]+(\.[0-9]+)?$/.test(g.transferBone) && g.transferBone.length <= 32 ? g.transferBone : null;
    var gwei = typeof g.gwei === 'number' && isFinite(g.gwei) && g.gwei >= 0 ? g.gwei : null;
    if (bone === null) gl = 'unknown';
    var level = lvl(j.level);
    if (gl === 'unknown' && level === 'green') level = 'amber';
    return { ok: true, source: j.source, stale: j.stale === true || j.source === 'cache', blockNumber: j.blockNumber, level: level, observedAt: j.observedAt,
      gas: { level: gl, transferBone: bone, gwei: gwei }, latencyMs: intOk(j.latencyMs) ? j.latencyMs : null };
  }
  function lsGet(k) { try { return root.localStorage.getItem(k); } catch (e) { return null; } }
  function lsSet(k, v) { try { root.localStorage.setItem(k, v); } catch (e) {} }
  function saveWeather(w) { lsSet(WCACHE, JSON.stringify({ blockNumber: w.blockNumber, level: w.level, observedAt: w.observedAt, gas: w.gas })); }
  function loadWeather() {
    var s = lsGet(WCACHE); if (!s || s.length > 2000) return null;
    var j; try { j = JSON.parse(s); } catch (e) { return null; }
    if (!isO(j)) return null;
    var v = validateWeather({ schemaVersion: 1, ok: true, source: 'cache', stale: true, blockNumber: j.blockNumber, level: j.level, observedAt: j.observedAt, gas: j.gas });
    return v && v.ok ? v : null;
  }
  function weatherToHeartbeat(w, source) {
    var map = { green: 'SAFE', amber: 'CAUTION', red: 'BLOCK', gray: 'UNKNOWN' };
    return { source: source, live: true, stale: !!w.stale || source !== 'live', fallback: source !== 'live', observedAt: w.observedAt,
      data: { level: map[w.level] || 'UNKNOWN', gas: w.gas.level, gasBone: w.gas.transferBone ? w.gas.transferBone + ' BONE' : '', blockNumber: w.blockNumber, gwei: w.gas.gwei } };
  }
  function liveHeartbeat() {
    return fetchJson(ep('weather'), {}, (cfg && cfg.timeoutMs) || 30000).then(function (j) {
      var w = validateWeather(j);
      if (w && w.ok && !w.stale && w.source === 'live') { saveWeather(w); return weatherToHeartbeat(w, 'live'); }
      if (w && w.ok) return weatherToHeartbeat(w, 'cache');
      throw new Error('bad weather');
    }).catch(function () {
      var c = loadWeather();
      if (c) return weatherToHeartbeat(c, 'cache');
      return { source: 'unavailable', live: true, stale: true, fallback: true, observedAt: null, data: { level: 'UNKNOWN', gas: 'unknown', gasBone: '', blockNumber: null } };
    });
  }

  var SIM_KEYS = { approvalDanger: 1, riskHigh: 1, reverted: 1, approvalCaution: 1, riskMedium: 1, riskLow: 1, unknown: 1, unavailable: 1, needsTarget: 1, badInput: 1 };
  var SAF_KEYS = { knownThreat: 1, eoa: 1, knownToken: 1, unknownContract: 1, partialData: 1, unavailable: 1, urlUnsupported: 1 };
  function validateInspect(j, det, value) {
    if (!isO(j) || j.schemaVersion !== 1) return null;
    var out = { source: j.source === 'live' ? 'live' : 'unavailable', live: true, kind: det.kind, route: det.route, observedAt: isoOk(j.observedAt) ? j.observedAt : new Date().toISOString() };
    var floor = (det.kind === 'calldata' || det.kind === 'json') ? (classifyCalldata(inputData(det, value)) || 'green') : 'green';
    if (isO(j.safety)) {
      var sl = lvl(j.safety.level);
      var key = typeof j.safety.key === 'string' && SAF_KEYS[j.safety.key] ? j.safety.key : 'unknown';
      if (sl === 'green' && key !== 'knownToken') sl = 'amber';
      out.safety = { level: sl, key: key, codeBytes: intOk(j.safety.codeBytes) ? j.safety.codeBytes : null,
        tokenSymbol: typeof j.safety.tokenSymbol === 'string' ? safeStr(j.safety.tokenSymbol, 12).replace(/[^A-Za-z0-9._$-]/g, '') : null,
        bone: typeof j.safety.bone === 'string' && /^[0-9]+(\.[0-9]+)?$/.test(j.safety.bone) ? j.safety.bone.slice(0, 40) : null,
        blockNumber: intOk(j.safety.blockNumber) ? j.safety.blockNumber : null };
      out.level = sl;
    } else if (isO(j.simulate)) {
      var ml = lvl(j.simulate.level);
      var mk = typeof j.simulate.key === 'string' && SIM_KEYS[j.simulate.key] ? j.simulate.key : 'unknown';
      var st = ['success', 'reverted', 'unknown'].indexOf(j.simulate.status) >= 0 ? j.simulate.status : 'unknown';
      if (ml === 'green' && (st !== 'success' || j.simulate.traceOk !== true)) ml = 'gray';
      ml = worseL(ml, floor);
      var ws = [];
      if (Array.isArray(j.simulate.warnings)) j.simulate.warnings.slice(0, 8).forEach(function (w) {
        if (!isO(w)) return;
        ws.push({ code: safeStr(w.code, 48), severity: safeStr(w.severity, 12), ja: safeStr(w.ja, 220), en: safeStr(w.en, 220) });
      });
      if (ml === 'green' && ws.some(function (w) { return w.severity === 'HIGH' || w.severity === 'CRITICAL'; })) ml = 'red';
      out.simulate = { level: ml, key: mk, status: st, warnings: ws, blockNumber: intOk(j.simulate.blockNumber) ? j.simulate.blockNumber : null,
        call: isO(j.simulate.call) && typeof j.simulate.call.name === 'string' ? safeStr(j.simulate.call.name, 40).replace(/[^A-Za-z0-9_]/g, '') : null };
      out.level = ml;
    } else return null;
    return out;
  }
  function liveCheck(det, value) {
    // defense in depth: never send secret-like input, even if a caller skipped the UI check
    if ((det && det.kind === 'secret') || (root.SODetect && root.SODetect.hasSecret && root.SODetect.hasSecret(value))) {
      return Promise.resolve({ ok: false, code: 'SECRET_REJECTED', source: 'unavailable', live: true, kind: 'secret', level: 'gray', observedAt: null });
    }
    var body;
    try { body = JSON.stringify({ input: String(value == null ? '' : value).slice(0, 4096) }); } catch (e) { body = '{"input":""}'; }
    return fetchJson(ep('inspect'), { method: 'POST', body: body }, (cfg && cfg.timeoutMs) || 30000).then(function (j) {
      var v = validateInspect(j, det, value);
      if (!v) throw new Error('bad inspect');
      return v;
    }).catch(function () {
      var floor = (det.kind === 'calldata' || det.kind === 'json') ? (classifyCalldata(inputData(det, value)) || 'green') : 'green';
      var l = floor === 'green' ? 'gray' : floor;
      var o = { source: 'unavailable', live: true, fallback: true, kind: det.kind, route: det.route, level: l, observedAt: new Date().toISOString() };
      if (det.route === 'simulate') o.simulate = { level: l, key: 'unavailable', status: 'unknown', warnings: [] };
      else o.safety = { level: l, key: 'unavailable' };
      return o;
    });
  }
  function validatePortfolio(j) {
    if (!isO(j) || j.schemaVersion !== 1) return null;
    if (j.ok !== true) return { ok: false, code: safeStr(j.code, 40) };
    if (typeof j.address !== 'string' || !/^0x[0-9a-f]{40}$/.test(j.address)) return null;
    if (typeof j.bone !== 'string' || !/^[0-9]+(\.[0-9]+)?$/.test(j.bone) || j.bone.length > 48) return null;
    var tokens = [];
    if (Array.isArray(j.tokens)) j.tokens.slice(0, 12).forEach(function (tk) {
      if (!isO(tk) || typeof tk.address !== 'string' || !/^0x[0-9a-f]{40}$/.test(tk.address)) return;
      tokens.push({ address: tk.address, symbol: typeof tk.symbol === 'string' ? safeStr(tk.symbol, 12).replace(/[^A-Za-z0-9._$-]/g, '') : null,
        balance: typeof tk.balance === 'string' && /^[0-9]+(\.[0-9]+)?$/.test(tk.balance) ? tk.balance.slice(0, 48) : null });
    });
    var act = null;
    if (Array.isArray(j.activity)) {
      act = [];
      j.activity.slice(0, 20).forEach(function (it) {
        if (!isO(it) || typeof it.txHash !== 'string' || !/^0x[0-9a-f]{64}$/.test(it.txHash)) return;
        act.push({ txHash: it.txHash, blockNumber: intOk(it.blockNumber) ? it.blockNumber : null, direction: it.direction === 'in' ? 'in' : it.direction === 'out' ? 'out' : 'other',
          tokenSymbol: typeof it.tokenSymbol === 'string' ? safeStr(it.tokenSymbol, 12).replace(/[^A-Za-z0-9._$-]/g, '') : null,
          tokenAddress: typeof it.tokenAddress === 'string' && /^0x[0-9a-f]{40}$/.test(it.tokenAddress) ? it.tokenAddress : null,
          counterparty: safeStr(it.counterparty, 16).replace(/[^0-9a-fx\u2026]/g, '') });
      });
    }
    return { ok: true, source: j.source === 'live' ? 'live' : 'unavailable', address: j.address, bone: j.bone, blockNumber: intOk(j.blockNumber) ? j.blockNumber : null,
      txCount: intOk(j.txCount) ? j.txCount : null, tokens: tokens, activity: act, observedAt: isoOk(j.observedAt) ? j.observedAt : null, latencyMs: intOk(j.latencyMs) ? j.latencyMs : null };
  }
  function portfolio(address) {
    if (root.SODetect && root.SODetect.hasSecret && root.SODetect.hasSecret(address)) return Promise.resolve({ ok: false, code: 'SECRET_REJECTED' });
    var a = String(address || '').trim();
    if (!/^0x[0-9a-fA-F]{40}$/.test(a)) return Promise.resolve({ ok: false, code: 'INVALID_ADDRESS' });
    if (!cfg || cfg.dataSource !== 'live') return Promise.resolve({ ok: false, code: 'NOT_LIVE' });
    return fetchJson(ep('portfolio'), { method: 'POST', body: JSON.stringify({ address: a }) }, (cfg && cfg.timeoutMs) || 30000).then(function (j) {
      var v = validatePortfolio(j);
      return v || { ok: false, code: 'BAD_RESPONSE' };
    }).catch(function () { return { ok: false, code: 'UNAVAILABLE' }; });
  }

  /* ---------- Step 2: contract address scan (read-only) ---------- */
  var SCAN_REASON_CODES = { knownThreat: 1, compromisedImpl: 1, sweeper: 1, sweeperLike: 1, drainSelector: 1, proxy: 1, proxyAdminEoa: 1, proxyAdminContract: 1, implNoCode: 1, implUnknown: 1,
    selfdestruct: 1, callcode: 1, delegatecall: 1, privileged: 1, pausable: 1, upgradeFns: 1, funds: 1, acAdminEoa: 1, taxNonzero: 1, taxSwitch: 1, ownerEoa: 1, pausedNow: 1, eoaOwnerFloor: 1,
    noSignals: 1, eoa: 1, delegatedEoa: 1, knownToken: 1, partial: 1, unavailable: 1, tooLarge: 1 };
  function scanGray(addr, code) { return { ok: false, code: code || 'UNAVAILABLE', address: addr, level: 'gray', addressType: 'unknown', reasons: [], observedAt: null, blockNumber: null, tokenSymbol: null, codeBytes: null }; }
  function validateScan(j, addr) {
    if (!isO(j) || j.schemaVersion !== 1 || j.kind !== 'scan') return null;
    if (typeof j.address !== 'string' || j.address.toLowerCase() !== addr) return null;
    if (j.ok !== true || j.source !== 'live') return scanGray(addr, safeStr(j.code, 40) || 'UNAVAILABLE');
    var level = LV[j.level] ? j.level : 'gray';
    var type = ['contract', 'eoa', 'delegated-eoa'].indexOf(j.addressType) >= 0 ? j.addressType : 'unknown';
    if (type !== 'contract' && level === 'green') level = type === 'delegated-eoa' ? 'amber' : 'gray';
    if (type === 'unknown') level = 'gray';
    var reasons = [];
    if (Array.isArray(j.reasons)) j.reasons.slice(0, 16).forEach(function (x) {
      if (!isO(x) || typeof x.code !== 'string' || !SCAN_REASON_CODES[x.code]) return;
      reasons.push({ code: x.code, ja: safeStr(x.ja, 240), en: safeStr(x.en, 300) });
    });
    if (level === 'green' && !reasons.length) level = 'gray';
    var f = isO(j.facts) ? j.facts : {};
    return { ok: true, address: addr, level: level, addressType: type, score: intOk(j.score) && j.score <= 100 ? j.score : null, reasons: reasons,
      observedAt: isoOk(j.observedAt) ? j.observedAt : null, blockNumber: intOk(j.blockNumber) ? j.blockNumber : null,
      tokenSymbol: typeof f.tokenSymbol === 'string' ? safeStr(f.tokenSymbol, 12).replace(/[^A-Za-z0-9._$-]/g, '') : null,
      codeBytes: intOk(f.codeBytes) ? f.codeBytes : null,
      proxy: isO(f.proxy) && typeof f.proxy.implementation === 'string' && /^0x[0-9a-f]{40}$/.test(f.proxy.implementation) ? { implementation: f.proxy.implementation } : null,
      cached: j.cached === true };
  }
  function scan(address) {
    var raw = String(address == null ? '' : address).trim();
    if (root.SODetect && root.SODetect.hasSecret && root.SODetect.hasSecret(address)) return Promise.resolve({ ok: false, code: 'SECRET_REJECTED', level: 'gray', reasons: [] });
    if (/^(0x)?[0-9a-fA-F]{64}$/.test(raw)) return Promise.resolve({ ok: false, code: 'SECRET_REJECTED', level: 'gray', reasons: [] }); // never send key-shaped input
    if (!/^0x[0-9a-fA-F]{40}$/.test(raw)) return Promise.resolve({ ok: false, code: 'INVALID_ADDRESS', level: 'gray', reasons: [] });
    var a = raw.toLowerCase();
    if (!cfg || cfg.dataSource !== 'live') return Promise.resolve(scanGray(a, 'NOT_LIVE'));
    return fetchJson(ep('scan'), { method: 'POST', body: JSON.stringify({ address: a }) }, Math.min((cfg && cfg.timeoutMs) || 30000, 15000)).then(function (j) {
      return validateScan(j, a) || scanGray(a, 'BAD_RESPONSE');
    }).catch(function () { return scanGray(a, 'UNAVAILABLE'); });
  }

var api = { scan: scan, validateScan: validateScan, init: init, heartbeat: function () { return cfg && cfg.dataSource === 'live' ? liveHeartbeat() : heartbeat(); }, check: function (det, value, sampleKey) { if (cfg && cfg.dataSource === 'live' && !sampleKey) return liveCheck(det, value); return check(det, value, sampleKey); }, portfolio: portfolio, validateWeather: validateWeather, validateInspect: validateInspect, validatePortfolio: validatePortfolio, fetchJson: fetchJson, mapVerdict: mapVerdict, mapRisk: mapRisk, pickSample: pickSample, classifyCalldata: classifyCalldata };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.SOAdapter = api;
})(typeof self !== 'undefined' ? self : this);
