/* SHIBARIUM OBSERVATORY — shell: registry loader, status/kill switch, module mounting, sheets, data. */
(function () {
  'use strict';
  // clickjacking guard (fallback for browsers without CSP frame-ancestors support)
  try { if (window.top !== window.self) { window.top.location.replace(window.self.location.href); return; } } catch (e) { document.documentElement.className += ' framed'; return; }
  var I18n = window.SOI18n, Store = window.SOStorage, Adapter = window.SOAdapter, Detect = window.SODetect, Share = window.SOShare;
  var SHELL_VERSION = '0.1.0';
  // Colour-dot class per sample level. Not the first letter: 'amber' -> 'y' (CSS: .dot.g/.y/.r).
  var DOT_CLASS = { green: 'g', amber: 'y', red: 'r', gray: 'u' };
  var params = new URLSearchParams(location.search);
  var state = {
    lang: 'ja', registry: null, registrySource: 'network', labels: {}, config: null,
    status: null, statusKnown: false, statusSource: 'none', heartbeat: null,
    mounted: {}, sampleChoice: 'green', lastResult: null, pollTimer: null
  };
  var $ = function (id) { return document.getElementById(id); };
  function h(tag, cls, text) { var e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; }
  function t(k) { return I18n.t(state.lang, k); }
  function t2(l, k) { return I18n.t(l, k); }

  function level(l) {
    l = String(l || '').toUpperCase();
    if (l === 'SAFE' || l === 'GREEN') return 'green';
    if (l === 'CAUTION' || l === 'AMBER') return 'amber';
    if (l === 'BLOCK' || l === 'RED') return 'red';
    return 'gray';
  }
  function dateLabel(iso) {
    var d = iso ? new Date(iso) : new Date();
    if (isNaN(d.getTime())) d = new Date();
    var wd = state.lang === 'ja' ? ['日', '月', '火', '水', '木', '金', '土'][d.getDay()] : ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'][d.getDay()];
    var mm = d.getMonth() + 1, dd = d.getDate();
    var hh = ('0' + d.getHours()).slice(-2), mi = ('0' + d.getMinutes()).slice(-2);
    return state.lang === 'ja' ? mm + '/' + dd + '（' + wd + '）' + hh + ':' + mi : wd + ' ' + mm + '/' + dd + ' ' + hh + ':' + mi;
  }
  function shortDate(iso) {
    var d = iso ? new Date(iso) : new Date();
    return (d.getMonth() + 1) + '/' + d.getDate();
  }

  /* ---------- status / kill switch ---------- */
  // Fixed same-origin paths only: no URL parameters may redirect status/registry loading (prevents fake-status injection via links).
  function statusUrl() { return 'config/status.json'; }
  function registryUrl() { return 'config/modules.json'; }

  /* ---------- schema validation ---------- */
  function isObj(x) { return !!x && typeof x === 'object' && !Array.isArray(x); }
  var STATES = { ok: 1, paused: 1, killed: 1 };
  var GLOBAL_STATES = { ok: 1, maintenance: 1 };
  var MOD_STATES = { live: 1, available: 1, beta: 1, coming_soon: 1, disabled: 1 };
  function isLiveStatus(st) { return st === 'live' || st === 'available'; }
  var SLOTS = { top: 1, primary: 1, extensions: 1 };
  var ID_RE = /^mod-[a-z0-9-]{1,40}$/;
  var ENTRY_RE = /^modules\/[a-z0-9-]{1,40}\/v[0-9]+\.[0-9]+\.[0-9]+\/index\.js$/;
  function str(x, max) { return typeof x === 'string' && x.length <= max; }
  // status.json: strict schema. Unknown states are treated as paused (safe side), malformed documents are rejected.
  function validateStatus(j) {
    if (!isObj(j) || j.schemaVersion !== 1 || !isObj(j.modules)) return null;
    var out = { schemaVersion: 1, global: { state: 'ok', messageJa: '', messageEn: '' }, modules: {} };
    if (j.global !== undefined) {
      if (!isObj(j.global)) return null;
      out.global.state = GLOBAL_STATES[j.global.state] ? j.global.state : 'maintenance';
    }
    for (var id in j.modules) {
      if (!Object.prototype.hasOwnProperty.call(j.modules, id)) continue;
      if (!ID_RE.test(id)) continue;
      var m = j.modules[id];
      if (!isObj(m)) { out.modules[id] = { state: 'paused' }; continue; }
      var e = { state: STATES[m.state] ? m.state : 'paused' };
      if (str(m.messageJa, 200)) e.messageJa = m.messageJa;
      if (str(m.messageEn, 200)) e.messageEn = m.messageEn;
      out.modules[id] = e;
    }
    return out;
  }
  // modules.json: drop malformed entries; entry must be a bundled module path (no external / javascript: / traversal).
  function validateRegistry(j) {
    if (!isObj(j) || j.schemaVersion !== 1 || !Array.isArray(j.modules) || j.modules.length > 100) return null;
    var seen = {}, mods = [];
    j.modules.forEach(function (m) {
      if (!isObj(m) || typeof m.id !== 'string' || !ID_RE.test(m.id) || !SLOTS[m.slot] || seen[m.id]) return;
      
      seen[m.id] = 1;
      var c = { id: m.id, slot: m.slot, order: typeof m.order === 'number' && isFinite(m.order) ? m.order : 999,
        version: str(m.version, 20) ? m.version : '', status: MOD_STATES[m.status] ? m.status : 'disabled',
        enabled: m.enabled !== false, entry: (typeof m.entry === 'string' && ENTRY_RE.test(m.entry)) ? m.entry : null, hosted: m.hosted === true,
        timeoutMs: typeof m.timeoutMs === 'number' && m.timeoutMs > 0 && m.timeoutMs <= 30000 ? m.timeoutMs : 5000,
        external: m.external === true, writes: m.writes === true,
        icon: typeof m.icon === 'string' && /^[a-z]{1,16}$/.test(m.icon) ? m.icon : 'grid' };
      mods.push(c);
    });
    if (!mods.length) return null;
    var labels = {};
    if (isObj(j.labels)) Object.keys(j.labels).forEach(function (id) {
      var l = j.labels[id]; if (!ID_RE.test(id) || !isObj(l)) return;
      var o = {};
      ['ja', 'en'].forEach(function (lg) { if (Array.isArray(l[lg])) o[lg] = [String(l[lg][0] == null ? '' : l[lg][0]).slice(0, 60), String(l[lg][1] == null ? '' : l[lg][1]).slice(0, 120)]; });
      labels[id] = o;
    });
    return { schemaVersion: 1, modules: mods, labels: labels };
  }
  function validateConfig(c) {
    var d = { schemaVersion: 1, dataSource: 'mock', timeoutMs: 2500, statusPollMs: 5000, endpoints: {}, shareBase: 'https://x.com/intent/post', weatherRefreshMs: 60000 };
    if (!isObj(c)) return d;
    if (typeof c.weatherRefreshMs === 'number' && c.weatherRefreshMs >= 15000 && c.weatherRefreshMs <= 600000) d.weatherRefreshMs = c.weatherRefreshMs;
    if (c.dataSource === 'local') d.dataSource = 'local';
    if (c.dataSource === 'live') d.dataSource = 'live';
    if (typeof c.timeoutMs === 'number' && c.timeoutMs >= 500 && c.timeoutMs <= 60000) d.timeoutMs = c.timeoutMs;
    if (typeof c.statusPollMs === 'number' && c.statusPollMs >= 5000 && c.statusPollMs <= 60000) d.statusPollMs = c.statusPollMs;
    if (isObj(c.endpoints)) ['heartbeat', 'safety', 'simulate', 'txDecode'].forEach(function (k) {
      var v = c.endpoints[k]; if (typeof v === 'string' && /^\/local-api\/[a-z0-9\/_-]*$/i.test(v)) d.endpoints[k] = v;
    });
    if (isObj(c.endpoints)) ['weather', 'inspect', 'portfolio', 'scan'].forEach(function (k) {
      var v = c.endpoints[k]; if (typeof v === 'string' && /^\/api\/v1\/[a-z]+$/.test(v)) d.endpoints[k] = v;
    });
    if (Share.isAllowedShareBase(c.shareBase)) d.shareBase = c.shareBase;
    return d;
  }

  function fetchStatus() {
    return Adapter.fetchJson(statusUrl() + (statusUrl().indexOf('?') >= 0 ? '&' : '?') + '_=' + Date.now(), {}, 4000).then(function (j) {
      var v = validateStatus(j);
      if (!v) throw new Error('bad status');
      state.status = v; state.statusKnown = true; state.statusSource = 'network';
      var d = Store.load(); d.lastStatus = v; Store.save(d);
      return j;
    }).catch(function () {
      if (state.statusKnown && state.statusSource === 'network') { return state.status; } // keep last good from this session
      var d = Store.load();
      var lg = validateStatus(d.lastStatus);
      if (lg) { state.status = lg; state.statusKnown = true; state.statusSource = 'last-good'; return state.status; }
      state.status = null; state.statusKnown = false; state.statusSource = 'failsafe';
      return null;
    });
  }
  function moduleMeta(id) {
    var list = (state.registry && state.registry.modules) || [];
    for (var i = 0; i < list.length; i++) if (list[i].id === id) return list[i];
    return null;
  }
  // returns 'ok' | 'paused' | 'killed' | 'unverified' | 'maintenance'
  function moduleState(id) {
    if (state.statusKnown && state.status && state.status.global && state.status.global.state === 'maintenance') return 'maintenance';
    if (!state.statusKnown) {
      var m = moduleMeta(id) || {};
      if (m.external || m.writes) return 'unverified';
      return 'ok';
    }
    var s = state.status.modules && state.status.modules[id];
    if (!s) return 'ok';
    if (s.state === 'ok') return 'ok';
    if (s.state === 'killed') return 'killed';
    return 'paused';
  }
  function combinedPrimaryState() {
    var a = moduleState('mod-tx-simulator'), b = moduleState('mod-safety-check');
    var rank = { maintenance: 4, killed: 3, paused: 2, unverified: 1, ok: 0 };
    return rank[a] >= rank[b] ? a : b;
  }
  function canExternal(id) { return moduleState(id) === 'ok'; }
  function canRun() { return combinedPrimaryState() === 'ok'; }

  function statusMessage(id, st) {
    var s = state.status && state.status.modules && state.status.modules[id];
    if (s) { var m = state.lang === 'ja' ? s.messageJa : s.messageEn; if (m) return m; }
    return st === 'unverified' ? t('unverifiedDesc') : t('pausedDesc');
  }

  /* ---------- registry ---------- */
  function fetchRegistry() {
    return Adapter.fetchJson(registryUrl(), {}, 4000).then(function (j) {
      var vr = validateRegistry(j);
      if (!vr) throw new Error('bad registry');
      state.registry = vr; state.registrySource = 'network';
    }).catch(function () {
      state.registry = window.SODefaultRegistry; state.registrySource = 'bundled';
    }).then(function () { state.labels = state.registry.labels || (window.SODefaultRegistry.labels || {}); });
  }

  var scriptCache = {};
  function loadScript(src) {
    if (scriptCache[src]) return scriptCache[src];
    scriptCache[src] = new Promise(function (resolve, reject) {
      var s = document.createElement('script');
      s.src = src; s.async = true;
      s.onload = function () { resolve(); };
      s.onerror = function () { reject(new Error('load failed ' + src)); };
      document.head.appendChild(s);
    });
    return scriptCache[src];
  }
  function withTimeout(p, ms) {
    return new Promise(function (resolve, reject) {
      var done = false;
      var tm = setTimeout(function () { if (!done) { done = true; reject(new Error('timeout')); } }, ms);
      Promise.resolve(p).then(function (v) { if (!done) { done = true; clearTimeout(tm); resolve(v); } }, function (e) { if (!done) { done = true; clearTimeout(tm); reject(e); } });
    });
  }

  /* ---------- context for modules ---------- */
  function makeCtx() {
    return {
      lang: state.lang, t: t, t2: t2, h: h, level: level, dateLabel: dateLabel,
      heartbeat: state.heartbeat, share: Share,
      canExternal: canExternal, canRun: canRun,
      detect: Detect.detect,
      openShare: openShare,
      sampleChoice: function () { return state.sampleChoice; },
      setSampleChoice: function (k) { state.sampleChoice = k; },
      runSample: runSample, runInput: runInput,
      scan: Adapter.scan,
      revealWarning: revealWarning,
      renderScan: function (r, addr) { return renderScanSection(r, addr); },
      weatherRefreshMs: state.config && state.config.weatherRefreshMs ? state.config.weatherRefreshMs : 20000
    };
  }

  /* ---------- rendering ---------- */
  var ICONS = {
    grid: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/></svg>',
    radar: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="4.5"/><path d="M12 12l6-6"/></svg>',
    pen: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 20l4-1 11-11-3-3L5 16z"/><path d="M14 7l3 3"/></svg>',
    wallet: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="6" width="18" height="13" rx="2"/><path d="M3 10h18"/><circle cx="16.5" cy="14.5" r="1.2"/></svg>',
    note: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="5" y="3" width="14" height="18" rx="2"/><path d="M9 8h6M9 12h6M9 16h3"/></svg>',
    pause: '<svg width="16" height="16" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><rect x="6" y="5" width="4" height="14" rx="1"/><rect x="14" y="5" width="4" height="14" rx="1"/></svg>'
  };
  function labelOf(id) {
    var l = state.labels[id];
    if (l) return l[state.lang] || l.ja;
    return [id, ''];
  }
  function pausedBox(id, st, name) {
    var box = h('div', 'pausedbox');
    var title = st === 'unverified' ? t('unverified') : st === 'killed' ? t('killed') : t('paused');
    var pt = h('div', 'pt'); SODom.setSvg(pt, ICONS.pause); pt.appendChild(document.createTextNode(title + (name ? '：' + name : '')));
    if (state.lang === 'en') pt.lastChild.textContent = title + (name ? ': ' + name : '');
    box.appendChild(pt);
    box.appendChild(h('div', 'ps', statusMessage(id, st)));
    box.setAttribute('data-state', st);
    return box;
  }
  function fallbackBox(name) {
    var box = h('div', 'fallback');
    box.appendChild(h('div', 'ft', t('preparing') + (name ? '（' + name + '）' : '')));
    box.appendChild(h('div', 'fs', t('preparingDesc')));
    box.setAttribute('data-state', 'fallback');
    return box;
  }

  function renderExtension(m, holder) {
    var lab = labelOf(m.id);
    var st = moduleState(m.id);
    SODom.clear(holder);
    var btn = h('button', 'mod');
    btn.type = 'button';
    btn.setAttribute('data-module', m.id);
    var ic = h('div', 'micon'); SODom.setSvg(ic, ICONS[m.icon] || ICONS.grid);
    var tx = h('div', 'mtext');
    tx.appendChild(h('span', 'n', lab[0]));
    tx.appendChild(h('span', 's', lab[1]));
    btn.appendChild(ic); btn.appendChild(tx);
    var tag;
    if (st === 'ok') { tag = (isLiveStatus(m.status) && m.entry) ? t('liveCard') : t('comingSoon') + ' · v1.0'; }
    if (st === 'ok') { if (isLiveStatus(m.status) && m.entry) btn.className = 'mod live'; }
    else { btn.className = 'mod paused'; tag = st === 'unverified' ? t('unverified') : st === 'killed' ? t('killed') : t('paused'); }
    btn.appendChild(h('span', 'mtag', tag));
    btn.setAttribute('data-state', st);
    btn.addEventListener('click', function () { openExtension(m.id); });
    holder.appendChild(btn);
  }

  function mountModule(m, holder) {
    SODom.clear(holder);
    holder.setAttribute('data-module', m.id);
    var name = m.slot === 'extensions' ? labelOf(m.id)[0] : '';
    if (m.slot === 'extensions') { renderExtension(m, holder); return Promise.resolve(); }
    var st = m.slot === 'primary' ? combinedPrimaryState() : moduleState(m.id);
    if (st !== 'ok') {
      // weather: keep read-only content but block external share when unverified; paused/killed/maintenance -> paused box
      if (st === 'unverified' && m.id === 'mod-weather') { /* render normally; share button disabled by canExternal */ }
      else { var pb = pausedBox(m.id, st, ''); if (m.slot === 'top') pb.classList.add('toppause'); holder.appendChild(pb); holder.setAttribute('data-state', st); return Promise.resolve(); }
    }
    holder.setAttribute('data-state', st);
    if (!m.entry) { holder.appendChild(fallbackBox(name)); return Promise.resolve(); }
    var timeout = m.timeoutMs || 5000;
    // mount into a detached staging node so a late (timed-out) module cannot overwrite the fallback later
    var stage = h('div', 'stage');
    return withTimeout(loadScript(m.entry).then(function () {
      var mod = window.SOModules && window.SOModules[m.id];
      if (!mod || typeof mod.mount !== 'function') throw new Error('no module ' + m.id);
      state.mounted[m.id] = mod;
      return mod.mount(stage, makeCtx());
    }), timeout).then(function () {
      SODom.clear(holder);
      if (!stage.firstChild) { holder.appendChild(fallbackBox(name)); return; }
      while (stage.firstChild) holder.appendChild(stage.firstChild);
    }).catch(function () {
      SODom.clear(holder);
      holder.appendChild(fallbackBox(name));
      holder.setAttribute('data-state', 'fallback');
    });
  }

  function renderAll() {
    var slots = { top: $('slot-top'), primary: $('slot-primary'), extensions: $('slot-extensions') };
    Object.keys(slots).forEach(function (k) { SODom.clear(slots[k]); });
    var mods = (state.registry.modules || []).filter(function (m) {
      if (!(m.enabled !== false && m.status !== 'disabled' && !m.hosted && slots[m.slot])) return false;
      // Coming-soon extension slots stay defined in modules.json but are not drawn: only usable tools are shown.
      if (m.slot === 'extensions' && !(isLiveStatus(m.status) && m.entry)) return false;
      return true;
    });
    var order = { top: 0, primary: 1, extensions: 2 };
    mods.sort(function (a, b) { return (order[a.slot] - order[b.slot]) || ((a.order || 0) - (b.order || 0)); });
    var jobs = mods.map(function (m) {
      var holder = h('div', 'modhost');
      holder.setAttribute('data-module', m.id);
      slots[m.slot].appendChild(holder);
      return mountModule(m, holder);
    });
    $('sec-ext-wrap').hidden = !$('slot-extensions').children.length;
    return Promise.all(jobs).then(function () {
      document.documentElement.setAttribute('data-ready', 'true');
      alignScrollEdge();
      window.__SO_READY_AT = performance.now();
    });
  }

  function renderChrome() {
    document.documentElement.lang = state.lang;
    $('guest-text').textContent = t('guest');
    $('sec-next').textContent = t('secNext'); $('sec-next-r').textContent = t('secNextR');
    $('sec-ext').textContent = t('secExt'); $('sec-ext-r').textContent = t('secExtR');
    $('foot').textContent = t('foot');
    var fl = $('foot-links');
    if (fl) {
      SODom.clear(fl);
      [['privacy.html', 'footPrivacy', false], ['terms.html', 'footTerms', false], ['https://github.com/shib-00/shibarium-observatory/issues', 'footIssues', true], ['https://github.com/shib-00/shibarium-observatory', 'footRepo', true]].forEach(function (L) {
        var a = document.createElement('a'); a.href = L[0] + (L[2] ? '' : '?lang=' + state.lang); a.textContent = t(L[1]);
        if (L[2]) { a.target = '_blank'; a.rel = 'noopener noreferrer'; }
        fl.appendChild(a);
      });
    }
    $('open-data').textContent = t('dataBtn');
    $('verify-top-text').textContent = t('verifyTop');
    $('open-verify-top').setAttribute('aria-label', t('guest') + ' — ' + t('verifyBtn'));
    $('open-verify-bottom').textContent = t('verifyBtn');
    renderGuide();
    renderFirstLook();
    renderAiLinks();
    if (state.sheetKind === 'verify' && !$('sheet').hidden) { $('sheet-title').textContent = t('verifyTitle'); renderVerify($('sheet-body')); }
    $('sheet-close').setAttribute('aria-label', t('close'));
    ['ja', 'en'].forEach(function (l) {
      var b = $('lang-' + l); var on = state.lang === l;
      b.className = on ? 'on' : ''; b.setAttribute('aria-pressed', on ? 'true' : 'false');
    });
    var ns = $('netstate');
    if (!navigator.onLine) { ns.hidden = false; ns.textContent = t('offline'); }
    else if (state.heartbeat && state.heartbeat.fallback) { ns.hidden = false; ns.textContent = t('cached'); }
    else ns.hidden = true;
    var gb = $('global-banner');
    var maint = state.statusKnown && state.status && state.status.global && state.status.global.state === 'maintenance';
    gb.hidden = !maint; gb.textContent = maint ? t('maint') : '';
    document.body.setAttribute('data-status-source', state.statusSource);
    document.body.setAttribute('data-registry-source', state.registrySource);
  }

  /* ---------- sheet ---------- */
  var lastFocus = null;
  function openSheet(title, build, kind) {
    if ($('sheet').hidden || !lastFocus) lastFocus = document.activeElement;
    state.sheetKind = kind || null;
    $('sheet-title').textContent = title;
    var body = $('sheet-body'); SODom.clear(body);
    build(body);
    $('sheet').hidden = false; $('sheet-backdrop').hidden = false;
    $('sheet-close').focus();
  }
  function closeSheet() {
    $('sheet').hidden = true; $('sheet-backdrop').hidden = true;
    state.sheetKind = null;
    if (lastFocus && lastFocus.focus) { try { lastFocus.focus(); } catch (e) {} }
  }
  $('sheet-close').addEventListener('click', closeSheet);
  $('sheet').addEventListener('keydown', function (e) {
    if (e.key !== 'Tab' && e.keyCode !== 9) return;
    var f = [].slice.call($('sheet').querySelectorAll('button:not([disabled]), a[href], input:not([disabled]), select, textarea, [tabindex]:not([tabindex="-1"])')).filter(function (x) { return x.getClientRects().length > 0; });
    if (!f.length) return;
    var first = f[0], last = f[f.length - 1];
    if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
    else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
    else if (!$('sheet').contains(document.activeElement)) { e.preventDefault(); first.focus(); }
  });
  $('sheet-backdrop').addEventListener('click', closeSheet);
  document.addEventListener('keydown', function (e) { if ((e.key === 'Escape' || e.keyCode === 27) && !$('sheet').hidden) closeSheet(); });

  function badge(lv) {
    var b = h('span', 'badge lv-' + lv);
    var icon = lv === 'green' ? '<path d="M5 12l5 5 9-10"/>' : lv === 'amber' ? '<path d="M12 4l9 16H3z"/><path d="M12 10v4M12 17v.5"/>' : lv === 'red' ? '<circle cx="12" cy="12" r="8"/><path d="M8 8l8 8"/>' : '<circle cx="12" cy="12" r="8"/><path d="M9.5 9.5a2.5 2.5 0 115 0c0 1.5-2.5 2-2.5 3.5M12 17v.5"/>';
    SODom.setSvg(b, '<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' + icon + '</svg>');
    b.appendChild(document.createTextNode(t('lv_' + lv)));
    return b;
  }
  function brandLogo(size) {
    return '<svg width="' + size + '" height="' + size + '" viewBox="0 0 28 28" aria-hidden="true"><circle cx="14" cy="14" r="13" fill="none" stroke="currentColor" stroke-width="1.5" opacity=".5"/><circle cx="14" cy="14" r="8" fill="none" stroke="currentColor" stroke-width="1.5"/><circle cx="14" cy="14" r="3" fill="currentColor"/><path d="M14 14L23 6" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/></svg>';
  }

  function openShare(text) {
    // re-check kill switch at the moment of the click; only allow the fixed https X intent URL
    if (!(canExternal('mod-weather') && combinedPrimaryState() === 'ok')) return;
    var url = Share.intentUrl(state.config && state.config.shareBase, String(text));
    if (!Share.isSafeShareUrl(url)) return;
    window.open(url, '_blank', 'noopener,noreferrer');
  }

  function shareBlock(body, text, cardTitle, cardLine, lv, cardId) {
    var card = h('div', 'sharecard');
    card.id = cardId || 'share-card';
    var br = h('div', 'sc-brand'); SODom.setSvg(br, brandLogo(16)); br.appendChild(document.createTextNode(I18n.brand));
    card.appendChild(br);
    card.appendChild(h('div', 'sc-title' + (lv ? ' lv-' + lv : ''), cardTitle));
    card.appendChild(h('div', 'sc-line', cardLine));
    card.appendChild(h('div', 'sc-date', dateLabel(new Date().toISOString())));
    card.appendChild(h('div', 'disc', t('disc')));
    body.appendChild(h('div', 'rk sharelbl', t('shareCardTitle')));
    body.appendChild(card);
    var ta = document.createElement('textarea');
    ta.className = 'sharetext'; ta.id = 'share-text'; ta.readOnly = true; ta.value = text;
    ta.setAttribute('aria-label', t('shareTextLbl'));
    body.appendChild(ta);
    var row = h('div', 'btnrow');
    var allowed = canExternal('mod-weather') && combinedPrimaryState() === 'ok';
    var x = h('button', 'btn primary', allowed ? t('openX') : t('shareBlocked'));
    x.type = 'button'; x.id = 'share-open-x';
    if (!allowed) { x.disabled = true; x.setAttribute('aria-disabled', 'true'); }
    x.addEventListener('click', function () { if (!x.disabled) openShare(ta.value); });
    var cp = h('button', 'btn', t('copyText'));
    cp.type = 'button'; cp.id = 'share-copy';
    if (!allowed) { cp.disabled = true; }
    cp.addEventListener('click', function () {
      try { ta.select(); document.execCommand('copy'); cp.textContent = t('copied'); } catch (e) {}
    });
    row.appendChild(x); row.appendChild(cp);
    body.appendChild(row);
  }

  function resultSection(kind, lv, title, lines, meta, reasons) {
    var s = h('div', 'res');
    s.setAttribute('data-kind', kind); s.setAttribute('data-level', lv);
    var rh = h('div', 'rh');
    rh.appendChild(h('span', 'rk', title));
    rh.appendChild(badge(lv));
    s.appendChild(rh);
    if (lines && lines.length) {
      s.appendChild(h('div', 'rt', lines[0]));
      if (lines.length > 1) {
        var ul = h('ul');
        lines.slice(1).forEach(function (l) { ul.appendChild(h('li', '', l)); });
        s.appendChild(ul);
      }
    }
    if (reasons && reasons.length) {
      var d = document.createElement('details');
      var sm = document.createElement('summary'); sm.className = 'morebtn';
      sm.appendChild(h('span', 'moretxt', t('details')));
      var chev = h('span', 'chev', '\u203a'); chev.setAttribute('aria-hidden', 'true'); sm.appendChild(chev);
      d.appendChild(sm);
      var ul2 = h('ul'); reasons.forEach(function (r) { ul2.appendChild(h('li', '', r)); });
      d.appendChild(ul2);
      s.appendChild(d);
    }
    if (meta) s.appendChild(h('div', 'rm', meta));
    if (kind === 'safety' || kind === 'simulate') { var rd = h('p', 'disc rdisc', t('resultDisc')); rd.setAttribute('data-result-disc', kind); s.appendChild(rd); }
    return s;
  }


  /* ---------- Step 2: address scan result (shared by main input & Omamori Radar) ---------- */
  function scanBadge(lv) {
    var b = badge(lv);
    b.lastChild.nodeValue = t({ green: 'omScanGreen', amber: 'omScanAmber', red: 'omScanRed', gray: 'omScanGray' }[lv] || 'omScanGray');
    return b;
  }
  function fmtNum(n) { return typeof n === 'number' ? String(n).replace(/\B(?=(\d{3})+(?!\d))/g, ',') : ''; }
  function renderScanSection(r, addr) {
    var L = state.lang;
    var ok = r && r.ok === true;
    var lv = ok && /^(green|amber|red|gray)$/.test(r.level) ? r.level : 'gray';
    var s = h('div', 'res scan');
    s.setAttribute('data-kind', 'scan'); s.setAttribute('data-level', lv);
    s.id = 'scan-result';
    var rh = h('div', 'rh');
    rh.appendChild(h('span', 'rk', t('omResultHead') + (addr && /^0x[0-9a-f]{40}$/i.test(addr) ? ' · ' + addr.slice(0, 6) + '…' + addr.slice(-4) : '')));
    rh.appendChild(scanBadge(lv));
    s.appendChild(rh);
    if (!ok) {
      s.appendChild(h('div', 'rt', t(r && r.code === 'NOT_LIVE' ? 'omNotLive' : 'omUnavail')));
    } else {
      var reasons = Array.isArray(r.reasons) ? r.reasons : [];
      var texts = reasons.map(function (x) { return L === 'en' ? (x.en || x.ja) : (x.ja || x.en); }).filter(function (x) { return !!x; });
      if (!texts.length) texts = [t(lv === 'gray' ? 'omUnavail' : 'omFail')];
      s.appendChild(h('div', 'rt', texts[0]));
      if (texts.length > 1) {
        var ul = h('ul');
        texts.slice(1).forEach(function (x) { ul.appendChild(h('li', '', x)); });
        s.appendChild(ul);
      }
      var meta = [];
      if (r.addressType === 'contract') meta.push(t('omTypeContract'));
      else if (r.addressType === 'eoa') meta.push(t('omTypeEoa'));
      else if (r.addressType === 'delegated-eoa') meta.push(t('omTypeDelegated'));
      if (typeof r.codeBytes === 'number' && r.addressType !== 'eoa') meta.push(t('omCode') + fmtNum(r.codeBytes) + t('omBytes'));
      if (typeof r.blockNumber === 'number') meta.push(t('blockLbl') + ' ' + fmtNum(r.blockNumber));
      if (r.observedAt) meta.push(t('observedAt') + ' ' + dateLabel(r.observedAt));
      if (meta.length) s.appendChild(h('div', 'rm', meta.join(' ・ ')));
    }
    s.appendChild(h('div', 'rm', t('omLimit')));
    var sd = h('p', 'disc rdisc', t('resultDisc')); sd.setAttribute('data-result-disc', 'scan'); s.appendChild(sd);
    return s;
  }

  function kindLabel(res) {
    if (res.sample && !res.fromInput) return t('kSample') + '（' + t('s_' + res.sample) + '）'.replace('（', state.lang === 'ja' ? '（' : ' (').replace('）', state.lang === 'ja' ? '）' : ')');
    return t({ address: 'kAddress', url: 'kUrl', txhash: 'kTxHash', calldata: 'kCalldata', json: 'kJson' }[res.kind] || 'kSample');
  }

  function fmtBlock(n) { return typeof n === 'number' ? String(n).replace(/\B(?=(\d{3})+(?!\d))/g, ',') : ''; }
  function shortBone(v) { if (typeof v !== 'string') return ''; var m = v.match(/^(\d+)(\.\d{0,6})?/); return m ? m[1].replace(/\B(?=(\d{3})+(?!\d))/g, ',') + (m[2] || '') : ''; }
  function renderLiveResult(body, res) {
    SODom.clear(body);
    var L = state.lang;
    var sep = L === 'ja' ? '：' : ': ';
    var srcTxt = res.source === 'live' ? t('sourceLive') : t('sourceUnavailable');
    var info = h('div', 'rm', t('inputKind') + sep + kindLabel(res) + ' ・ ' + t('observedAt') + ' ' + dateLabel(res.observedAt) + ' ・ ' + srcTxt);
    info.id = 'result-meta';
    body.appendChild(info);
    var worst = 'gray';
    if (res.safety) {
      var sf = res.safety;
      var lines = [t('saf_' + sf.key) !== 'saf_' + sf.key ? t('saf_' + sf.key) : t('saf_unknown')];
      if (sf.key === 'knownToken' && sf.tokenSymbol) lines.push((L === 'ja' ? '登録済みトークン：' : 'Registered token: ') + sf.tokenSymbol);
      if (sf.codeBytes !== null && sf.codeBytes !== undefined && sf.key !== 'unavailable') lines.push((L === 'ja' ? 'コントラクトコード：' : 'Contract code: ') + fmtBlock(sf.codeBytes) + (L === 'ja' ? ' バイト' : ' bytes'));
      if (sf.bone) lines.push((L === 'ja' ? 'BONE残高：' : 'BONE balance: ') + shortBone(sf.bone) + ' BONE');
      var meta = sf.blockNumber ? t('blockLbl') + ' ' + fmtBlock(sf.blockNumber) : null;
      body.appendChild(resultSection('safety', sf.level, t('safetyHead'), lines, meta, null));
      worst = sf.level;
    }
    if (res.simulate) {
      var sm = res.simulate;
      var head = sm.status === 'reverted' ? t('simRevert') : sm.status === 'success' ? (sm.level === 'red' ? t('simDangerOk') : t('simOk')) : t('simUnknown');
      var lines2 = [head];
      var k2 = 'sim_' + sm.key;
      lines2.push(t(k2) !== k2 ? t(k2) : t('sim_unknown'));
      if (sm.call) lines2.push((L === 'ja' ? '操作の種類：' : 'Operation: ') + sm.call);
      (sm.warnings || []).forEach(function (w) { var tx = L === 'ja' ? (w.ja || w.en) : (w.en || w.ja); if (tx) lines2.push(tx); });
      var meta2 = sm.blockNumber ? t('blockLbl') + ' ' + fmtBlock(sm.blockNumber) : null;
      body.appendChild(resultSection('simulate', sm.level, t('simHead'), lines2, (meta2 ? meta2 + ' ・ ' : '') + t('simNote'), null));
      worst = sm.level;
    }
    body.appendChild(h('p', 'disc', t('disc')));
    if (worst === 'red') {
      var stop = h('button', 'btn', t('stopped'));
      stop.type = 'button'; stop.id = 'stop-send';
      stop.classList.add('full');
      var holder = h('div'); holder.id = 'blocked-holder';
      stop.addEventListener('click', function () {
        stop.disabled = true;
        Store.addHistory({ at: new Date().toISOString(), kind: res.kind || 'input', level: 'red', event: 'blocked' });
        SODom.clear(holder);
        holder.appendChild(h('p', 'msg ok', t('stoppedDone')));
        var finding = res.simulate ? t('sim_' + res.simulate.key) : (res.safety ? t('saf_' + res.safety.key) : '');
        shareBlock(holder, Share.blockedText(L, shortDate(), finding), t('blockedCardTitle'), finding, 'red', 'blocked-card');
      });
      body.appendChild(stop);
      body.appendChild(holder);
    }
  }

  function renderResult(body, res) {
    if (res && res.live) return renderLiveResult(body, res);
    SODom.clear(body);
    var L = state.lang;
    if (res.sampleKey) {
      var seg = h('div', 'seg'); seg.id = 'sheet-samples'; seg.setAttribute('role', 'group');
      ['green', 'amber', 'red'].forEach(function (k) {
        var b = h('button', ''); b.type = 'button'; b.id = 'sheet-sample-' + k; b.setAttribute('data-sample', k);
        b.appendChild(h('span', 'dot ' + DOT_CLASS[k]));
        b.appendChild(document.createTextNode(t('s_' + k)));
        b.setAttribute('aria-pressed', res.sampleKey === k ? 'true' : 'false');
        b.addEventListener('click', function () {
          if (!canRun()) return;
          state.sampleChoice = k;
          Adapter.check({ kind: 'sample', route: 'both' }, '', k).then(function (r2) {
            r2.sampleKey = k; r2.fromInput = false; r2.route = 'both';
            Store.addHistory({ at: new Date().toISOString(), kind: 'sample', sample: k, level: r2.safety ? r2.safety.level : 'gray' });
            state.lastResult = r2; renderResult(body, r2);
          });
        });
        seg.appendChild(b);
      });
      body.appendChild(seg);
    }
    var info = h('div', 'rm', t('inputKind') + (L === 'ja' ? '：' : ': ') + kindLabel(res) + ' ・ ' + t('observedAt') + ' ' + dateLabel(res.observedAt) + ' ・ ' + (res.source === 'local' ? t('sourceLocal') : t('sourceMock')));
    info.id = 'result-meta';
    body.appendChild(info);

    var worst = 'green';
    var rank = { green: 0, gray: 1, amber: 2, red: 3 };
    if (res.safety && (res.route !== 'simulate' || !res.fromInput)) {
      var sf = res.safety;
      body.appendChild(resultSection('safety', sf.level, t('safetyHead'), [sf.summary[L] || sf.summary.ja], null, sf.reasons ? (sf.reasons[L] || sf.reasons.ja) : null));
      if (rank[sf.level] > rank[worst]) worst = sf.level;
    }
    if (res.simulate && (res.route !== 'safety' || !res.fromInput)) {
      var sm = res.simulate;
      var lines = [t(sm.status === 'reverted' ? 'simRevert' : (sm.level === 'red' ? 'simDangerOk' : 'simOk'))].concat(sm.decoded ? (sm.decoded[L] || sm.decoded.ja) : []);
      body.appendChild(resultSection('simulate', sm.level, t('simHead'), lines, t('simNote'), null));
      if (rank[sm.level] > rank[worst]) worst = sm.level;
    }
    body.appendChild(h('p', 'disc', t('disc')));

    if (worst === 'red') {
      var stop = h('button', 'btn', t('stopped'));
      stop.type = 'button'; stop.id = 'stop-send';
      stop.classList.add('full');
      var holder = h('div'); holder.id = 'blocked-holder';
      stop.addEventListener('click', function () {
        stop.disabled = true;
        Store.addHistory({ at: new Date().toISOString(), kind: res.kind || 'sample', level: 'red', event: 'blocked' });
        SODom.clear(holder);
        holder.appendChild(h('p', 'msg ok', t('stoppedDone')));
        var finding = res.simulate && res.simulate.decoded ? (res.simulate.decoded[L] || res.simulate.decoded.ja)[0] : (res.safety ? res.safety.summary[L] : '');
        shareBlock(holder, Share.blockedText(L, shortDate(), finding), t('blockedCardTitle'), finding, 'red', 'blocked-card');
      });
      body.appendChild(stop);
      body.appendChild(holder);
    } else if (res.sampleKey) {
      var hb = state.heartbeat && state.heartbeat.data || {};
      var w = { gas: t(hb.gas === 'high' ? 'gasHigh' : hb.gas === 'mid' ? 'gasMid' : 'gasLow'), safety: t(worst === 'green' ? 'safeGood' : worst === 'amber' ? 'safeCaution' : 'lv_gray') };
      shareBlock(body, Share.weatherText(L, w, dateLabel(state.heartbeat && state.heartbeat.observedAt)), t('weatherTitle'), (L === 'ja' ? 'ガス代目安：' : 'Gas: ') + w.gas + (L === 'ja' ? ' ／ 異常の有無：' : ' / Anomaly check: ') + w.safety, worst === 'gray' ? '' : worst);
    }
  }

  function showResult(res) {
    state.lastResult = res;
    openSheet(t('resultTitle'), function (body) { renderResult(body, res); });
  }

  /* UI v2 loading state: while a check is in flight, disable the primary CTA, relabel it, and show a calm skeleton (Step 1 state 3). */
  function beginLoading(btn) {
    btn = $('cta-sample') || btn;
    if (!btn) return function () {};
    var guard = btn.closest('.guard') || btn.parentNode;
    if (btn.disabled) return function () {};
    var label = btn.textContent;
    btn.disabled = true; btn.setAttribute('aria-busy', 'true'); btn.textContent = t('v2Checking');
    var sk = h('div', 'skeleton'); sk.id = 'check-loading'; sk.setAttribute('role', 'status'); sk.setAttribute('aria-live', 'polite');
    sk.setAttribute('aria-label', t('v2Checking'));
    sk.appendChild(h('i', '')); sk.appendChild(h('i', ''));
    btn.parentNode.insertBefore(sk, btn.nextSibling);
    guard.setAttribute('aria-busy', 'true');
    return function () {
      btn.disabled = false; btn.removeAttribute('aria-busy'); btn.textContent = label;
      guard.removeAttribute('aria-busy');
      if (sk.parentNode) sk.parentNode.removeChild(sk);
    };
  }
  function runSample(key, btn) {
    var t0 = performance.now();
    var done = beginLoading(btn);
    Adapter.check({ kind: 'sample', route: 'both' }, '', key).then(function (res) {
      done();
      res.sampleKey = key; res.fromInput = false; res.route = 'both';
      Store.addHistory({ at: new Date().toISOString(), kind: 'sample', sample: key, level: res.safety ? res.safety.level : 'gray' });
      showResult(res);
      window.__SO_LAST_SAMPLE_MS = performance.now() - t0;
    }, function () { done(); });
  }
  function radarActive() {
    var m = moduleMeta('mod-omamori-radar');
    return !!(m && m.enabled !== false && m.entry && isLiveStatus(m.status) && moduleState('mod-omamori-radar') === 'ok');
  }
  function runInput(value, det, btn) {
    var t0 = performance.now();
    if (det && det.kind === 'address' && radarActive() && state.config && state.config.dataSource === 'live') {
      var addr = String(value).trim();
      var doneScan = beginLoading(btn);
      Adapter.scan(addr).then(function (r) {
        doneScan();
        var lv = r && r.ok === true ? r.level : 'gray';
        Store.addHistory({ at: new Date().toISOString(), kind: 'address', level: lv });
        openSheet(t('resultTitle'), function (body) {
          body.appendChild(renderScanSection(r, addr.toLowerCase()));
          body.appendChild(h('p', 'disc', t('disc')));
        });
        window.__SO_LAST_INPUT_MS = performance.now() - t0;
      }, function () { doneScan(); });
      return;
    }
    var doneInput = beginLoading(btn);
    Adapter.check(det, value, null).then(function (res) {
      doneInput();
      res.fromInput = true; res.kind = det.kind; res.route = det.route;
      // never store the raw input
      Store.addHistory({ at: new Date().toISOString(), kind: det.kind, level: (det.route === 'simulate' ? (res.simulate && res.simulate.level) : (res.safety && res.safety.level)) || 'gray' });
      showResult(res);
      window.__SO_LAST_INPUT_MS = performance.now() - t0;
    }, function () { doneInput(); });
  }

  function openExtension(id) {
    state.openExtensionId = id;
    var st = moduleState(id);
    var lab = labelOf(id);
    var meta = moduleMeta(id);
    if (meta && meta.entry && isLiveStatus(meta.status)) {
      openSheet(lab[0], function (body) {
        if (st !== 'ok') { body.appendChild(pausedBox(id, st, '')); body.appendChild(h('p', 'disc', t('disc'))); return; }
        var host = h('div', 'exthost'); body.appendChild(host);
        var stage = h('div', 'stage');
        withTimeout(loadScript(meta.entry).then(function () {
          var mod = window.SOModules && window.SOModules[id];
          if (!mod || typeof mod.mount !== 'function') throw new Error('no module');
          var ctx = makeCtx();
          ctx.moduleState = function () { return moduleState(id); };
          ctx.portfolio = Adapter.portfolio;
          return mod.mount(stage, ctx);
        }), meta.timeoutMs || 5000).then(function () {
          if (moduleState(id) !== 'ok') { SODom.clear(host); host.appendChild(pausedBox(id, moduleState(id), '')); return; }
          while (stage.firstChild) host.appendChild(stage.firstChild);
          var f = host.querySelector('input');
          if (f) { try { f.focus(); } catch (e) {} }
        }).catch(function () { SODom.clear(host); host.appendChild(fallbackBox(lab[0])); });
      });
      return;
    }
    openSheet(lab[0], function (body) {
      if (st !== 'ok') { body.appendChild(pausedBox(id, st, '')); }
      else {
        body.appendChild(h('p', '', lab[1]));
        body.appendChild(h('p', 'disc', t('extDesc')));
      }
      if (id === 'mod-trade-note') body.appendChild(h('p', 'disc', t('tradeNoteNote')));
      body.appendChild(h('p', 'disc', t('disc')));
    });
  }

  /* ---------- settings & data ---------- */
  function openData() {
    openSheet(t('dataTitle'), function (body) {
      body.classList.add('form');
      var d = Store.load();
      body.appendChild(h('div', 'rk', t('history') + ' · schemaVersion ' + d.schemaVersion));
      var ul = h('ul', 'hist'); ul.id = 'history-list';
      if (!d.history.length) ul.appendChild(h('li', '', t('noHistory')));
      d.history.filter(function (it) { return Store.isHistoryItem ? Store.isHistoryItem(it) : (it && typeof it === 'object'); }).slice(0, 10).forEach(function (it) {
        ul.appendChild(h('li', '', dateLabel(it.at) + ' · ' + (it.kind || '') + (it.sample ? '/' + it.sample : '') + ' · ' + t('lv_' + (it.level || 'gray')) + (it.event === 'blocked' ? ' · ' + t('blockedCardTitle') : '')));
      });
      body.appendChild(ul);
      var msg = h('p', 'msg'); msg.id = 'data-msg'; msg.setAttribute('aria-live', 'polite');
      var ex = h('button', 'btn primary', t('exportBtn')); ex.type = 'button'; ex.id = 'export-btn'; ex.classList.add('full');
      ex.addEventListener('click', function () {
        var text = Store.exportData();
        window.__SO_LAST_EXPORT = text;
        try {
          var blob = new Blob([text], { type: 'application/json' });
          var a = document.createElement('a');
          a.href = URL.createObjectURL(blob); a.download = 'shibarium-observatory-backup.json';
          document.body.appendChild(a); a.click(); document.body.removeChild(a);
        } catch (e) {}
        msg.className = 'msg ok'; msg.textContent = t('exported');
      });
      body.appendChild(ex);
      var lab = document.createElement('label'); lab.textContent = t('importLbl'); lab.setAttribute('for', 'import-file');
      body.appendChild(lab);
      var fi = document.createElement('input'); fi.type = 'file'; fi.id = 'import-file'; fi.accept = 'application/json,.json';
      fi.className = 'sr-file'; fi.tabIndex = -1; fi.setAttribute('aria-hidden', 'true');
      var frow = h('div', 'filepick');
      var fb = h('button', 'btn filepick-btn', t('filePick')); fb.type = 'button'; fb.id = 'import-file-btn';
      var fn = h('span', 'filepick-name', t('fileNone')); fn.id = 'import-file-name';
      fb.addEventListener('click', function () { fi.click(); });
      fi.addEventListener('change', function () { var f = fi.files && fi.files[0]; fn.textContent = f ? String(f.name).slice(0, 80) : t('fileNone'); });
      frow.appendChild(fb); frow.appendChild(fn);
      body.appendChild(fi);
      body.appendChild(frow);
      var im = h('button', 'btn', t('importBtn')); im.type = 'button'; im.id = 'import-btn'; im.classList.add('full');
      im.addEventListener('click', function () {
        var f = fi.files && fi.files[0];
        if (!f) { msg.className = 'msg ng'; msg.textContent = t('importBad'); return; }
        if (f.size > 262144) { msg.className = 'msg ng'; msg.textContent = t('importBad'); return; } // backup size cap 256 KiB
        var r = new FileReader();
        r.onload = function () {
          var out = Store.importData(String(r.result));
          if (out.ok) { msg.className = 'msg ok'; msg.textContent = t('imported'); applyLang(Store.load().prefs.lang); refresh(); setTimeout(function () { openData(); $('data-msg').className = 'msg ok'; $('data-msg').textContent = t('imported'); }, 50); }
          else { msg.className = 'msg ng'; msg.textContent = t('importBad'); }
        };
        r.readAsText(f);
      });
      body.appendChild(im);
      var cl = h('button', 'btn', t('clearBtn')); cl.type = 'button'; cl.id = 'clear-btn'; cl.classList.add('full');
      cl.addEventListener('click', function () {
        if (!window.confirm(t('clearConfirm'))) return;
        Store.clear(); applyLang('ja'); refresh();
        setTimeout(function () { openData(); $('data-msg').className = 'msg ok'; $('data-msg').textContent = t('cleared'); }, 50);
      });
      body.appendChild(cl);
      body.appendChild(msg);
      body.appendChild(h('p', 'disc', t('disc')));
    });
  }
  $('open-data').addEventListener('click', openData);

  /* ---------- proof of safety (verify yourself) ----------
     Static, local content only: no network request is made when opening this sheet.
     Links are fixed constants (never built from input) and open with noopener noreferrer. */
  var VERIFY_LINKS = [
    { key: 'verifyRepo', href: 'https://github.com/shib-00/shibarium-observatory' },
    { key: 'verifyRelease', href: 'https://github.com/shib-00/shibarium-observatory/releases/tag/v1.0.5' }
  ];
  var ISSUES_URL = 'https://github.com/shib-00/shibarium-observatory/issues';
  function ghLink(href, label, key) {
    var a = document.createElement('a');
    a.className = 'vlink'; a.href = href; a.target = '_blank'; a.rel = 'noopener noreferrer';
    a.setAttribute('data-verify-link', key);
    SODom.setSvg(a, '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M14 4h6v6"/><path d="M20 4l-9 9"/><path d="M18 14v5a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V7a1 1 0 0 1 1-1h5"/></svg>');
    a.appendChild(h('span', '', label));
    a.appendChild(h('span', 'sr', t('verifyExt')));
    return a;
  }
  function renderVerify(body) {
    SODom.clear(body);
    body.classList.remove('form');
    var wrap = h('div', 'verify'); wrap.id = 'verify-panel';
    wrap.appendChild(h('p', 'vlead', t('verifyLead')));
    var ol = h('ol', 'vlist');
    [['verify1T', 'verify1D'], ['verify2T', 'verify2D'], ['verify3T', 'verify3D'], ['verify4T', 'verify4D']].forEach(function (pair, i) {
      var li = h('li', 'vitem'); li.setAttribute('data-verify-item', String(i + 1));
      li.appendChild(h('h3', 'vt', t(pair[0])));
      li.appendChild(h('p', 'vd', t(pair[1])));
      if (i === 3) li.appendChild(h('p', 'vd', t('verify4D2')));
      if (i === 1) {
        var links = h('div', 'vlinks');
        VERIFY_LINKS.forEach(function (L) {
          if (!/^https:\/\/github\.com\/shib-00\/shibarium-observatory(\/|$)/.test(L.href)) return;
          var a = document.createElement('a');
          a.className = 'vlink'; a.href = L.href; a.target = '_blank'; a.rel = 'noopener noreferrer';
          a.setAttribute('data-verify-link', L.key);
          SODom.setSvg(a, '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M14 4h6v6"/><path d="M20 4l-9 9"/><path d="M18 14v5a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V7a1 1 0 0 1 1-1h5"/></svg>');
          a.appendChild(h('span', '', t(L.key)));
          a.appendChild(h('span', 'sr', t('verifyExt')));
          links.appendChild(a);
        });
        li.appendChild(links);
      }
      ol.appendChild(li);
    });
    wrap.appendChild(ol);
    var info = h('div', 'vitem vinfo'); info.id = 'verify-info';
    info.appendChild(h('h3', 'vt', t('verify5T')));
    var dl = h('dl', 'vdl');
    function row(k, vNode) { dl.appendChild(h('dt', '', t(k))); var dd = h('dd', ''); if (typeof vNode === 'string') dd.textContent = vNode; else dd.appendChild(vNode); dl.appendChild(dd); }
    row('verifyOp', t('verifyOpV'));
    row('verifyContact', ghLink(ISSUES_URL, t('verifyContactLink'), 'verifyIssues'));
    row('verifySrc', ghLink('https://github.com/shib-00/shibarium-observatory', 'github.com/shib-00/shibarium-observatory', 'verifySrcRepo'));
    row('verifyBasis', t('verifyBasisV'));
    row('verifyData', t('verifyDataV'));
    var legal = h('dd', 'vlegal');
    [['privacy.html', 'footPrivacy'], ['terms.html', 'footTerms']].forEach(function (L) { var a = document.createElement('a'); a.className = 'vlink'; a.href = L[0] + '?lang=' + state.lang; a.textContent = t(L[1]); legal.appendChild(a); });
    dl.appendChild(legal);
    info.appendChild(dl);
    wrap.appendChild(info);
    wrap.appendChild(h('p', 'disc', t('verifyNote')));
    wrap.appendChild(h('p', 'disc', t('disc')));
    body.appendChild(wrap);
  }
  function openVerify() { openSheet(t('verifyTitle'), renderVerify, 'verify'); }
  $('open-verify-top').addEventListener('click', openVerify);

  /* ---------- v1.0.5 first-look guide: How to use / Benchmark / Links / FAQ (collapsed <details>, static local content) ----------
     Links are fixed constants (never built from input) and open with noopener noreferrer. No network request is made here. */
  var GUIDE_LINKS = {
    repo: 'https://github.com/shib-00/shibarium-observatory',
    release: 'https://github.com/shib-00/shibarium-observatory/releases/tag/v1.0.5',
    x: 'https://x.com/shibite_',
    npm: 'https://www.npmjs.com/package/@shib-00/shibarium-observatory-mcp'
  };
  var MCP_CMD = 'npx -y @shib-00/shibarium-observatory-mcp';
  var MCP_REGISTRY = 'io.github.shib-00/shibarium-observatory';
  function guideLink(href, label, key) {
    if (!/^https:\/\/(github\.com\/shib-00\/shibarium-observatory(\/|$)|x\.com\/shibite_$|www\.npmjs\.com\/package\/@shib-00\/shibarium-observatory-mcp$)/.test(href)) return null;
    var a = ghLink(href, label, key);
    a.classList.add('gdlink');
    var srn = a.querySelector('.sr'); if (srn) a.removeChild(srn);
    a.setAttribute('aria-label', label + t('verifyExt'));
    return a;
  }
  function guideDetails(id, titleKey, build) {
    var d = document.createElement('details'); d.className = 'gd'; d.id = id;
    var sm = document.createElement('summary'); sm.id = id + '-summary';
    sm.appendChild(h('span', 'gdt', t(titleKey)));
    d.appendChild(sm);
    var body = h('div', 'gdb'); build(body); d.appendChild(body);
    return d;
  }
  function renderGuide() {
    var g = $('guide'); if (!g) return;
    var open = {};
    [].slice.call(g.querySelectorAll('details')).forEach(function (d) { open[d.id] = d.open; });
    SODom.clear(g);
    var how = guideDetails('guide-how', 'gdHow', function (b) {
      var ol = h('ol', 'gsteps');
      ['gdHow1', 'gdHow2', 'gdHow3'].forEach(function (k) { ol.appendChild(h('li', '', t(k))); });
      b.appendChild(ol);
    });
    var bench = guideDetails('guide-bench', 'gdBench', function (b) {
      var ul = h('ul', 'gbench');
      ['gdBench1', 'gdBench2', 'gdBench3'].forEach(function (k) { var li = h('li', '', t(k)); li.setAttribute('data-bench', k); ul.appendChild(li); });
      b.appendChild(ul);
      b.appendChild(h('p', 'gdnote', t('gdBenchScope')));
      b.appendChild(h('p', 'gdnote', t('gdBenchNote')));
    });
    var links = guideDetails('guide-links', 'gdLinks', function (b) {
      var box = h('div', 'gdlinks');
      [[GUIDE_LINKS.repo, 'gdGh', 'guideRepo'], [GUIDE_LINKS.release, 'gdRel', 'guideRelease'], [GUIDE_LINKS.x, 'gdX', 'guideX']].forEach(function (L) {
        var a = guideLink(L[0], t(L[1]), L[2]); if (a) box.appendChild(a);
      });
      b.appendChild(box);
      var mcp = h('div', 'mcp'); mcp.id = 'guide-mcp';
      mcp.appendChild(h('p', 'mcpt', t('gdMcp')));
      mcp.appendChild(h('p', 'mcpk', t('gdMcpCmd')));
      var code = h('code', 'mcpcode', MCP_CMD); code.id = 'mcp-cmd'; mcp.appendChild(code);
      var box2 = h('div', 'gdlinks');
      var npm = guideLink(GUIDE_LINKS.npm, t('gdNpm'), 'guideNpm'); if (npm) box2.appendChild(npm);
      mcp.appendChild(box2);
      var reg = h('p', 'mcpreg'); reg.appendChild(document.createTextNode(t('gdReg')));
      var rc = h('code', '', MCP_REGISTRY); rc.id = 'mcp-registry'; reg.appendChild(rc);
      mcp.appendChild(reg);
      b.appendChild(mcp);
    });
    var faq = guideDetails('guide-faq', 'gdFaq', function (b) {
      var dl = h('dl', 'faq');
      [['gdFaq1Q', 'gdFaq1A'], ['gdFaq2Q', 'gdFaq2A'], ['gdFaq3Q', 'gdFaq3A']].forEach(function (q, i) {
        var item = h('div', 'faqitem'); item.setAttribute('data-faq', String(i + 1));
        item.appendChild(h('dt', '', 'Q. ' + t(q[0])));
        item.appendChild(h('dd', '', 'A. ' + t(q[1])));
        dl.appendChild(item);
      });
      b.appendChild(dl);
    });
    [how, bench, links, faq].forEach(function (d) { if (open[d.id]) d.open = true; g.appendChild(d); });
  }
  $('open-verify-bottom').addEventListener('click', openVerify);

  /* ---------- T-39: first-look facts (always visible, never collapsed) + AI entry points (static, fixed links) ---------- */
  var FL_LINKS = { repo: 'https://github.com/shib-00/shibarium-observatory', x: 'https://x.com/shibite_' };
  // Official X logo path (24x24 viewBox), used by the bottom-left @shibite_ button.
  var X_MARK_PATH = 'M18.244 2.25h3.308l-7.227 8.26 8.502 11.24H16.17l-5.214-6.817L4.99 21.75H1.68l7.73-8.835L1.254 2.25H8.08l4.713 6.231zm-1.161 17.52h1.833L7.084 4.126H5.117z';
  var AI_LINKS = [
    { href: 'llms.txt', key: 'aiLlms', id: 'ai-llms', ext: false },
    { href: 'openapi.json', key: 'aiOpenapi', id: 'ai-openapi', ext: false },
    { href: 'https://www.npmjs.com/package/@shib-00/shibarium-observatory-mcp', key: 'aiMcp', id: 'ai-mcp', ext: true },
    { href: 'logs/heartbeat.json', key: 'aiLog', id: 'ai-log', ext: false }
  ];
  var EXT_ICON = '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M14 4h6v6"/><path d="M20 4l-9 9"/><path d="M18 14v5a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V7a1 1 0 0 1 1-1h5"/></svg>';
  function tapLink(href, label, id, ext) {
    var a = document.createElement('a');
    a.className = 'taplink'; a.href = href; a.id = id;
    if (ext) { a.target = '_blank'; a.rel = 'noopener noreferrer'; }
    SODom.setSvg(a, EXT_ICON);
    a.appendChild(h('span', 'taplbl', label));
    var chev = h('span', 'chev', ext ? '\u2197' : '\u203a'); chev.setAttribute('aria-hidden', 'true'); a.appendChild(chev);
    if (ext) a.setAttribute('aria-label', label + t('verifyExt'));
    return a;
  }
  function renderFirstLook() {
    var f = $('firstlook'); if (!f) return;
    SODom.clear(f);
    // 2. read-only explanation (top lead-in, directly below the title bar)
    var d = h('p', 'explain'); d.id = 'fl-desc';
    d.appendChild(h('span', '', t('v2Lead1')));
    if (t('v2Lead2')) { d.appendChild(document.createElement('br')); d.appendChild(h('span', '', t('v2Lead2'))); }
    f.appendChild(d);
    // 3. cardless 2x2 four-color legend
    var lg = h('section', 'legend'); lg.setAttribute('aria-labelledby', 'lg-title');
    var lt = h('h2', 'eyebrow', t('v2Legend')); lt.id = 'lg-title'; lg.appendChild(lt);
    var ul = h('ul', 'legend-list'); ul.id = 'fl-legend'; ul.setAttribute('aria-label', t('v2Legend'));
    [['green', 'G'], ['amber', 'A'], ['red', 'R'], ['gray', 'U']].forEach(function (c) {
      var tone = c[0] === 'gray' ? 'slate' : c[0];
      var li = h('li', 'legend-item');
      var dot = h('i', 'dot dot-' + tone); dot.setAttribute('aria-hidden', 'true'); dot.setAttribute('data-level', c[0]);
      li.appendChild(dot);
      li.appendChild(h('b', 'c-' + tone, t('v2LgWord' + c[1])));
      li.appendChild(h('span', '', t('v2Lg' + c[1])));
      ul.appendChild(li);
    });
    lg.appendChild(ul);
    f.appendChild(lg);
    // 5. benchmark with denominators (container sits below the check card)
    var bm = $('fl-bench');
    if (bm) {
      SODom.clear(bm);
      var bt = h('h2', 'eyebrow', t('v2BenchTitle')); bt.id = 'nb-title'; bm.appendChild(bt);
      var line = h('p', 'bench-line flbenchmark');
      [['v2Bench1', '95.7%', '(22/23)'], ['v2Bench2', '73.9%', '(17/23)'], ['v2Bench3', '0%', '(0/9)']].forEach(function (x) {
        var sp = h('span', '');
        sp.appendChild(document.createTextNode(t(x[0])));
        sp.appendChild(h('b', '', x[1]));
        sp.appendChild(document.createTextNode(' ' + x[2]));
        line.appendChild(sp);
      });
      bm.appendChild(line);
      bm.appendChild(h('p', 'flnote', t('v2BenchNote')));
      // Bottom-left X link (rev3 style): [round avatar] @shibite_ [X mark]; avatar bundled locally (no external image).
      // Built with safe DOM APIs only (createElement / createElementNS + setAttribute), no HTML string injection.
      var xa = document.createElement('a');
      xa.className = 'xlink-bench'; xa.id = 'bench-x'; xa.href = FL_LINKS.x;
      xa.target = '_blank'; xa.rel = 'noopener noreferrer';
      xa.setAttribute('aria-label', t('benchX'));
      var av = document.createElement('img');
      av.className = 'xavatar'; av.src = 'icons/shibite-avatar.jpg'; av.alt = '';
      av.width = 26; av.height = 26; av.decoding = 'async';
      xa.appendChild(av);
      xa.appendChild(h('span', '', '@shibite_'));
      var SVG_NS = 'http://www.w3.org/2000/svg';
      var xm = document.createElementNS(SVG_NS, 'svg');
      xm.setAttribute('class', 'xmark');
      xm.setAttribute('viewBox', '0 0 24 24');
      xm.setAttribute('fill', 'currentColor');
      xm.setAttribute('aria-hidden', 'true');
      xm.setAttribute('focusable', 'false');
      var xp = document.createElementNS(SVG_NS, 'path');
      xp.setAttribute('d', X_MARK_PATH);
      xm.appendChild(xp);
      xa.appendChild(xm);
      bm.appendChild(xa);
    }
    // 8. GitHub / X (footer area)
    var row = $('fl-links');
    if (row) {
      SODom.clear(row);
      row.appendChild(tapLink(FL_LINKS.repo, t('flGh'), 'fl-github', true));
      row.appendChild(tapLink(FL_LINKS.x, t('flX'), 'fl-x', true));
    }
  }
  function renderAiLinks() {
    var s = $('ai-links'); if (!s) return;
    SODom.clear(s);
    var ti = h('h2', 'aititle', t('aiTitle')); ti.id = 'ai-title'; s.appendChild(ti);
    s.appendChild(h('p', 'ailead', t('aiLead')));
    var list = h('div', 'ailist');
    AI_LINKS.forEach(function (L) { list.appendChild(tapLink(L.href, t(L.key), L.id, L.ext)); });
    s.appendChild(list);
  }

  /* ---------- language ---------- */
  function applyLang(l) {
    state.lang = l === 'en' ? 'en' : 'ja';
    var d = Store.load(); d.prefs.lang = state.lang; Store.save(d);
  }
  ['ja', 'en'].forEach(function (l) {
    $('lang-' + l).addEventListener('click', function () {
      applyLang(l); renderChrome();
      // keep the proof sheet open and re-render it in the new language; other sheets close as before
      var keepVerify = state.sheetKind === 'verify' && !$('sheet').hidden;
      renderAll().then(function () { if (keepVerify && !$('sheet').hidden) $('sheet-close').focus(); });
      if (!$('sheet').hidden && !keepVerify) closeSheet();
    });
  });

  function refresh() { renderChrome(); return renderAll(); }


  /* v1.0.5: when a secret-like input is rejected, bring the warning into the visible scroll area (it can sit below the fold on small screens). */
  function revealWarning(elm) {
    try {
      var sc = $('scroll');
      if (sc && sc.contains(elm)) { var r = elm.getBoundingClientRect(), sr = sc.getBoundingClientRect(); if (r.bottom > sr.bottom) sc.scrollTop += Math.ceil(r.bottom - sr.bottom) + 8; }
      else if (elm.scrollIntoView) { var body = $('sheet-body'); if (body && body.contains(elm)) { var r2 = elm.getBoundingClientRect(), br = body.getBoundingClientRect(); if (r2.bottom > br.bottom) body.scrollTop += Math.ceil(r2.bottom - br.bottom) + 8; } }
    } catch (e) { /* never block the warning itself */ }
  }

  /* ---------- scroll edge alignment ----------
     If the bottom edge of the scroll area would cut through a card, shrink the scroll viewport so the edge
     falls in the gap above that card (never hide part of a card behind the footer). */
  function alignScrollEdge() {
    var sc = $('scroll'); if (!sc) return;
    sc.style.maxHeight = '';
    // iterate: shrinking the viewport moves the edge, so re-check until the edge falls in a gap between cards
    for (var pass = 0; pass < 6; pass++) {
      var sr = sc.getBoundingClientRect();
      if (!sr.height) return;
      var edge = sr.bottom;
      var cards = sc.querySelectorAll('.guard, .mod, .pausedbox, .fallback, .linkbtn, .guide .gd');
      var hit = null;
      for (var i = 0; i < cards.length; i++) {
        var r = cards[i].getBoundingClientRect();
        if (r.top < edge - 2 && r.bottom > edge + 2) { hit = r; break; } // 2px tolerance: ignore sub-pixel rounding at card edges
      }
      if (!hit) return;
      var limit = hit.top;
      for (var j = 0; j < cards.length; j++) {
        var pb = cards[j].getBoundingClientRect().bottom;
        if (pb <= hit.top + 1 && pb > limit - 12) limit = Math.min(limit, pb);
      }
      var cut = Math.ceil(edge - limit); // cards may touch: land exactly on the previous card bottom
      if (!(cut > 0 && cut < sr.height / 2)) break;
      sc.style.maxHeight = Math.floor(sr.height - cut) + 'px';
    }
    alignScrollEdgeControls(sc);
  }

  /* Pre-deploy layout check: the tall primary card cannot fit in the scroll viewport on phones, so the bottom
     edge may cut through its sample buttons or sample CTA. Shrink the viewport so the edge lands in the gap
     above that control (the control stays reachable by scrolling). Never hide or cut the input field, and
     ignore cuts of 3px or less (sub-pixel/border rounding only). */
  function alignScrollEdgeControls(sc) {
    var field = sc.querySelector('.guard .field');
    if (!field) return;
    for (var pass = 0; pass < 3; pass++) {
      var sr = sc.getBoundingClientRect();
      if (!sr.height) return;
      var edge = sr.bottom;
      var ctrls = sc.querySelectorAll('.guard .samples, #cta-sample');
      var hit = null;
      for (var i = 0; i < ctrls.length; i++) {
        var r = ctrls[i].getBoundingClientRect();
        if (!r.height) continue;
        if (r.top < edge - 1 && r.bottom > edge + 3) { hit = r; break; }
      }
      if (!hit) return;
      var limit = hit.top - 4;
      var cut = Math.ceil(edge - limit);
      if (!(cut > 0 && limit > field.getBoundingClientRect().bottom + 4)) return;
      sc.style.maxHeight = Math.floor(sr.height - cut) + 'px';
    }
  }
  window.addEventListener('resize', function () { alignScrollEdge(); });

  /* ---------- status polling ---------- */
  var lastStatusJson = '';
  function pollStatus() {
    return fetchStatus().then(function () {
      var snap = JSON.stringify([state.status, state.statusSource]);
      renderChrome();
      if (snap !== lastStatusJson) {
        lastStatusJson = snap;
        if (state.openExtensionId && !$('sheet').hidden && moduleState(state.openExtensionId) !== 'ok') { var oid = state.openExtensionId; closeSheet(); openExtension(oid); }
        return renderAll().then(function () {
          if (!$('sheet').hidden && state.lastResult && $('sheet-body').querySelector('[data-kind]')) renderResult($('sheet-body'), state.lastResult);
        });
      }
    });
  }
  function startPolling() {
    var ms = (state.config && state.config.statusPollMs) || 5000;
    // URL parameters can never change polling intervals (Med-1 / Low-3).
    if (state.pollTimer) clearInterval(state.pollTimer);
    state.pollTimer = setInterval(function () { if (!document.hidden) pollStatus(); }, ms);
  }
  document.addEventListener('visibilitychange', function () { if (!document.hidden) pollStatus(); });
  document.addEventListener('visibilitychange', function () { if (!document.hidden) refreshWeather(); });
  window.addEventListener('online', function () { renderChrome(); pollStatus(); });
  window.addEventListener('offline', renderChrome);

  /* ---------- live weather refresh (interval from config, default 60s) ---------- */
  function refreshWeather() {
    if (!state.config || state.config.dataSource !== 'live') return Promise.resolve();
    return Adapter.heartbeat().then(function (hb) {
      var before = JSON.stringify(state.heartbeat);
      state.heartbeat = hb;
      renderChrome();
      if (JSON.stringify(hb) !== before) return remountTop();
    });
  }
  /* Weather/heartbeat refresh redraws only the top slot (signal + weather). Re-mounting every slot
     would wipe the primary input and a visible secret-rejection warning (T-37 finding). */
  function remountTop() {
    var slot = $('slot-top');
    var holders = [].slice.call(slot.querySelectorAll(':scope > .modhost'));
    if (!holders.length) return renderAll();
    return Promise.all(holders.map(function (holder) {
      var m = moduleMeta(holder.getAttribute('data-module'));
      return m ? mountModule(m, holder) : Promise.resolve();
    }));
  }
  function startWeatherRefresh() {
    if (!state.config || state.config.dataSource !== 'live') return;
    var ms = state.config.weatherRefreshMs || 60000;
    setInterval(function () { if (!document.hidden) refreshWeather(); }, ms);
  }

  /* ---------- boot ---------- */
  function boot() {
    window.__SO_BOOT_AT = performance.now();
    var prefs = Store.load().prefs;
    state.lang = params.get('lang') || prefs.lang || 'ja';
    if (state.lang !== 'en') state.lang = 'ja';
    document.documentElement.setAttribute('data-theme', prefs.theme === 'light' ? 'light' : 'dark');
    Adapter.fetchJson('config/config.json', {}, 4000).catch(function () { return { dataSource: 'mock', timeoutMs: 2500, endpoints: {} }; }).then(function (cfg) {
      state.config = validateConfig(cfg);
      cfg = state.config;
      // Data source comes only from config/config.json; URL parameters are ignored (Med-1).
      return Adapter.fetchJson('data/fixtures.json', {}, 4000);
    }).then(function (fx) {
      Adapter.init(state.config, fx);
      return Promise.all([fetchRegistry(), fetchStatus(), Adapter.heartbeat()]);
    }).then(function (r) {
      state.heartbeat = r[2];
      renderChrome();
      return renderAll();
    }).then(function () {
      lastStatusJson = JSON.stringify([state.status, state.statusSource]); // first poll must not re-render unchanged cards
      startPolling();
      startWeatherRefresh();
      // Scrolled state: fade the top edge of the lower scroll area so content clipped by the
      // scroll boundary under the top panel fades out instead of leaving a hard-cut sliver (pre-deploy layout check).
      (function () {
        var sc = $('scroll'); if (!sc) return;
        var mark = function () { sc.classList.toggle('is-scrolled', sc.scrollTop > 1); };
        sc.addEventListener('scroll', mark, { passive: true });
        mark();
      })();
      if ('serviceWorker' in navigator && params.get('sw') !== 'off') {
        navigator.serviceWorker.register('sw.js').catch(function () {});
      }
    }).catch(function (e) {
      // last-resort: never leave a blank screen
      renderChrome();
      var s = $('slot-primary'); if (s && !s.children.length) s.appendChild(fallbackBox(''));
    });
  }
  window.SOShell = { state: state, pollStatus: pollStatus, version: SHELL_VERSION };
  boot();
})();
